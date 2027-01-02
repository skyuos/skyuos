//! Miscellaneous Linux syscalls (`getrandom`, `uname`, identity/session/`umask`,
//! `prlimit64`/`getrlimit`/`setrlimit`, `sysinfo`, `getcpu`) and virtual `/dev/*`
//! and `/proc/*` pseudo-files (design §5).
//!
//! All state transitions run sequentially under `&self`/`&mut self` (no `Rc`/`RefCell`,
//! no `unsafe`, `#![no_std]` + `alloc`), leaving `snapfs-core` and `process.rs` untouched.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::mem::size_of;

use frame_api::{EventMask, VerifiedFrame, VmSpaceOps};
use hv_abi::PAGE_SIZE;

use crate::errno::Errno;
use crate::fd_table::{
    FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags, DEFAULT_MAX_FDS, O_CLOEXEC,
    O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK, O_TRUNC,
};
use crate::file_syscalls::{
    encode_dirent64, FsContext, Statx, StatxTimestamp, DT_DIR, DT_LNK, DT_REG, SEEK_CUR, SEEK_END,
    SEEK_SET, STATX_BASIC_STATS, S_IFDIR, S_IFLNK, S_IFREG,
};
use crate::frame_alloc::FrameAllocator;
use crate::proc_files::{MapsPosition, ProcTask, ProcessFile, TextWindow};
use crate::process::{Credentials, ProcessTable, PID_MAX};
use crate::pty::{PtyEnd, PtySide, PTS_MAJOR};
use crate::scheduler::NSEC_PER_SEC;
use crate::task::{Task, TaskId};
use crate::user_copy::{copy_to_user_chunked, validate_user_range, PREEMPT_COPY_CHUNK};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// `getrandom` flag: return `EAGAIN` instead of blocking when entropy is not ready.
pub const GRND_NONBLOCK: u32 = 0x0001;
/// `getrandom` flag: draw from the blocking/random pool.
pub const GRND_RANDOM: u32 = 0x0002;
/// `getrandom` flag: return best-effort non-blocking bytes even before full seeding.
pub const GRND_INSECURE: u32 = 0x0004;
/// Bitmask of all recognized `getrandom` flags.
pub const GRND_VALID_FLAGS: u32 = GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE;

/// Stack scratch buffer size used while streaming entropy into user memory (4 KiB).
pub const GETRANDOM_CHUNK_SIZE: usize = 4096;
/// Maximum number of bytes returned by a single `getrandom` syscall (32 MiB).
pub const GETRANDOM_MAX_LEN: usize = 32 * 1024 * 1024;

/// Length in bytes of each NUL-terminated field in Linux `struct new_utsname`.
pub const UTSNAME_FIELD_LEN: usize = 65;
/// Total encoded byte size of Linux `struct new_utsname` (6 × 65 = 390 bytes).
pub const UTSNAME_SIZE: usize = 6 * UTSNAME_FIELD_LEN;

/// Encoded byte size of Linux `struct rlimit64` / `struct rlimit`.
pub const RLIMIT_SIZE: usize = 16;
/// Encoded byte size of Linux x86-64 `struct sysinfo`.
pub const SYSINFO_SIZE: usize = 112;

/// Sentinel representing an unlimited resource limit (`RLIM_INFINITY` / `RLIM64_INFINITY`).
pub const RLIM_INFINITY: u64 = u64::MAX;

/// Resource limit IDs matching Linux x86-64 `<asm-generic/resource.h>`.
pub const RLIMIT_CPU: u32 = 0;
pub const RLIMIT_FSIZE: u32 = 1;
pub const RLIMIT_DATA: u32 = 2;
pub const RLIMIT_STACK: u32 = 3;
pub const RLIMIT_CORE: u32 = 4;
pub const RLIMIT_RSS: u32 = 5;
pub const RLIMIT_NPROC: u32 = 6;
pub const RLIMIT_NOFILE: u32 = 7;
pub const RLIMIT_MEMLOCK: u32 = 8;
pub const RLIMIT_AS: u32 = 9;
pub const RLIMIT_LOCKS: u32 = 10;
pub const RLIMIT_SIGPENDING: u32 = 11;
pub const RLIMIT_MSGQUEUE: u32 = 12;
pub const RLIMIT_NICE: u32 = 13;
pub const RLIMIT_RTPRIO: u32 = 14;
pub const RLIMIT_RTTIME: u32 = 15;
/// Total number of Linux resource limit entries (`RLIM_NLIMITS`).
pub const RLIM_NLIMITS: usize = 16;

/// Default soft limit for `RLIMIT_STACK` (8 MiB).
pub const DEFAULT_RLIMIT_STACK_CUR: u64 = 8 * 1024 * 1024;
/// Default hard limit for `RLIMIT_NOFILE`.
pub const DEFAULT_RLIMIT_NOFILE_MAX: u64 = 4096;
/// Default `RLIMIT_NPROC` and `RLIMIT_SIGPENDING`.
pub const DEFAULT_RLIMIT_NPROC: u64 = 4096;
/// Default `RLIMIT_MEMLOCK` (8 MiB).
pub const DEFAULT_RLIMIT_MEMLOCK: u64 = 8 * 1024 * 1024;
/// Default `RLIMIT_MSGQUEUE` (800 KiB, matching Linux).
pub const DEFAULT_RLIMIT_MSGQUEUE: u64 = 819_200;

/// POSIX file-type bit: character special device.
pub const S_IFCHR: u32 = 0o020_000;
/// `linux_dirent64::d_type`: character device.
pub const DT_CHR: u8 = 2;
/// Alias for [`DT_CHR`].
pub const DT_CHR_TYPE: u8 = DT_CHR;

/// Maximum length of the target that a `/proc/self/fd/<fd>` link has for a descriptor without a path.
pub const PSEUDO_MAX_PATH_LEN: usize = 256;
/// Most names that the path of a [`PseudoFs`] node can have. Longer paths match no node.
pub const PSEUDO_MAX_COMPONENTS: usize = 16;
/// Maximum rendered byte length for any `/proc/*` pseudo-file.
pub const PSEUDO_MAX_RENDER_BYTES: usize = 64 * 1024;

/// Virtual filesystem major device number reported in `stat`/`statx`.
pub const PSEUDO_DEV_MAJOR: u32 = 0;
/// Virtual `procfs` minor device number.
pub const PROCFS_DEV_MINOR: u32 = 4;
/// Virtual `devfs` minor device number.
pub const DEVFS_DEV_MINOR: u32 = 5;

/// Character device `(major, minor)` for `/dev/null`.
pub const DEV_NULL_RDEV: (u32, u32) = (1, 3);
/// Character device `(major, minor)` for `/dev/zero`.
pub const DEV_ZERO_RDEV: (u32, u32) = (1, 5);
/// Character device `(major, minor)` for `/dev/random`.
pub const DEV_RANDOM_RDEV: (u32, u32) = (1, 8);
/// Character device `(major, minor)` for `/dev/urandom`.
pub const DEV_URANDOM_RDEV: (u32, u32) = (1, 9);
/// Linux character device numbers of `/dev/tty`.
pub const DEV_TTY_RDEV: (u32, u32) = (5, 0);
/// Linux character device numbers of `/dev/ptmx`.
pub const DEV_PTMX_RDEV: (u32, u32) = (5, 2);
/// The group `tty`, which files in `/dev/pts` belong to.
const TTY_GID: u32 = 5;

/// Default namespace base for `PseudoFs` [`ObjectId`] values inside [`OfdKind::Custom`],
/// avoiding collisions with subsystems that start object IDs at `1`.
pub const PSEUDO_OBJECT_ID_BASE: u64 = 0x5053_4555_0000_0000;

/// `O_NOFOLLOW` open flag (`<asm-generic/fcntl.h>`).
pub const O_NOFOLLOW: u32 = 0o400_000;

/// `st_dev` / `st_rdev` encoder matching Linux x86-64 `new_encode_dev` / glibc `makedev`.
pub const fn makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    ((maj & 0xffff_f000) << 32)
        | ((maj & 0x0000_0fff) << 8)
        | ((min & 0xffff_ff00) << 12)
        | (min & 0x0000_00ff)
}

// ---------------------------------------------------------------------------
// Entropy / getrandom (318)
// ---------------------------------------------------------------------------

/// Requested blocking behavior passed to [`EntropySource::fill_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntropyMode {
    /// Blocking request (`getrandom(0)`, `getrandom(GRND_RANDOM)`, blocking `/dev/random`).
    ///
    /// Returns [`EntropyError::WouldBlock`] when the pool is not yet seeded so a scheduler-backed
    /// dispatcher can park the calling task instead of returning predictable bytes.
    Block,
    /// Non-blocking request (`GRND_NONBLOCK`, `O_NONBLOCK` on `/dev/random`).
    ///
    /// Returns [`EntropyError::WouldBlock`] (mapped to [`Errno::EAGAIN`]) when not ready.
    NonBlock,
    /// Best-effort non-blocking request (`GRND_INSECURE`, `/dev/urandom`).
    ///
    /// Must never block; returns bytes from the best available source state.
    Insecure,
}

/// Error returned by [`EntropySource::fill_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntropyError {
    /// Entropy pool is not ready yet; callers should park (`Block`) or return `EAGAIN` (`NonBlock`).
    WouldBlock,
    /// Concrete kernel error mapped directly to Linux `errno`.
    Errno(Errno),
}

/// Outcome of an entropy-reading syscall (`getrandom`, `/dev/random`, or pseudo-file read)
/// that keeps blocking `WouldBlock` distinct from returning `EAGAIN` to userspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntropyIoOutcome {
    /// Completed (or partially completed after >=1 chunk) with this many bytes copied.
    Copied(u64),
    /// Blocking mode hit an unready entropy pool; dispatcher must park the task and retry
    /// instead of returning `EAGAIN` to userspace.
    WouldBlock,
}

impl From<EntropyError> for Errno {
    fn from(err: EntropyError) -> Self {
        match err {
            EntropyError::WouldBlock => Self::EAGAIN,
            EntropyError::Errno(errno) => errno,
        }
    }
}

/// Entropy provider backing `getrandom(2)`, `/dev/urandom`, `/dev/random`, and boot ID generation.
///
/// **No production entropy source ships in `linux-abi`.** Production builds (`LX18`/`LX30`)
/// **must** inject an implementation seeded from hardware entropy (`RDSEED` with retry, `RDRAND`
/// fallback, or attested boot seed) feeding a CSPRNG/DRNG with key erasure and calling
/// [`EntropySource::reseed`] on snapshot/checkpoint restore.
pub trait EntropySource {
    /// Fills `dst` with random bytes under `mode`.
    fn fill_bytes(&mut self, dst: &mut [u8], mode: EntropyMode) -> Result<(), EntropyError>;

    /// Reseeds the generator (required on checkpoint/snapshot restore to prevent stream replay).
    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno>;
}

/// Generates an RFC 4122 version-4 UUID suitable for `/proc/sys/kernel/random/boot_id`.
///
/// Draws with [`EntropyMode::NonBlock`] so an unseeded entropy pool fails cleanly with
/// [`Errno::EAGAIN`] instead of producing a predictable boot identifier.
pub fn generate_boot_id<E: EntropySource>(entropy: &mut E) -> Result<[u8; 16], Errno> {
    let mut id = [0u8; 16];
    entropy
        .fill_bytes(&mut id, EntropyMode::NonBlock)
        .map_err(Errno::from)?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(id)
}

/// Test-only deterministic ChaCha20-based [`EntropySource`].
///
/// Gated behind `#[cfg(test)]` with no `Default` impl and mandatory non-zero seeding so it cannot
/// be instantiated accidentally in production builds.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeterministicEntropySource {
    key: [u32; 8],
    counter: u64,
    ready: bool,
}

#[cfg(test)]
impl DeterministicEntropySource {
    /// Creates a deterministic test generator from an explicit non-zero 32-byte seed.
    pub(crate) fn from_seed(seed: [u8; 32]) -> Result<Self, Errno> {
        if seed.iter().all(|&b| b == 0) {
            return Err(Errno::EINVAL);
        }
        let mut key = [0u32; 8];
        let (chunks, _) = seed.as_chunks::<4>();
        for (slot, chunk) in key.iter_mut().zip(chunks) {
            *slot = u32::from_le_bytes(*chunk);
        }
        Ok(Self {
            key,
            counter: 1,
            ready: true,
        })
    }

    /// Creates a deterministic test generator from an explicit non-zero 64-bit seed.
    pub(crate) fn from_u64(seed: u64) -> Self {
        assert_ne!(seed, 0, "test seed must be non-zero");
        let mut key_bytes = [0u8; 32];
        key_bytes[0..8].copy_from_slice(&seed.to_le_bytes());
        key_bytes[8..16].copy_from_slice(&seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        key_bytes[16..24].copy_from_slice(&seed.rotate_left(17).to_le_bytes());
        key_bytes[24..32].copy_from_slice(&(!seed).to_le_bytes());
        Self::from_seed(key_bytes).expect("non-zero u64 seed produces non-zero key")
    }

    /// Marks whether the entropy pool reports ready (`Block`/`NonBlock` return `WouldBlock` when false).
    pub(crate) fn set_ready(&mut self, ready: bool) {
        self.ready = ready;
    }

    #[inline]
    fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] ^= state[a];
        state[d] = state[d].rotate_left(16);

        state[c] = state[c].wrapping_add(state[d]);
        state[b] ^= state[c];
        state[b] = state[b].rotate_left(12);

        state[a] = state[a].wrapping_add(state[b]);
        state[d] ^= state[a];
        state[d] = state[d].rotate_left(8);

        state[c] = state[c].wrapping_add(state[d]);
        state[b] ^= state[c];
        state[b] = state[b].rotate_left(7);
    }

    fn next_block(&mut self) -> [u8; 64] {
        // ChaCha20 "expand 32-byte k" constants.
        let initial: [u32; 16] = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter as u32,
            (self.counter >> 32) as u32,
            0,
            0,
        ];
        self.counter = self.counter.wrapping_add(1);

        let mut working = initial;
        for _ in 0..10 {
            // Column rounds.
            Self::quarter_round(&mut working, 0, 4, 8, 12);
            Self::quarter_round(&mut working, 1, 5, 9, 13);
            Self::quarter_round(&mut working, 2, 6, 10, 14);
            Self::quarter_round(&mut working, 3, 7, 11, 15);
            // Diagonal rounds.
            Self::quarter_round(&mut working, 0, 5, 10, 15);
            Self::quarter_round(&mut working, 1, 6, 11, 12);
            Self::quarter_round(&mut working, 2, 7, 8, 13);
            Self::quarter_round(&mut working, 3, 4, 9, 14);
        }

        let mut out = [0u8; 64];
        for (i, word) in working.iter().enumerate() {
            let mixed = word.wrapping_add(initial[i]);
            let off = i * 4;
            out[off..off + 4].copy_from_slice(&mixed.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
impl Drop for DeterministicEntropySource {
    fn drop(&mut self) {
        self.key.fill(0);
        self.counter = 0;
        self.ready = false;
    }
}

#[cfg(test)]
impl EntropySource for DeterministicEntropySource {
    fn fill_bytes(&mut self, dst: &mut [u8], mode: EntropyMode) -> Result<(), EntropyError> {
        if !self.ready && !matches!(mode, EntropyMode::Insecure) {
            return Err(EntropyError::WouldBlock);
        }
        let mut written = 0usize;
        while written < dst.len() {
            let block = self.next_block();
            let take = (dst.len() - written).min(block.len());
            dst[written..written + take].copy_from_slice(&block[..take]);
            written += take;
        }
        Ok(())
    }

    fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
        if seed.iter().all(|&b| b == 0) {
            return Err(Errno::EINVAL);
        }
        let (chunks, _) = seed.as_chunks::<4>();
        for (slot, chunk) in self.key.iter_mut().zip(chunks) {
            *slot ^= u32::from_le_bytes(*chunk);
        }
        self.counter = self.counter.wrapping_add(1);
        self.ready = true;
        Ok(())
    }
}

/// Validates `getrandom(2)` flags, rejecting unknown bits and `GRND_RANDOM | GRND_INSECURE`.
///
/// `GRND_RANDOM` is accepted for Linux ABI compatibility; implementations may route it to a
/// dedicated pool or share the primary CSPRNG pool matching modern Linux `random.c`.
pub const fn validate_getrandom_flags(flags: u32) -> Result<(), Errno> {
    if (flags & !GRND_VALID_FLAGS) != 0 {
        return Err(Errno::EINVAL);
    }
    if (flags & (GRND_RANDOM | GRND_INSECURE)) == (GRND_RANDOM | GRND_INSECURE) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Converts validated `getrandom(2)` flags to an [`EntropyMode`].
pub const fn getrandom_entropy_mode(flags: u32) -> EntropyMode {
    if (flags & GRND_INSECURE) != 0 {
        EntropyMode::Insecure
    } else if (flags & GRND_NONBLOCK) != 0 {
        EntropyMode::NonBlock
    } else {
        EntropyMode::Block
    }
}

/// Shared bounded streaming helper used by `getrandom`, `/dev/zero`, `/dev/random`, and
/// `/dev/urandom`.
///
/// Streams in [`GETRANDOM_CHUNK_SIZE`] (4 KiB) chunks, runs cooperative preemption points every
/// [`PREEMPT_COPY_CHUNK`] (64 KiB) bytes (unmasking, draining, invoking `on_preempt_point`, and
/// unconditionally re-masking guest events), always scrubs the scratch buffer before returning,
/// and returns `Ok(copied as u64)` if a later chunk fails after at least one chunk was committed.
#[allow(clippy::too_many_arguments)]
fn stream_to_user_with_preempt<F, G, P>(
    frame: &mut F,
    asid: u16,
    user_buf: u64,
    len: usize,
    mode: EntropyMode,
    scrub_scratch: bool,
    mut fill: G,
    mut on_preempt_point: P,
) -> Result<EntropyIoOutcome, Errno>
where
    F: VerifiedFrame,
    G: FnMut(&mut [u8]) -> Result<(), EntropyError>,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    let target = len.min(GETRANDOM_MAX_LEN);
    validate_user_range(user_buf, target)?;
    if target == 0 {
        return Ok(EntropyIoOutcome::Copied(0));
    }

    let mut chunk = [0u8; GETRANDOM_CHUNK_SIZE];
    let mut copied = 0usize;
    let mut next_preempt = PREEMPT_COPY_CHUNK;

    let result = (|| -> Result<EntropyIoOutcome, EntropyError> {
        while copied < target {
            if copied >= next_preempt {
                frame.set_events_masked(false);
                let events = frame.take_pending_events();
                let res = on_preempt_point(frame, events);
                frame.set_events_masked(true);
                res.map_err(EntropyError::Errno)?;
                next_preempt = copied.saturating_add(PREEMPT_COPY_CHUNK);
            }

            let step = (target - copied).min(chunk.len());
            fill(&mut chunk[..step])?;
            let va = user_buf
                .checked_add(copied as u64)
                .ok_or(EntropyError::Errno(Errno::EFAULT))?;
            frame
                .user_space_mut()
                .copy_to_user(asid, va, &chunk[..step])
                .map_err(|e| EntropyError::Errno(Errno::from(e)))?;
            copied += step;
        }
        Ok(EntropyIoOutcome::Copied(copied as u64))
    })();

    if scrub_scratch {
        chunk.fill(0);
    }
    match result {
        Ok(outcome) => Ok(outcome),
        Err(_) if copied > 0 => Ok(EntropyIoOutcome::Copied(copied as u64)),
        Err(EntropyError::WouldBlock) if matches!(mode, EntropyMode::Block) => {
            Ok(EntropyIoOutcome::WouldBlock)
        }
        Err(err) => Err(Errno::from(err)),
    }
}

/// Linux `getrandom(buf, buflen, flags)` (syscall 318).
///
/// In blocking mode (`GRND_NONBLOCK` and `GRND_INSECURE` both unset), an unready entropy pool
/// returns `Ok(EntropyIoOutcome::WouldBlock)` so the dispatcher can park the task and retry
/// instead of returning `EAGAIN` to userspace.
pub fn sys_getrandom<F, E>(
    frame: &mut F,
    asid: u16,
    user_buf: u64,
    len: usize,
    flags: u32,
    entropy: &mut E,
) -> Result<EntropyIoOutcome, Errno>
where
    F: VerifiedFrame,
    E: EntropySource,
{
    sys_getrandom_with_preempt(frame, asid, user_buf, len, flags, entropy, |_, _| Ok(()))
}

/// Like [`sys_getrandom`], invoking `on_preempt_point` at [`PREEMPT_COPY_CHUNK`] boundaries.
///
/// Clamps `len` to [`GETRANDOM_MAX_LEN`] before validating `user_buf`. If a preemption callback,
/// entropy source, address check, or user-memory copy fails after at least one chunk has already
/// been copied, returns `Ok(EntropyIoOutcome::Copied(copied as u64))` so callers observe the
/// committed prefix; errors before any bytes are copied propagate as `Err(errno)` (or
/// `Ok(EntropyIoOutcome::WouldBlock)` in blocking mode).
pub fn sys_getrandom_with_preempt<F, E, P>(
    frame: &mut F,
    asid: u16,
    user_buf: u64,
    len: usize,
    flags: u32,
    entropy: &mut E,
    on_preempt_point: P,
) -> Result<EntropyIoOutcome, Errno>
where
    F: VerifiedFrame,
    E: EntropySource,
    P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
{
    validate_getrandom_flags(flags)?;
    let mode = getrandom_entropy_mode(flags);
    stream_to_user_with_preempt(
        frame,
        asid,
        user_buf,
        len,
        mode,
        true,
        |buf| entropy.fill_bytes(buf, mode),
        on_preempt_point,
    )
}

// ---------------------------------------------------------------------------
// uname (63)
// ---------------------------------------------------------------------------

/// Copies up to `UTSNAME_FIELD_LEN - 1` bytes into a zero-padded, NUL-terminated field.
pub fn copy_uts_field(src: &[u8]) -> [u8; UTSNAME_FIELD_LEN] {
    let mut field = [0u8; UTSNAME_FIELD_LEN];
    let n = src.len().min(UTSNAME_FIELD_LEN - 1);
    field[..n].copy_from_slice(&src[..n]);
    field
}

/// Linux x86-64 `struct new_utsname` (6 × 65 = 390 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UtsName {
    pub sysname: [u8; UTSNAME_FIELD_LEN],
    pub nodename: [u8; UTSNAME_FIELD_LEN],
    pub release: [u8; UTSNAME_FIELD_LEN],
    pub version: [u8; UTSNAME_FIELD_LEN],
    pub machine: [u8; UTSNAME_FIELD_LEN],
    pub domainname: [u8; UTSNAME_FIELD_LEN],
}

const _: () = assert!(size_of::<UtsName>() == UTSNAME_SIZE);

impl UtsName {
    /// Constructs the default SkyuOS `uname` payload.
    pub fn skyuos_default() -> Self {
        Self {
            sysname: copy_uts_field(b"Linux"),
            nodename: copy_uts_field(b"skyuos"),
            release: copy_uts_field(b"6.12.0-skyuos"),
            version: copy_uts_field(b"#1 SMP SkyuOS"),
            machine: copy_uts_field(b"x86_64"),
            domainname: copy_uts_field(b"(none)"),
        }
    }

    /// Serializes this `UtsName` into its exact 390-byte Linux ABI representation.
    pub fn to_bytes(&self) -> [u8; UTSNAME_SIZE] {
        let mut out = [0u8; UTSNAME_SIZE];
        out[0..65].copy_from_slice(&self.sysname);
        out[65..130].copy_from_slice(&self.nodename);
        out[130..195].copy_from_slice(&self.release);
        out[195..260].copy_from_slice(&self.version);
        out[260..325].copy_from_slice(&self.machine);
        out[325..390].copy_from_slice(&self.domainname);
        out
    }
}

impl Default for UtsName {
    fn default() -> Self {
        Self::skyuos_default()
    }
}

/// Returns the slice before the first NUL byte in a fixed-size UTS field.
fn uts_field_bytes(field: &[u8; UTSNAME_FIELD_LEN]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

/// Linux `uname(buf)` (syscall 63).
pub fn sys_uname<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    buf_va: u64,
    uts: &UtsName,
) -> Result<u64, Errno> {
    if buf_va == 0 {
        return Err(Errno::EFAULT);
    }
    let bytes = uts.to_bytes();
    validate_user_range(buf_va, bytes.len())?;
    frame
        .user_space_mut()
        .copy_to_user(asid, buf_va, &bytes)
        .map_err(Errno::from)?;
    Ok(0)
}

// ---------------------------------------------------------------------------
// Resource limits (prlimit64, getrlimit, setrlimit)
// ---------------------------------------------------------------------------

/// Linux `struct rlimit64` / `struct rlimit` (16 bytes, little-endian).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RLimit {
    /// Soft limit.
    pub rlim_cur: u64,
    /// Hard limit (ceiling for non-privileged callers).
    pub rlim_max: u64,
}

const _: () = assert!(size_of::<RLimit>() == RLIMIT_SIZE);

impl RLimit {
    /// Creates a new `(soft, hard)` resource limit pair.
    pub const fn new(rlim_cur: u64, rlim_max: u64) -> Self {
        Self { rlim_cur, rlim_max }
    }

    /// Encodes this limit as 16 little-endian bytes.
    pub fn to_le_bytes(self) -> [u8; RLIMIT_SIZE] {
        let mut out = [0u8; RLIMIT_SIZE];
        out[0..8].copy_from_slice(&self.rlim_cur.to_le_bytes());
        out[8..16].copy_from_slice(&self.rlim_max.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `struct rlimit64`.
    pub fn from_le_bytes(bytes: [u8; RLIMIT_SIZE]) -> Self {
        let rlim_cur = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let rlim_max = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Self { rlim_cur, rlim_max }
    }
}

/// Per-process table of Linux resource limits (`0..RLIM_NLIMITS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResourceLimits {
    limits: [RLimit; RLIM_NLIMITS],
}

impl ResourceLimits {
    /// Returns sane default limits suitable for runtimes (`glibc`/`musl`/Go/Python/Node/Rust).
    pub const fn new_default() -> Self {
        let inf = RLimit::new(RLIM_INFINITY, RLIM_INFINITY);
        let mut limits = [inf; RLIM_NLIMITS];
        limits[RLIMIT_STACK as usize] = RLimit::new(DEFAULT_RLIMIT_STACK_CUR, RLIM_INFINITY);
        limits[RLIMIT_CORE as usize] = RLimit::new(0, RLIM_INFINITY);
        limits[RLIMIT_NPROC as usize] = RLimit::new(DEFAULT_RLIMIT_NPROC, DEFAULT_RLIMIT_NPROC);
        limits[RLIMIT_NOFILE as usize] =
            RLimit::new(DEFAULT_MAX_FDS as u64, DEFAULT_RLIMIT_NOFILE_MAX);
        limits[RLIMIT_MEMLOCK as usize] =
            RLimit::new(DEFAULT_RLIMIT_MEMLOCK, DEFAULT_RLIMIT_MEMLOCK);
        limits[RLIMIT_SIGPENDING as usize] =
            RLimit::new(DEFAULT_RLIMIT_NPROC, DEFAULT_RLIMIT_NPROC);
        limits[RLIMIT_MSGQUEUE as usize] =
            RLimit::new(DEFAULT_RLIMIT_MSGQUEUE, DEFAULT_RLIMIT_MSGQUEUE);
        limits[RLIMIT_NICE as usize] = RLimit::new(0, 0);
        limits[RLIMIT_RTPRIO as usize] = RLimit::new(0, 0);
        Self { limits }
    }

    /// Reads the limit for `resource`, rejecting IDs `>= RLIM_NLIMITS` with [`Errno::EINVAL`].
    pub const fn get(&self, resource: u32) -> Result<RLimit, Errno> {
        let idx = resource as usize;
        if idx >= RLIM_NLIMITS {
            return Err(Errno::EINVAL);
        }
        Ok(self.limits[idx])
    }

    /// Validates a proposed limit change without mutating state.
    pub fn validate_set(
        &self,
        resource: u32,
        new_limit: RLimit,
        is_privileged: bool,
    ) -> Result<(), Errno> {
        let current = self.get(resource)?;
        if new_limit.rlim_cur > new_limit.rlim_max {
            return Err(Errno::EINVAL);
        }
        if new_limit.rlim_max > current.rlim_max && !is_privileged {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Updates `resource` after enforcing `rlim_cur <= rlim_max` and hard-limit privilege checks.
    pub fn set(
        &mut self,
        resource: u32,
        new_limit: RLimit,
        is_privileged: bool,
    ) -> Result<(), Errno> {
        self.validate_set(resource, new_limit, is_privileged)?;
        self.limits[resource as usize] = new_limit;
        Ok(())
    }
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::new_default()
    }
}

// ---------------------------------------------------------------------------
// Per-process misc state (sessions, pgid overrides, rlimits, uts)
// ---------------------------------------------------------------------------

/// Side-table holding per-thread-group session IDs, `setsid` PGID overrides,
/// resource limits, and system [`UtsName`] so `LX16` integrates alongside
/// [`ProcessTable`] without modifying `process.rs`.
///
/// Note: when integrating with `wait4(0, ...)` / `wait4(-pgid, ...)`, propagate
/// any new session leader PGID into the process table if group-based reaping is used.
#[derive(Clone, Debug)]
pub struct MiscProcessState {
    uts: UtsName,
    rlimits: BTreeMap<TaskId, ResourceLimits>,
    boot_id: [u8; 16],
}

impl MiscProcessState {
    /// Creates a new [`MiscProcessState`] with default [`UtsName`] and an explicit 16-byte `boot_id`.
    ///
    /// Production boots should derive `boot_id` from a hardware-seeded [`EntropySource`] via
    /// [`Self::from_entropy`] or [`generate_boot_id`].
    pub fn new(boot_id: [u8; 16]) -> Self {
        Self::with_config(UtsName::skyuos_default(), boot_id)
    }

    /// Creates a [`MiscProcessState`] with a boot UUID freshly derived from `entropy`.
    pub fn from_entropy<E: EntropySource>(uts: UtsName, entropy: &mut E) -> Result<Self, Errno> {
        let boot_id = generate_boot_id(entropy)?;
        Ok(Self::with_config(uts, boot_id))
    }

    /// Creates a [`MiscProcessState`] with an explicit [`UtsName`] and 16-byte `boot_id`.
    pub fn with_config(uts: UtsName, boot_id: [u8; 16]) -> Self {
        Self {
            uts,
            rlimits: BTreeMap::new(),
            boot_id,
        }
    }

    /// Borrows the configured [`UtsName`].
    pub const fn uts(&self) -> &UtsName {
        &self.uts
    }

    /// Updates the configured [`UtsName`].
    pub fn set_uts(&mut self, uts: UtsName) {
        self.uts = uts;
    }

    /// Returns the 16-byte boot ID reported by `/proc/sys/kernel/random/boot_id`.
    pub const fn boot_id(&self) -> [u8; 16] {
        self.boot_id
    }

    /// Updates the 16-byte boot ID reported by `/proc/sys/kernel/random/boot_id`.
    pub fn set_boot_id(&mut self, boot_id: [u8; 16]) {
        self.boot_id = boot_id;
    }

    /// Returns the [`ResourceLimits`] for `tgid` (defaults without inserting).
    pub fn rlimits(&self, tgid: TaskId) -> ResourceLimits {
        self.rlimits.get(&tgid).copied().unwrap_or_default()
    }

    /// Sets a resource limit for `tgid` after validation.
    pub fn set_rlimit(
        &mut self,
        tgid: TaskId,
        resource: u32,
        new_limit: RLimit,
        is_privileged: bool,
    ) -> Result<(), Errno> {
        let mut limits = self.rlimits(tgid);
        limits.set(resource, new_limit, is_privileged)?;
        self.rlimits.insert(tgid, limits);
        Ok(())
    }

    /// Copies the resource limits of `parent_tgid` to `child_tgid` on `fork`/`clone3`.
    pub fn inherit_on_fork(&mut self, parent_tgid: TaskId, child_tgid: TaskId) {
        if let Some(&limits) = self.rlimits.get(&parent_tgid) {
            self.rlimits.insert(child_tgid, limits);
        }
    }

    /// Drops side-table state for a reaped thread group.
    pub fn remove_thread_group(&mut self, tgid: TaskId) {
        self.rlimits.remove(&tgid);
    }
}

// ---------------------------------------------------------------------------
// Identity, session, and umask syscalls
// ---------------------------------------------------------------------------

/// Linux `getpid()` (syscall 39).
pub const fn sys_getpid(task: &Task) -> u64 {
    task.tgid.get() as u64
}

/// Linux `gettid()` (syscall 186).
pub const fn sys_gettid(task: &Task) -> u64 {
    task.tid.get() as u64
}

/// Linux `getppid()` (syscall 110).
pub fn sys_getppid(procs: &ProcessTable, tid: TaskId) -> Result<u64, Errno> {
    let rec = procs.process(tid).ok_or(Errno::ESRCH)?;
    Ok(u64::from(rec.ppid.get()))
}

/// Linux `getuid()` (syscall 102).
pub const fn sys_getuid(creds: &Credentials) -> u64 {
    creds.uid as u64
}

/// Linux `geteuid()` (syscall 107).
pub const fn sys_geteuid(creds: &Credentials) -> u64 {
    creds.euid as u64
}

/// Linux `getgid()` (syscall 104).
pub const fn sys_getgid(creds: &Credentials) -> u64 {
    creds.gid as u64
}

/// Linux `getegid()` (syscall 108).
pub const fn sys_getegid(creds: &Credentials) -> u64 {
    creds.egid as u64
}

/// Writes three `u32` IDs to user pointers, restoring earlier slots if a later write faults.
fn write_three_u32_atomic<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    addrs: [u64; 3],
    vals: [u32; 3],
) -> Result<u64, Errno> {
    for addr in addrs {
        if addr == 0 {
            return Err(Errno::EFAULT);
        }
        validate_user_range(addr, size_of::<u32>())?;
    }

    let mut saved = [[0u8; 4]; 3];
    for (i, addr) in addrs.iter().enumerate() {
        frame
            .user_space()
            .copy_from_user(asid, *addr, &mut saved[i])
            .map_err(Errno::from)?;
    }

    for i in 0..3 {
        if let Err(err) = frame
            .user_space_mut()
            .copy_to_user(asid, addrs[i], &vals[i].to_le_bytes())
            .map_err(Errno::from)
        {
            for j in 0..i {
                let _ = frame
                    .user_space_mut()
                    .copy_to_user(asid, addrs[j], &saved[j]);
            }
            return Err(err);
        }
    }
    Ok(0)
}

/// Linux `getresuid(ruid, euid, suid)` (syscall 118).
pub fn sys_getresuid<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    creds: &Credentials,
    ruid_va: u64,
    euid_va: u64,
    suid_va: u64,
) -> Result<u64, Errno> {
    write_three_u32_atomic(
        frame,
        asid,
        [ruid_va, euid_va, suid_va],
        [creds.uid, creds.euid, creds.suid],
    )
}

/// Linux `getresgid(rgid, egid, sgid)` (syscall 120).
pub fn sys_getresgid<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    creds: &Credentials,
    rgid_va: u64,
    egid_va: u64,
    sgid_va: u64,
) -> Result<u64, Errno> {
    write_three_u32_atomic(
        frame,
        asid,
        [rgid_va, egid_va, sgid_va],
        [creds.gid, creds.egid, creds.sgid],
    )
}

/// Resolves a target `tgid` from a Linux PID argument (`0` = caller, `< 0` = `ESRCH`).
fn resolve_target_tgid(
    procs: &ProcessTable,
    caller_tid: TaskId,
    pid: i32,
) -> Result<TaskId, Errno> {
    if pid == 0 {
        return Ok(procs.process(caller_tid).ok_or(Errno::ESRCH)?.task.tgid);
    }
    if pid < 0 {
        return Err(Errno::ESRCH);
    }
    let target_id = TaskId::new(pid as u32).ok_or(Errno::ESRCH)?;
    if let Some(rec) = procs.process(target_id) {
        return Ok(rec.task.tgid);
    }
    if procs.thread_group(target_id).is_some() {
        return Ok(target_id);
    }
    Err(Errno::ESRCH)
}

/// Linux `getpgrp()` (syscall 111).
pub fn sys_getpgrp(procs: &ProcessTable, caller_tid: TaskId) -> Result<u64, Errno> {
    sys_getpgid(procs, caller_tid, 0)
}

/// Linux `getpgid(pid)` (syscall 121).
pub fn sys_getpgid(procs: &ProcessTable, caller_tid: TaskId, pid: i32) -> Result<u64, Errno> {
    let tgid = resolve_target_tgid(procs, caller_tid, pid)?;
    Ok(u64::from(procs.pgid(tgid).ok_or(Errno::ESRCH)?.get()))
}

/// Linux `getsid(pid)` (syscall 124).
pub fn sys_getsid(procs: &ProcessTable, caller_tid: TaskId, pid: i32) -> Result<u64, Errno> {
    let tgid = resolve_target_tgid(procs, caller_tid, pid)?;
    Ok(u64::from(procs.sid(tgid).ok_or(Errno::ESRCH)?.get()))
}

/// Linux `setsid()` (syscall 112).
///
/// Fails with [`Errno::EPERM`] if a process group with the caller's ID exists, which is also the
/// case when the caller leads its process group.
pub fn sys_setsid(procs: &mut ProcessTable, caller_tid: TaskId) -> Result<u64, Errno> {
    let tgid = procs.process(caller_tid).ok_or(Errno::ESRCH)?.task.tgid;
    if procs.thread_groups().any(|(_, tg)| tg.pgid == tgid) {
        return Err(Errno::EPERM);
    }
    let tg = procs.thread_group_mut(tgid).ok_or(Errno::ESRCH)?;
    tg.pgid = tgid;
    tg.sid = tgid;
    tg.terminal = None;
    Ok(u64::from(tgid.get()))
}

/// Linux `setpgid(pid, pgid)` (syscall 109).
///
/// Moves the caller, or a child that has not run `execve` yet, to process group `pgid` of the same
/// session. A `pgid` of 0 or of the process itself starts a new group. Both arguments of 0 refer
/// to the caller.
pub fn sys_setpgid(
    procs: &mut ProcessTable,
    caller_tid: TaskId,
    pid: i32,
    pgid: i32,
) -> Result<u64, Errno> {
    let caller = procs.process(caller_tid).ok_or(Errno::ESRCH)?.task.tgid;
    // Linux puts `pid` in place of a `pgid` of 0 before it checks the sign.
    if pgid < 0 || (pgid == 0 && pid < 0) {
        return Err(Errno::EINVAL);
    }
    let target = match u32::try_from(pid) {
        Ok(0) => caller,
        Ok(pid) => TaskId::new(pid).ok_or(Errno::ESRCH)?,
        Err(_) => return Err(Errno::ESRCH),
    };
    let sid = procs.sid(caller).ok_or(Errno::ESRCH)?;
    // Only the first thread of a process stands for it.
    let is_thread = procs.process(target).is_some();
    let missing = if is_thread {
        Errno::EINVAL
    } else {
        Errno::ESRCH
    };
    let tg = procs.thread_group(target).ok_or(missing)?;
    if target != caller {
        if tg.ppid != caller {
            return Err(Errno::ESRCH);
        }
        if tg.sid != sid {
            return Err(Errno::EPERM);
        }
        if tg.has_execed {
            return Err(Errno::EACCES);
        }
    }
    if tg.sid == target {
        // A session leader stays in its group.
        return Err(Errno::EPERM);
    }
    let new = TaskId::new(pgid as u32).unwrap_or(target);
    if new != target
        && !procs
            .thread_groups()
            .any(|(_, tg)| tg.pgid == new && tg.sid == sid)
    {
        return Err(Errno::EPERM);
    }
    procs.thread_group_mut(target).ok_or(Errno::ESRCH)?.pgid = new;
    Ok(0)
}

/// Linux `umask(mask)` (syscall 95), delegating to `LX06`'s [`FsContext`].
pub fn sys_umask(fs_ctx: &mut FsContext, mask: u32) -> u64 {
    let old = fs_ctx.umask();
    fs_ctx.set_umask(mask);
    u64::from(old)
}

/// Linux `prlimit64(pid, resource, new_limit, old_limit)` (syscall 302).
#[allow(clippy::too_many_arguments)]
pub fn sys_prlimit64<F: VerifiedFrame>(
    frame: &mut F,
    procs: &ProcessTable,
    misc: &mut MiscProcessState,
    caller_tid: TaskId,
    target_pid: i32,
    resource: u32,
    new_limit_va: u64,
    old_limit_va: u64,
) -> Result<u64, Errno> {
    if (resource as usize) >= RLIM_NLIMITS {
        return Err(Errno::EINVAL);
    }
    let caller_rec = procs.process(caller_tid).ok_or(Errno::ESRCH)?;
    let asid = caller_rec.task.asid();
    let caller_tgid = caller_rec.task.tgid;
    let is_privileged = caller_rec.creds.euid == 0;

    let target_tgid = resolve_target_tgid(procs, caller_tid, target_pid)?;
    if target_tgid != caller_tgid && !is_privileged {
        return Err(Errno::EPERM);
    }

    let current_limits = misc.rlimits(target_tgid);
    let old_limit = current_limits.get(resource)?;

    let parsed_new = if new_limit_va != 0 {
        validate_user_range(new_limit_va, RLIMIT_SIZE)?;
        let mut raw = [0u8; RLIMIT_SIZE];
        frame
            .user_space()
            .copy_from_user(asid, new_limit_va, &mut raw)
            .map_err(Errno::from)?;
        let new_limit = RLimit::from_le_bytes(raw);
        current_limits.validate_set(resource, new_limit, is_privileged)?;
        Some(new_limit)
    } else {
        None
    };

    // Write `old_limit` before mutating state so an `EFAULT` leaves limits unchanged.
    if old_limit_va != 0 {
        validate_user_range(old_limit_va, RLIMIT_SIZE)?;
        frame
            .user_space_mut()
            .copy_to_user(asid, old_limit_va, &old_limit.to_le_bytes())
            .map_err(Errno::from)?;
    }

    if let Some(new_limit) = parsed_new {
        misc.set_rlimit(target_tgid, resource, new_limit, is_privileged)?;
    }
    Ok(0)
}

/// Linux `getrlimit(resource, rlim)` (syscall 97).
pub fn sys_getrlimit<F: VerifiedFrame>(
    frame: &mut F,
    procs: &ProcessTable,
    misc: &MiscProcessState,
    caller_tid: TaskId,
    resource: u32,
    rlim_va: u64,
) -> Result<u64, Errno> {
    if (resource as usize) >= RLIM_NLIMITS {
        return Err(Errno::EINVAL);
    }
    if rlim_va == 0 {
        return Err(Errno::EFAULT);
    }
    let caller_rec = procs.process(caller_tid).ok_or(Errno::ESRCH)?;
    let asid = caller_rec.task.asid();
    let limit = misc.rlimits(caller_rec.task.tgid).get(resource)?;
    validate_user_range(rlim_va, RLIMIT_SIZE)?;
    frame
        .user_space_mut()
        .copy_to_user(asid, rlim_va, &limit.to_le_bytes())
        .map_err(Errno::from)?;
    Ok(0)
}

/// Linux `setrlimit(resource, rlim)` (syscall 160).
pub fn sys_setrlimit<F: VerifiedFrame>(
    frame: &mut F,
    procs: &ProcessTable,
    misc: &mut MiscProcessState,
    caller_tid: TaskId,
    resource: u32,
    rlim_va: u64,
) -> Result<u64, Errno> {
    if (resource as usize) >= RLIM_NLIMITS {
        return Err(Errno::EINVAL);
    }
    if rlim_va == 0 {
        return Err(Errno::EFAULT);
    }
    sys_prlimit64(frame, procs, misc, caller_tid, 0, resource, rlim_va, 0)
}

// ---------------------------------------------------------------------------
// sysinfo (99) and getcpu (309)
// ---------------------------------------------------------------------------

/// Linux x86-64 `struct sysinfo` (112 bytes, little-endian).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SysInfo {
    pub uptime: i64,
    pub loads: [u64; 3],
    pub totalram: u64,
    pub freeram: u64,
    pub sharedram: u64,
    pub bufferram: u64,
    pub totalswap: u64,
    pub freeswap: u64,
    pub procs: u16,
    pub pad: u16,
    pub totalhigh: u64,
    pub freehigh: u64,
    pub mem_unit: u32,
}

const _: () = assert!(size_of::<SysInfo>() == SYSINFO_SIZE);

impl SysInfo {
    /// Builds a [`SysInfo`] snapshot with `mem_unit = 1` and zero swap.
    pub const fn from_metrics(
        monotonic_ns: u64,
        total_ram_bytes: u64,
        free_ram_bytes: u64,
        proc_count: usize,
    ) -> Self {
        let uptime = (monotonic_ns / NSEC_PER_SEC) as i64;
        let procs = if proc_count > u16::MAX as usize {
            u16::MAX
        } else {
            proc_count as u16
        };
        Self {
            uptime,
            loads: [0; 3],
            totalram: total_ram_bytes,
            freeram: free_ram_bytes,
            sharedram: 0,
            bufferram: 0,
            totalswap: 0,
            freeswap: 0,
            procs,
            pad: 0,
            totalhigh: 0,
            freehigh: 0,
            mem_unit: 1,
        }
    }

    /// Encodes this [`SysInfo`] into the exact 112-byte Linux x86-64 wire layout.
    pub fn to_le_bytes(&self) -> [u8; SYSINFO_SIZE] {
        let mut out = [0u8; SYSINFO_SIZE];
        out[0..8].copy_from_slice(&self.uptime.to_le_bytes());
        out[8..16].copy_from_slice(&self.loads[0].to_le_bytes());
        out[16..24].copy_from_slice(&self.loads[1].to_le_bytes());
        out[24..32].copy_from_slice(&self.loads[2].to_le_bytes());
        out[32..40].copy_from_slice(&self.totalram.to_le_bytes());
        out[40..48].copy_from_slice(&self.freeram.to_le_bytes());
        out[48..56].copy_from_slice(&self.sharedram.to_le_bytes());
        out[56..64].copy_from_slice(&self.bufferram.to_le_bytes());
        out[64..72].copy_from_slice(&self.totalswap.to_le_bytes());
        out[72..80].copy_from_slice(&self.freeswap.to_le_bytes());
        out[80..82].copy_from_slice(&self.procs.to_le_bytes());
        out[82..84].copy_from_slice(&self.pad.to_le_bytes());
        // offset 84..88: alignment padding before `totalhigh`
        out[88..96].copy_from_slice(&self.totalhigh.to_le_bytes());
        out[96..104].copy_from_slice(&self.freehigh.to_le_bytes());
        out[104..108].copy_from_slice(&self.mem_unit.to_le_bytes());
        // offset 108..112: trailing struct padding
        out
    }
}

/// Linux `sysinfo(info)` (syscall 99).
pub fn sys_sysinfo<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    info_va: u64,
    total_ram_bytes: u64,
    free_ram_bytes: u64,
    proc_count: usize,
) -> Result<u64, Errno> {
    if info_va == 0 {
        return Err(Errno::EFAULT);
    }
    let info = SysInfo::from_metrics(
        frame.monotonic_ns(),
        total_ram_bytes,
        free_ram_bytes,
        proc_count,
    );
    let bytes = info.to_le_bytes();
    validate_user_range(info_va, bytes.len())?;
    frame
        .user_space_mut()
        .copy_to_user(asid, info_va, &bytes)
        .map_err(Errno::from)?;
    Ok(0)
}

/// Linux `getcpu(cpu, node, tcache)` (syscall 309).
///
/// This is for callers on CPU `0`. There is only NUMA node `0` (design §4.2).
pub fn sys_getcpu<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    cpu_va: u64,
    node_va: u64,
    tcache_va: u64,
) -> Result<u64, Errno> {
    sys_getcpu_with_id(frame, asid, cpu_va, node_va, tcache_va, 0, 0)
}

/// Like [`sys_getcpu`], writing explicit `(cpu_id, node_id)` values when pointers are non-null.
pub fn sys_getcpu_with_id<F: VerifiedFrame>(
    frame: &mut F,
    asid: u16,
    cpu_va: u64,
    node_va: u64,
    _tcache_va: u64,
    cpu_id: u32,
    node_id: u32,
) -> Result<u64, Errno> {
    if cpu_va != 0 {
        validate_user_range(cpu_va, size_of::<u32>())?;
    }
    if node_va != 0 {
        validate_user_range(node_va, size_of::<u32>())?;
    }

    let mut saved_cpu = [0u8; 4];
    if cpu_va != 0 {
        frame
            .user_space()
            .copy_from_user(asid, cpu_va, &mut saved_cpu)
            .map_err(Errno::from)?;
    }

    if cpu_va != 0 {
        frame
            .user_space_mut()
            .copy_to_user(asid, cpu_va, &cpu_id.to_le_bytes())
            .map_err(Errno::from)?;
    }

    if node_va != 0 {
        if let Err(err) = frame
            .user_space_mut()
            .copy_to_user(asid, node_va, &node_id.to_le_bytes())
            .map_err(Errno::from)
        {
            if cpu_va != 0 {
                let _ = frame
                    .user_space_mut()
                    .copy_to_user(asid, cpu_va, &saved_cpu);
            }
            return Err(err);
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Virtual / pseudo files: /dev/* and /proc/*
// ---------------------------------------------------------------------------

/// Bounded UTF-8/byte buffer implementing [`core::fmt::Write`] without unbounded allocation.
struct BoundedBuf {
    data: Vec<u8>,
    cap: usize,
}

impl BoundedBuf {
    fn new(cap: usize) -> Self {
        Self {
            data: Vec::new(),
            cap,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), fmt::Error> {
        let remaining = self.cap.saturating_sub(self.data.len());
        if bytes.len() > remaining {
            return Err(fmt::Error);
        }
        self.data.extend_from_slice(bytes);
        Ok(())
    }

    fn push_bytes_trunc(&mut self, bytes: &[u8]) {
        let remaining = self.cap.saturating_sub(self.data.len());
        let take = bytes.len().min(remaining);
        self.data.extend_from_slice(&bytes[..take]);
    }

    fn into_vec(self) -> Vec<u8> {
        self.data
    }
}

impl fmt::Write for BoundedBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes())
    }
}

/// Canonical virtual node identifier under `/dev` and `/proc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PseudoNode {
    /// `/dev`
    DevDir,
    /// `/dev/null` (`1:3`)
    DevNull,
    /// `/dev/zero` (`1:5`)
    DevZero,
    /// `/dev/random` (`1:8`)
    DevRandom,
    /// `/dev/urandom` (`1:9`)
    DevUrandom,
    /// `/dev/tty` (`5:0`), the controlling terminal of whoever opens it
    DevTty,
    /// `/dev/ptmx` and `/dev/pts/ptmx` (`5:2`), which give a new pseudo-terminal
    DevPtmx,
    /// `/dev/pts`
    DevPtsDir,
    /// `/dev/pts/<n>` (`136:<n>`)
    DevPts(u32),
    /// `/dev/fd`, a symlink to `/proc/self/fd`
    DevFd,
    /// `/dev/stdin`, `/dev/stdout` or `/dev/stderr`, a symlink to `/proc/self/fd/<n>`
    DevStd(i32),
    /// `/proc`
    ProcDir,
    /// `/proc/self`, a symlink to the directory of the process that reads it
    ProcSelf,
    /// `/proc/thread-self`, the same for the thread
    ProcThreadSelf,
    /// A file in `/proc/<pid>` or `/proc/<pid>/task/<tid>`
    Process(ProcTask, ProcessFile),
    /// `/proc/loadavg`
    ProcLoadavg,
    /// `/proc/stat`
    ProcStat,
    /// `/proc/meminfo`
    ProcMeminfo,
    /// `/proc/cpuinfo`
    ProcCpuinfo,
    /// `/proc/uptime`
    ProcUptime,
    /// `/proc/version`
    ProcVersion,
    /// `/proc/vmstat`
    ProcVmstat,
    /// `/proc/mounts`, a link to the file of the current process
    ProcMounts,
    /// `/proc/sys`
    ProcSysDir,
    /// `/proc/sys/kernel`
    ProcSysKernelDir,
    /// A file in `/proc/sys/kernel`
    ProcSysKernel(KernelParameter),
    /// `/proc/sys/kernel/random`
    ProcSysKernelRandomDir,
    /// `/proc/sys/kernel/random/boot_id`
    ProcSysKernelRandomBootId,
    /// `/proc/sys/vm`
    ProcSysVmDir,
    /// `/proc/sys/vm/overcommit_memory`
    ProcSysVmOvercommitMemory,
}

impl PseudoNode {
    /// Returns `true` if this node is a virtual directory.
    pub const fn is_dir(self) -> bool {
        match self {
            Self::DevDir
            | Self::DevPtsDir
            | Self::ProcDir
            | Self::ProcSysDir
            | Self::ProcSysKernelDir
            | Self::ProcSysKernelRandomDir
            | Self::ProcSysVmDir => true,
            Self::Process(_, file) => file.is_dir(),
            _ => false,
        }
    }

    /// Returns the path of this directory, or `None` if this node is not a directory.
    pub fn dir_path(self) -> Option<Vec<u8>> {
        let path: &[u8] = match self {
            Self::DevDir => b"/dev",
            Self::DevPtsDir => b"/dev/pts",
            Self::ProcDir => b"/proc",
            Self::ProcSysDir => b"/proc/sys",
            Self::ProcSysKernelDir => b"/proc/sys/kernel",
            Self::ProcSysKernelRandomDir => b"/proc/sys/kernel/random",
            Self::ProcSysVmDir => b"/proc/sys/vm",
            Self::Process(task, file) => {
                let name: &[u8] = match file {
                    ProcessFile::Dir => b"",
                    ProcessFile::FdDir => b"/fd",
                    ProcessFile::TaskDir => b"/task",
                    _ => return None,
                };
                return Some([&task.path(), name].concat());
            }
            _ => return None,
        };
        Some(path.to_vec())
    }

    /// Returns the path of this node.
    pub fn path(self) -> Option<Vec<u8>> {
        let dir = parent_dir(self);
        let mut path = TextWindow::all();
        path.push(&dir.dir_path()?);
        match self {
            _ if self.is_dir() => return self.dir_path(),
            Self::DevPts(number) => {
                let _ = write!(path, "/{number}");
            }
            Self::Process(_, ProcessFile::FdLink(fd)) => {
                let _ = write!(path, "/{fd}");
            }
            _ => {
                let entries = pseudo_dir_entries(dir, &[]).ok()?;
                let entry = entries.into_iter().find(|entry| entry.node == self)?;
                path.push(b"/");
                path.push(&entry.name);
            }
        }
        Some(path.into_text())
    }

    /// Returns `true` if this node is a virtual symlink.
    pub const fn is_symlink(self) -> bool {
        match self {
            Self::DevFd | Self::DevStd(_) => true,
            Self::ProcMounts | Self::ProcSelf | Self::ProcThreadSelf => true,
            Self::Process(_, file) => file.is_link(),
            _ => false,
        }
    }

    /// Returns `true` if this node is a symlink that always leads to a directory.
    pub const fn is_dir_link(self) -> bool {
        matches!(self, Self::DevFd | Self::ProcSelf | Self::ProcThreadSelf)
    }

    /// Returns `true` if this node is a character device under `/dev`.
    pub const fn is_chr(self) -> bool {
        matches!(
            self,
            Self::DevNull | Self::DevZero | Self::DevRandom | Self::DevUrandom
        ) || self.is_terminal()
    }

    /// Returns `true` if opening this node opens an end of a pseudo-terminal.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::DevTty | Self::DevPtmx | Self::DevPts(_))
    }

    /// Returns `true` if this node belongs to `/proc`.
    pub const fn is_proc(self) -> bool {
        !self.is_chr()
            && !matches!(
                self,
                Self::DevDir | Self::DevPtsDir | Self::DevFd | Self::DevStd(_)
            )
    }

    /// Returns `true` if writes are permitted on this node.
    pub const fn is_writable(self) -> bool {
        self.is_chr() || matches!(self, Self::Process(_, ProcessFile::Comm))
    }

    /// Returns the character device `(major, minor)` pair, or `(0, 0)` for non-devices.
    pub const fn rdev(self) -> (u32, u32) {
        match self {
            Self::DevNull => DEV_NULL_RDEV,
            Self::DevZero => DEV_ZERO_RDEV,
            Self::DevRandom => DEV_RANDOM_RDEV,
            Self::DevUrandom => DEV_URANDOM_RDEV,
            Self::DevTty => DEV_TTY_RDEV,
            Self::DevPtmx => DEV_PTMX_RDEV,
            Self::DevPts(index) => (PTS_MAJOR, index),
            _ => (0, 0),
        }
    }

    /// Returns the virtual filesystem `(major, minor)` backing device pair.
    pub const fn dev(self) -> (u32, u32) {
        if self.is_proc() {
            (PSEUDO_DEV_MAJOR, PROCFS_DEV_MINOR)
        } else {
            (PSEUDO_DEV_MAJOR, DEVFS_DEV_MINOR)
        }
    }

    /// Returns the POSIX `st_mode` / `stx_mode` bitmask for this node.
    pub const fn mode(self) -> u32 {
        if matches!(self, Self::DevPts(_)) {
            S_IFCHR | 0o620
        } else if let Self::Process(_, file) = self {
            file.mode()
        } else if self.is_chr() {
            S_IFCHR | 0o666
        } else if self.is_dir() {
            S_IFDIR | 0o555
        } else if self.is_symlink() {
            S_IFLNK | 0o777
        } else {
            S_IFREG | 0o444
        }
    }

    /// Returns the Linux `d_type` byte for directory listings.
    pub const fn d_type(self) -> u8 {
        if self.is_chr() {
            DT_CHR
        } else if self.is_dir() {
            DT_DIR
        } else if self.is_symlink() {
            DT_LNK
        } else {
            DT_REG
        }
    }

    /// Returns a deterministic synthetic inode number for this node.
    pub const fn ino(self) -> u64 {
        const BASE: u64 = 0x7000_0000_0000_0000;
        match self {
            Self::DevDir => BASE + 1,
            Self::DevNull => BASE + 2,
            Self::DevZero => BASE + 3,
            Self::DevRandom => BASE + 4,
            Self::DevUrandom => BASE + 5,
            Self::DevTty => BASE + 6,
            Self::DevPtmx => BASE + 7,
            Self::DevPtsDir => BASE + 8,
            Self::DevFd => BASE + 9,
            Self::DevStd(fd) => BASE + 10 + (fd as u64),
            Self::ProcDir => BASE + 100,
            Self::ProcSelf => BASE + 101,
            Self::ProcThreadSelf => BASE + 102,
            Self::ProcLoadavg => BASE + 118,
            Self::ProcStat => BASE + 119,
            Self::ProcMeminfo => BASE + 120,
            Self::ProcCpuinfo => BASE + 121,
            Self::ProcUptime => BASE + 122,
            Self::ProcVersion => BASE + 123,
            Self::ProcVmstat => BASE + 126,
            Self::ProcMounts => BASE + 127,
            Self::ProcSysKernel(parameter) => BASE + 140 + parameter as u64,
            Self::ProcSysDir => BASE + 130,
            Self::ProcSysKernelDir => BASE + 131,
            Self::ProcSysKernelRandomDir => BASE + 132,
            Self::ProcSysKernelRandomBootId => BASE + 133,
            Self::ProcSysVmDir => BASE + 134,
            Self::ProcSysVmOvercommitMemory => BASE + 135,
            Self::DevPts(index) => BASE + 0x0200_0000_0000 + (index as u64),
            Self::Process(ProcTask { tgid, tid }, file) => {
                const PROCESSES: u64 = 0x7100_0000_0000_0000;
                const THREADS: u64 = 0x7200_0000_0000_0000;
                let (base, id) = match tid {
                    Some(tid) => (THREADS, tid),
                    None => (PROCESSES, tgid),
                };
                base + ((id.get() as u64) << 25) + file.number()
            }
        }
    }
}

/// A file in `/proc/sys/kernel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelParameter {
    /// The name of the host, as in `uname`
    Hostname,
    /// The release of the kernel, as in `uname`
    Osrelease,
    /// `Linux`
    Ostype,
    /// One more than the highest ID of a process
    PidMax,
    /// When the kernel was built and how, as in `uname`
    Version,
}

impl KernelParameter {
    const NAMED: [(&'static [u8], Self); 5] = [
        (b"hostname", Self::Hostname),
        (b"osrelease", Self::Osrelease),
        (b"ostype", Self::Ostype),
        (b"pid_max", Self::PidMax),
        (b"version", Self::Version),
    ];
}

/// Result of classifying a path against the virtual `/dev` and `/proc` mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PseudoPathMatch {
    /// Path does not belong to `/dev` or `/proc`; caller should fall through to SnapFS `FsOps`.
    NotPseudo,
    /// Path matched a valid virtual node.
    Node(PseudoNode),
    /// The path goes on behind a link of a process, such as `/proc/self/cwd`. `names` is how many
    /// names of the normalized path lead to the link.
    BehindLink {
        task: ProcTask,
        link: ProcessFile,
        names: usize,
    },
    /// Path falls under `/dev` or `/proc`, but no such entry exists (`ENOENT`).
    MissingInPseudo,
}

/// Parses a strictly canonical non-negative ASCII decimal name (`"0"` or `[1-9][0-9]*`).
fn parse_canonical_number(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    i32::try_from(val).ok()
}

/// Returns what `rest` stands for in the directory of `task`, which `names` names lead to.
fn resolve_process_path(
    task: ProcTask,
    names: usize,
    rest: &[&[u8]],
    trailing_slash: bool,
) -> PseudoPathMatch {
    let (file, behind) = match *rest {
        [] => (ProcessFile::Dir, rest),
        [b"fd", fd, ref behind @ ..] => match parse_canonical_number(fd) {
            Some(fd) => (ProcessFile::FdLink(fd), behind),
            None => return PseudoPathMatch::MissingInPseudo,
        },
        [b"task", tid, ref behind @ ..] if task.tid.is_none() => {
            let Some(tid) = parse_task_id(tid) else {
                return PseudoPathMatch::MissingInPseudo;
            };
            let task = ProcTask {
                tid: Some(tid),
                ..task
            };
            return resolve_process_path(task, names + 2, behind, trailing_slash);
        }
        [name, ref behind @ ..] => {
            let mut files = ProcessFile::NAMED.iter();
            match files.find(|&&(file_name, _)| file_name == name) {
                Some(&(_, ProcessFile::TaskDir)) if task.tid.is_some() => {
                    return PseudoPathMatch::MissingInPseudo;
                }
                Some(&(_, file)) => (file, behind),
                None => return PseudoPathMatch::MissingInPseudo,
            }
        }
    };
    if file.is_link() && (trailing_slash || !behind.is_empty()) {
        PseudoPathMatch::BehindLink {
            task,
            link: file,
            names: names + rest.len() - behind.len(),
        }
    } else if behind.is_empty() {
        PseudoPathMatch::Node(PseudoNode::Process(task, file))
    } else {
        PseudoPathMatch::MissingInPseudo
    }
}

fn parse_task_id(name: &[u8]) -> Option<TaskId> {
    TaskId::new(u32::try_from(parse_canonical_number(name)?).ok()?)
}

/// Normalizes an absolute path and classifies whether it falls inside `/dev` or `/proc`.
///
/// `/proc/self`, `/proc/thread-self` and `/dev/fd` are those of the thread `reader`. This doesn't
/// check whether the process in a path exists.
///
/// Paths can have any length and depth. Those with more than [`PSEUDO_MAX_COMPONENTS`] names inside
/// of `/dev` or `/proc` match no node, so a directory tree in `/dev/shm` can be as deep as any other.
///
/// Enforces exact component boundary matching so paths like `/proc/self2`, `/proc2/meminfo`,
/// or `/dev2/null` never alias `/proc/self`, `/proc`, or `/dev`. Returns [`Errno::ENOTDIR`] if a
/// trailing slash targets a non-directory pseudo node.
pub fn resolve_pseudo_path(path: &[u8], reader: ProcTask) -> Result<PseudoPathMatch, Errno> {
    if path.is_empty() || path[0] != b'/' {
        return Ok(PseudoPathMatch::NotPseudo);
    }

    // Fast path: if no segment equals `dev` or `proc`, the normalized path can never enter the
    // pseudo mounts regardless of length, depth, or embedded `..` segments.
    let mut mentions_pseudo = false;
    for seg in path.split(|&b| b == b'/') {
        if seg == b"dev" || seg == b"proc" {
            mentions_pseudo = true;
            break;
        }
    }
    if !mentions_pseudo {
        return Ok(PseudoPathMatch::NotPseudo);
    }

    let trailing_slash = path.len() > 1 && path.ends_with(b"/");
    let mut parts: [&[u8]; PSEUDO_MAX_COMPONENTS] = [&[]; PSEUDO_MAX_COMPONENTS];
    let mut depth = 0usize;

    for seg in path.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth < PSEUDO_MAX_COMPONENTS {
            parts[depth] = seg;
        }
        depth += 1;
    }

    if depth == 0 || (parts[0] != b"dev" && parts[0] != b"proc") {
        return Ok(PseudoPathMatch::NotPseudo);
    }

    if path.contains(&0) {
        return Err(Errno::EINVAL);
    }
    let own_process = ProcTask::process(reader.tgid);
    let names = &parts[..depth.min(PSEUDO_MAX_COMPONENTS)];
    let of_process = match *names {
        [b"dev", b"fd", ..] if names.len() > 2 || trailing_slash => Some(resolve_process_path(
            own_process,
            1,
            &names[1..],
            trailing_slash,
        )),
        [b"proc", b"self", ref rest @ ..] if !rest.is_empty() || trailing_slash => {
            Some(resolve_process_path(own_process, 2, rest, trailing_slash))
        }
        [b"proc", b"thread-self", ref rest @ ..] if !rest.is_empty() || trailing_slash => {
            Some(resolve_process_path(reader, 2, rest, trailing_slash))
        }
        [b"proc", pid, ref rest @ ..] => parse_task_id(pid)
            .map(|pid| resolve_process_path(ProcTask::process(pid), 2, rest, trailing_slash)),
        _ => None,
    };
    // Behind a link, the limits are those of the directory that it leads to.
    if let Some(found @ PseudoPathMatch::BehindLink { .. }) = of_process {
        return Ok(found);
    }
    if names
        .iter()
        .any(|name| name.len() > snapfs_core::MAX_DIR_NAME_LEN)
    {
        return Err(Errno::ENAMETOOLONG);
    }

    let matched = match names {
        _ if of_process.is_some() => of_process.unwrap_or(PseudoPathMatch::MissingInPseudo),
        [b"dev"] => PseudoPathMatch::Node(PseudoNode::DevDir),
        [b"dev", b"null"] => PseudoPathMatch::Node(PseudoNode::DevNull),
        [b"dev", b"zero"] => PseudoPathMatch::Node(PseudoNode::DevZero),
        [b"dev", b"random"] => PseudoPathMatch::Node(PseudoNode::DevRandom),
        [b"dev", b"urandom"] => PseudoPathMatch::Node(PseudoNode::DevUrandom),
        [b"dev", b"tty"] => PseudoPathMatch::Node(PseudoNode::DevTty),
        [b"dev", b"ptmx"] | [b"dev", b"pts", b"ptmx"] => PseudoPathMatch::Node(PseudoNode::DevPtmx),
        [b"dev", b"pts"] => PseudoPathMatch::Node(PseudoNode::DevPtsDir),
        [b"dev", b"fd"] => PseudoPathMatch::Node(PseudoNode::DevFd),
        [b"dev", b"stdin"] => PseudoPathMatch::Node(PseudoNode::DevStd(0)),
        [b"dev", b"stdout"] => PseudoPathMatch::Node(PseudoNode::DevStd(1)),
        [b"dev", b"stderr"] => PseudoPathMatch::Node(PseudoNode::DevStd(2)),
        [b"dev", b"pts", index] => match parse_canonical_number(index) {
            Some(index) => PseudoPathMatch::Node(PseudoNode::DevPts(index as u32)),
            None => PseudoPathMatch::MissingInPseudo,
        },
        [b"proc"] => PseudoPathMatch::Node(PseudoNode::ProcDir),
        [b"proc", b"self"] => PseudoPathMatch::Node(PseudoNode::ProcSelf),
        [b"proc", b"thread-self"] => PseudoPathMatch::Node(PseudoNode::ProcThreadSelf),
        [b"proc", b"loadavg"] => PseudoPathMatch::Node(PseudoNode::ProcLoadavg),
        [b"proc", b"stat"] => PseudoPathMatch::Node(PseudoNode::ProcStat),
        [b"proc", b"meminfo"] => PseudoPathMatch::Node(PseudoNode::ProcMeminfo),
        [b"proc", b"cpuinfo"] => PseudoPathMatch::Node(PseudoNode::ProcCpuinfo),
        [b"proc", b"uptime"] => PseudoPathMatch::Node(PseudoNode::ProcUptime),
        [b"proc", b"version"] => PseudoPathMatch::Node(PseudoNode::ProcVersion),
        [b"proc", b"mounts"] => PseudoPathMatch::Node(PseudoNode::ProcMounts),
        [b"proc", b"vmstat"] => PseudoPathMatch::Node(PseudoNode::ProcVmstat),
        [b"proc", b"sys"] => PseudoPathMatch::Node(PseudoNode::ProcSysDir),
        [b"proc", b"sys", b"kernel"] => PseudoPathMatch::Node(PseudoNode::ProcSysKernelDir),
        [b"proc", b"sys", b"kernel", b"random"] => {
            PseudoPathMatch::Node(PseudoNode::ProcSysKernelRandomDir)
        }
        [b"proc", b"sys", b"kernel", b"random", b"boot_id"] => {
            PseudoPathMatch::Node(PseudoNode::ProcSysKernelRandomBootId)
        }
        [b"proc", b"sys", b"kernel", parameter] => {
            let mut named = KernelParameter::NAMED.iter();
            match named.find(|&&(name, _)| name == *parameter) {
                Some(&(_, found)) => PseudoPathMatch::Node(PseudoNode::ProcSysKernel(found)),
                None => PseudoPathMatch::MissingInPseudo,
            }
        }
        [b"proc", b"sys", b"vm"] => PseudoPathMatch::Node(PseudoNode::ProcSysVmDir),
        [b"proc", b"sys", b"vm", b"overcommit_memory"] => {
            PseudoPathMatch::Node(PseudoNode::ProcSysVmOvercommitMemory)
        }
        [b"dev" | b"proc", ..] => PseudoPathMatch::MissingInPseudo,

        _ => PseudoPathMatch::NotPseudo,
    };

    if trailing_slash {
        if let PseudoPathMatch::Node(node) = matched {
            if !node.is_dir() {
                return Err(Errno::ENOTDIR);
            }
        }
    }
    Ok(matched)
}

/// What the files of `/proc` show that aren't about one process.
#[derive(Clone, Debug)]
pub struct SystemView<'a> {
    /// The memory for programs and file pages.
    pub memory: &'a FrameAllocator,
    /// Time since the kernel started, and how much of it programs have run on each CPU.
    pub monotonic_ns: u64,
    pub busy_ns: &'a [u64],
    /// When the kernel started, since 1970.
    pub boot_ns: u64,
    /// How many threads there are, and how many of them could run now.
    pub threads: usize,
    pub running: usize,
    /// ID of the newest process or thread.
    pub last_id: u32,
    pub uts: &'a UtsName,
    pub boot_id: [u8; 16],
}

impl SystemView<'_> {
    /// How long each CPU has run no program.
    fn idle_ns(&self) -> impl Iterator<Item = u64> + '_ {
        let busy_ns = self.busy_ns.iter();
        busy_ns.map(|&busy_ns| self.monotonic_ns.saturating_sub(busy_ns))
    }
}

/// Formats a default target string for `/proc/self/fd/<fd>` when no explicit path is recorded.
pub(crate) fn default_fd_target(desc: &OpenFileDesc<OfdKind>) -> Vec<u8> {
    let mut buf = BoundedBuf::new(PSEUDO_MAX_PATH_LEN);
    match desc.kind {
        OfdKind::Stdin => buf.push_bytes_trunc(b"/dev/stdin"),
        OfdKind::Stdout => buf.push_bytes_trunc(b"/dev/stdout"),
        OfdKind::Stderr => buf.push_bytes_trunc(b"/dev/stderr"),
        OfdKind::Pipe(id) => {
            let _ = write!(buf, "pipe:[{}]", id.get());
        }
        OfdKind::EventFd(_) => buf.push_bytes_trunc(b"anon_inode:[eventfd]"),
        OfdKind::TimerFd(_) => buf.push_bytes_trunc(b"anon_inode:[timerfd]"),
        OfdKind::Inotify(_) => buf.push_bytes_trunc(b"anon_inode:inotify"),
        OfdKind::Pty(PtyEnd { index, side }) => match side {
            PtySide::Master => buf.push_bytes_trunc(b"/dev/ptmx"),
            PtySide::Slave => {
                let _ = write!(buf, "/dev/pts/{index}");
            }
        },
        OfdKind::Epoll(_) => buf.push_bytes_trunc(b"anon_inode:[eventpoll]"),
        OfdKind::Socket(id) | OfdKind::Unix(id) => {
            let _ = write!(buf, "socket:[{}]", id.get());
        }
        OfdKind::File(h) => {
            let _ = write!(buf, "snapfs:file:[{}]", h.id.get());
        }
        OfdKind::Dir(h) => {
            let _ = write!(buf, "snapfs:dir:[{}]", h.id.get());
        }
        OfdKind::Custom(id) => {
            let _ = write!(buf, "anon_inode:[{}]", id.get());
        }
    }
    buf.into_vec()
}

/// Renders the text of a `/proc` file that isn't about one process.
pub fn render_proc_node(
    node: PseudoNode,
    system: &SystemView<'_>,
    out: &mut TextWindow,
) -> Result<(), Errno> {
    match node {
        PseudoNode::ProcMeminfo => {
            let memory = system.memory;
            let kb = |pages| pages as u64 * PAGE_SIZE / 1024;
            let _ = writeln!(out, "MemTotal:       {} kB", kb(memory.total_pages()));
            let _ = writeln!(out, "MemFree:        {} kB", kb(memory.free_pages()));
            let _ = writeln!(out, "MemAvailable:   {} kB", kb(memory.available_pages()));
            let _ = writeln!(out, "Buffers:        0 kB");
            let _ = writeln!(out, "Cached:         {} kB", kb(memory.cached_pages()));
            let _ = writeln!(out, "SwapTotal:      0 kB");
            let _ = writeln!(out, "SwapFree:       0 kB");
        }
        PseudoNode::ProcCpuinfo => {
            let count = system.busy_ns.len();
            for cpu in 0..count {
                let _ = writeln!(out, "processor\t: {cpu}");
                let _ = writeln!(out, "vendor_id\t: SkyuOS");
                let _ = writeln!(out, "model name\t: SkyuOS vCPU");
                let _ = writeln!(out, "physical id\t: 0");
                let _ = writeln!(out, "siblings\t: {count}");
                let _ = writeln!(out, "core id\t\t: {cpu}");
                let _ = writeln!(out, "cpu cores\t: {count}");
                let _ = writeln!(out, "flags\t\t: fpu sse sse2 sse4_1 sse4_2 x2apic rdrand");
                let _ = writeln!(out);
            }
        }
        PseudoNode::ProcUptime => {
            let idle_ns = system.idle_ns().sum::<u64>();
            let [up, idle] = [system.monotonic_ns, idle_ns].map(|ns| ns / 10_000_000);
            let _ = writeln!(
                out,
                "{}.{:02} {}.{:02}",
                up / 100,
                up % 100,
                idle / 100,
                idle % 100
            );
        }
        PseudoNode::ProcLoadavg => {
            // The kernel doesn't measure the load over time.
            let _ = writeln!(
                out,
                "0.00 0.00 0.00 {}/{} {}",
                system.running, system.threads, system.last_id
            );
        }
        PseudoNode::ProcStat => {
            let ticks = |ns: u64| ns / 10_000_000;
            let busy = ticks(system.busy_ns.iter().sum());
            let idle = ticks(system.idle_ns().sum());
            let _ = writeln!(out, "cpu  {busy} 0 0 {idle} 0 0 0 0 0 0");
            for (cpu, (&busy, idle)) in system.busy_ns.iter().zip(system.idle_ns()).enumerate() {
                let (busy, idle) = (ticks(busy), ticks(idle));
                let _ = writeln!(out, "cpu{cpu} {busy} 0 0 {idle} 0 0 0 0 0 0");
            }
            let _ = writeln!(out, "intr 0\nctxt 0");
            let _ = writeln!(out, "btime {}", system.boot_ns / NSEC_PER_SEC);
            let _ = writeln!(out, "processes {}", system.last_id);
            let _ = writeln!(out, "procs_running {}\nprocs_blocked 0", system.running);
        }
        PseudoNode::ProcVersion => {
            let sysname =
                core::str::from_utf8(uts_field_bytes(&system.uts.sysname)).unwrap_or("Linux");
            let release = core::str::from_utf8(uts_field_bytes(&system.uts.release))
                .unwrap_or("6.12.0-skyuos");
            let version = core::str::from_utf8(uts_field_bytes(&system.uts.version))
                .unwrap_or("#1 SMP SkyuOS");
            let _ = writeln!(out, "{sysname} version {release} (skyuos) {version}");
        }
        PseudoNode::ProcVmstat => {
            let free_pages = system.memory.free_pages();
            let _ = writeln!(out, "nr_free_pages {free_pages}");
            let _ = writeln!(out, "pgpgin 0\npgpgout 0\npswpin 0\npswpout 0");
        }
        PseudoNode::ProcSysKernel(parameter) => {
            let field = match parameter {
                KernelParameter::Hostname => &system.uts.nodename,
                KernelParameter::Osrelease => &system.uts.release,
                KernelParameter::Ostype => &system.uts.sysname,
                KernelParameter::Version => &system.uts.version,
                KernelParameter::PidMax => {
                    let _ = writeln!(out, "{PID_MAX}");
                    return Ok(());
                }
            };
            out.push(uts_field_bytes(field));
            out.push(b"\n");
        }
        PseudoNode::ProcSysKernelRandomBootId => {
            let b = &system.boot_id;
            let _ = writeln!(
                out,
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                b[0], b[1], b[2], b[3],
                b[4], b[5],
                b[6], b[7],
                b[8], b[9],
                b[10], b[11], b[12], b[13], b[14], b[15]
            );
        }
        PseudoNode::ProcSysVmOvercommitMemory => {
            let _ = writeln!(out, "0");
        }
        _ if node.is_dir() => return Err(Errno::EISDIR),
        _ => return Err(Errno::EINVAL),
    }
    Ok(())
}

/// Returns the target of a symlink in `/dev`, or `None` if `node` is something else.
fn dev_link_target(node: PseudoNode) -> Option<&'static [u8]> {
    match node {
        PseudoNode::DevFd => Some(b"/proc/self/fd"),
        PseudoNode::DevStd(0) => Some(b"/proc/self/fd/0"),
        PseudoNode::DevStd(1) => Some(b"/proc/self/fd/1"),
        PseudoNode::DevStd(_) => Some(b"/proc/self/fd/2"),
        _ => None,
    }
}

/// Returns the full path that a symlink outside the directories of the processes leads to, or
/// `None` if `node` is something else. `reader` is the thread that asks.
pub(crate) fn fixed_link_target(node: PseudoNode, reader: ProcTask) -> Option<Vec<u8>> {
    match node {
        PseudoNode::ProcSelf => Some(ProcTask::process(reader.tgid).path()),
        PseudoNode::ProcThreadSelf => Some(reader.path()),
        PseudoNode::ProcMounts => Some(b"/proc/self/mounts".to_vec()),
        _ => dev_link_target(node).map(<[u8]>::to_vec),
    }
}

/// Builds a [`Statx`] record for a [`PseudoNode`].
pub fn statx_for_pseudo_node(node: PseudoNode) -> Statx {
    let (dev_major, dev_minor) = node.dev();
    let (rdev_major, rdev_minor) = node.rdev();
    let zero_ts = StatxTimestamp {
        tv_sec: 0,
        tv_nsec: 0,
        reserved: 0,
    };
    // Links in `/proc` have no size, except those to open files.
    let size = match node {
        PseudoNode::Process(_, ProcessFile::FdLink(_)) => 64,
        _ => dev_link_target(node).map_or(0, |target| target.len() as u64),
    };
    let nlink = if node.is_dir() { 2 } else { 1 };
    Statx {
        stx_mask: STATX_BASIC_STATS,
        stx_blksize: PAGE_SIZE as u32,
        stx_attributes: 0,
        stx_nlink: nlink,
        stx_uid: 0,
        stx_gid: 0,
        stx_mode: node.mode() as u16,
        stx_ino: node.ino(),
        stx_size: size,
        stx_blocks: 0,
        stx_attributes_mask: 0,
        stx_atime: zero_ts,
        stx_btime: zero_ts,
        stx_ctime: zero_ts,
        stx_mtime: zero_ts,
        stx_rdev_major: rdev_major,
        stx_rdev_minor: rdev_minor,
        stx_dev_major: dev_major,
        stx_dev_minor: dev_minor,
    }
}

/// An entry of a virtual directory.
struct PseudoDirEntry {
    /// Where the entry is in the directory. `lseek` uses the same numbers.
    position: u64,
    name: Vec<u8>,
    node: PseudoNode,
}

/// Lists the entries of a virtual directory behind `.` and `..`, in the order of their positions.
///
/// `numbers` are the names that are numbers, in ascending order. An entry of them keeps its
/// position if others come and go.
fn pseudo_dir_entries(node: PseudoNode, numbers: &[u32]) -> Result<Vec<PseudoDirEntry>, Errno> {
    /// Position of the entry `0`, behind the entries with a fixed name.
    const NUMBERS_START: u64 = 256;
    let named: Vec<(&[u8], PseudoNode)> = match node {
        PseudoNode::DevDir => vec![
            (b"null", PseudoNode::DevNull),
            (b"zero", PseudoNode::DevZero),
            (b"random", PseudoNode::DevRandom),
            (b"urandom", PseudoNode::DevUrandom),
            (b"tty", PseudoNode::DevTty),
            (b"ptmx", PseudoNode::DevPtmx),
            (b"pts", PseudoNode::DevPtsDir),
            (b"fd", PseudoNode::DevFd),
            (b"stdin", PseudoNode::DevStd(0)),
            (b"stdout", PseudoNode::DevStd(1)),
            (b"stderr", PseudoNode::DevStd(2)),
        ],
        PseudoNode::DevPtsDir => vec![(b"ptmx", PseudoNode::DevPtmx)],
        PseudoNode::ProcDir => vec![
            (b"cpuinfo", PseudoNode::ProcCpuinfo),
            (b"loadavg", PseudoNode::ProcLoadavg),
            (b"meminfo", PseudoNode::ProcMeminfo),
            (b"mounts", PseudoNode::ProcMounts),
            (b"self", PseudoNode::ProcSelf),
            (b"stat", PseudoNode::ProcStat),
            (b"sys", PseudoNode::ProcSysDir),
            (b"thread-self", PseudoNode::ProcThreadSelf),
            (b"uptime", PseudoNode::ProcUptime),
            (b"version", PseudoNode::ProcVersion),
            (b"vmstat", PseudoNode::ProcVmstat),
        ],
        PseudoNode::Process(task, ProcessFile::Dir) => {
            let mut files = ProcessFile::NAMED.to_vec();
            files.retain(|&(_, file)| file != ProcessFile::TaskDir || task.tid.is_none());
            let files = files.into_iter();
            files
                .map(|(name, file)| (name, PseudoNode::Process(task, file)))
                .collect()
        }
        PseudoNode::Process(_, ProcessFile::FdDir | ProcessFile::TaskDir) => Vec::new(),
        PseudoNode::ProcSysDir => vec![
            (b"kernel", PseudoNode::ProcSysKernelDir),
            (b"vm", PseudoNode::ProcSysVmDir),
        ],
        PseudoNode::ProcSysKernelDir => {
            let files = KernelParameter::NAMED.iter();
            let mut entries: Vec<(&[u8], PseudoNode)> = files
                .map(|&(name, parameter)| (name, PseudoNode::ProcSysKernel(parameter)))
                .collect();
            entries.push((b"random", PseudoNode::ProcSysKernelRandomDir));
            entries
        }
        PseudoNode::ProcSysKernelRandomDir => {
            vec![(b"boot_id", PseudoNode::ProcSysKernelRandomBootId)]
        }
        PseudoNode::ProcSysVmDir => {
            vec![(b"overcommit_memory", PseudoNode::ProcSysVmOvercommitMemory)]
        }
        _ => return Err(Errno::ENOTDIR),
    };
    let mut entries = Vec::with_capacity(2 + named.len() + numbers.len());
    for (name, node) in [(&b"."[..], node), (b"..", parent_dir(node))]
        .into_iter()
        .chain(named)
    {
        entries.push(PseudoDirEntry {
            position: entries.len() as u64,
            name: name.to_vec(),
            node,
        });
    }
    for &number in numbers {
        let id = TaskId::new(number);
        let child = match node {
            PseudoNode::DevPtsDir => Some(PseudoNode::DevPts(number)),
            PseudoNode::Process(task, ProcessFile::FdDir) => i32::try_from(number)
                .ok()
                .map(|fd| PseudoNode::Process(task, ProcessFile::FdLink(fd))),
            PseudoNode::Process(task, ProcessFile::TaskDir) => id.map(|tid| {
                let tid = Some(tid);
                PseudoNode::Process(ProcTask { tid, ..task }, ProcessFile::Dir)
            }),
            PseudoNode::ProcDir => {
                id.map(|pid| PseudoNode::Process(ProcTask::process(pid), ProcessFile::Dir))
            }
            _ => None,
        };
        let mut name = TextWindow::all();
        let _ = write!(name, "{number}");
        entries.extend(child.map(|node| PseudoDirEntry {
            position: NUMBERS_START + u64::from(number),
            name: name.into_text(),
            node,
        }));
    }
    Ok(entries)
}

/// Returns the directory that `node` is in, or `node` itself for `/dev` and `/proc`.
fn parent_dir(node: PseudoNode) -> PseudoNode {
    match node {
        PseudoNode::DevPts(_) => PseudoNode::DevPtsDir,
        PseudoNode::ProcSysKernelDir | PseudoNode::ProcSysVmDir => PseudoNode::ProcSysDir,
        PseudoNode::ProcSysKernelRandomDir | PseudoNode::ProcSysKernel(_) => {
            PseudoNode::ProcSysKernelDir
        }
        PseudoNode::ProcSysKernelRandomBootId => PseudoNode::ProcSysKernelRandomDir,
        PseudoNode::ProcSysVmOvercommitMemory => PseudoNode::ProcSysVmDir,
        PseudoNode::Process(ProcTask { tid: None, .. }, ProcessFile::Dir) => PseudoNode::ProcDir,
        PseudoNode::Process(ProcTask { tgid, .. }, ProcessFile::Dir) => {
            PseudoNode::Process(ProcTask::process(tgid), ProcessFile::TaskDir)
        }
        PseudoNode::Process(task, ProcessFile::FdLink(_)) => {
            PseudoNode::Process(task, ProcessFile::FdDir)
        }
        PseudoNode::Process(task, _) => PseudoNode::Process(task, ProcessFile::Dir),
        _ if node.is_proc() => PseudoNode::ProcDir,
        _ => PseudoNode::DevDir,
    }
}

/// Virtual open-file table intercepting `/dev/*` and `/proc/*` alongside `LX06` [`snapfs_core::FsOps`].
///
/// Tracks open pseudo-file descriptions using [`OfdKind::Custom`] under
/// [`PSEUDO_OBJECT_ID_BASE`] with explicit reference counts for `fork`/`close`.
#[derive(Clone, Debug)]
pub struct PseudoFs {
    next_id: u64,
    open_files: BTreeMap<ObjectId, OpenNode>,
    /// The files in `/dev/pts`, by their numbers.
    terminals: BTreeMap<u32, TerminalNode>,
}

/// An open file description.
#[derive(Clone, Copy, Debug)]
struct OpenNode {
    node: PseudoNode,
    refs: usize,
    /// [`ProcessTable::serial`] of the process or thread that `node` is about.
    process: Option<u64>,
    /// [`VmMapSet::exec_serial`](crate::vm_mappings::VmMapSet::exec_serial) of the memory that this
    /// process had when the file was opened, if it had any.
    memory: Option<u64>,
    /// Where the last `read` of `/proc/<pid>/maps` has ended.
    maps_position: MapsPosition,
}

/// Owner and mode of a file in `/dev/pts`.
#[derive(Clone, Copy, Debug)]
struct TerminalNode {
    mode: u32,
    uid: u32,
    gid: u32,
}

impl Default for PseudoFs {
    fn default() -> Self {
        Self::new()
    }
}

impl PseudoFs {
    /// Creates an empty [`PseudoFs`] manager starting at [`PSEUDO_OBJECT_ID_BASE`].
    pub const fn new() -> Self {
        Self {
            next_id: PSEUDO_OBJECT_ID_BASE,
            open_files: BTreeMap::new(),
            terminals: BTreeMap::new(),
        }
    }

    /// Makes `/dev/pts/<index>` appear. It belongs to the user `uid` and the group `tty`.
    pub fn add_terminal(&mut self, index: u32, uid: u32) {
        let node = TerminalNode {
            mode: PseudoNode::DevPts(index).mode(),
            uid,
            gid: TTY_GID,
        };
        self.terminals.insert(index, node);
    }

    /// Makes `/dev/pts/<index>` disappear.
    pub fn remove_terminal(&mut self, index: u32) {
        self.terminals.remove(&index);
    }

    /// Returns `true` if `node` exists, unless it belongs to a process. This knows nothing of them.
    pub fn has_node(&self, node: PseudoNode) -> bool {
        match node {
            PseudoNode::DevPts(index) => self.terminals.contains_key(&index),
            _ => true,
        }
    }

    /// Changes the permissions of a file in `/dev/pts`.
    pub fn set_mode(&mut self, node: PseudoNode, mode: u32) {
        if let Some(terminal) = self.terminal_mut(node) {
            terminal.mode = S_IFCHR | (mode & 0o7777);
        }
    }

    /// Changes the user and group of a file in `/dev/pts`, unless they are `u32::MAX`.
    pub fn set_owner(&mut self, node: PseudoNode, uid: u32, gid: u32) {
        if let Some(terminal) = self.terminal_mut(node) {
            if uid != u32::MAX {
                terminal.uid = uid;
            }
            if gid != u32::MAX {
                terminal.gid = gid;
            }
        }
    }

    fn terminal_mut(&mut self, node: PseudoNode) -> Option<&mut TerminalNode> {
        match node {
            PseudoNode::DevPts(index) => self.terminals.get_mut(&index),
            _ => None,
        }
    }

    /// Returns what `statx` reports for `node`.
    pub fn statx(&self, node: PseudoNode) -> Statx {
        let mut statx = statx_for_pseudo_node(node);
        if let PseudoNode::DevPts(index) = node {
            if let Some(terminal) = self.terminals.get(&index) {
                statx.stx_mode = terminal.mode as u16;
                statx.stx_uid = terminal.uid;
                statx.stx_gid = terminal.gid;
            }
        }
        statx
    }

    /// Returns the number of live open pseudo-file descriptions.
    pub fn open_count(&self) -> usize {
        self.open_files.len()
    }

    /// Returns the [`PseudoNode`] that `desc` was opened by, or `None` if there is none.
    pub fn node_for_ofd(&self, desc: &OpenFileDesc<OfdKind>) -> Option<PseudoNode> {
        match desc.kind {
            OfdKind::Custom(id) => self.open_files.get(&id).map(|open| open.node),
            OfdKind::Pty(PtyEnd { index, side }) => Some(match side {
                PtySide::Master => PseudoNode::DevPtmx,
                PtySide::Slave => PseudoNode::DevPts(index),
            }),
            _ => None,
        }
    }

    /// Returns `false` if `desc` is a file of a process or thread that `procs` no longer has. That
    /// is so, too, if another one has got its number.
    pub fn has_process(&self, procs: &ProcessTable, desc: &OpenFileDesc) -> bool {
        match self.open_file(desc).map(|open| (open.node, open.process)) {
            Some((PseudoNode::Process(task, _), serial @ Some(_))) => procs.serial(task) == serial,
            _ => true,
        }
    }

    /// Ties `desc` to the process or thread with this [`ProcessTable::serial`], and to its `memory`:
    /// see [`Self::memory`].
    pub fn set_process(&mut self, desc: &OpenFileDesc, serial: u64, memory: Option<u64>) {
        if let Some(open) = self.open_file_mut(desc) {
            open.process = Some(serial);
            open.memory = memory;
        }
    }

    /// Returns the [`VmMapSet::exec_serial`](crate::vm_mappings::VmMapSet::exec_serial) of the memory
    /// that the process of `desc` had when that was opened, if it had any.
    pub fn memory(&self, desc: &OpenFileDesc) -> Option<u64> {
        self.open_file(desc)?.memory
    }

    /// Returns where the last `read` of `desc` has ended if that is `/proc/<pid>/maps`.
    pub fn maps_position(&self, desc: &OpenFileDesc) -> MapsPosition {
        let open = self.open_file(desc);
        open.map_or_else(MapsPosition::default, |open| open.maps_position)
    }

    /// Sets what [`Self::maps_position`] returns.
    pub fn set_maps_position(&mut self, desc: &OpenFileDesc, position: MapsPosition) {
        if let Some(open) = self.open_file_mut(desc) {
            open.maps_position = position;
        }
    }

    fn open_file(&self, desc: &OpenFileDesc) -> Option<&OpenNode> {
        match desc.kind {
            OfdKind::Custom(id) => self.open_files.get(&id),
            _ => None,
        }
    }

    fn open_file_mut(&mut self, desc: &OpenFileDesc) -> Option<&mut OpenNode> {
        match desc.kind {
            OfdKind::Custom(id) => self.open_files.get_mut(&id),
            _ => None,
        }
    }

    /// Returns `true` if `fd` refers to an open pseudo-file owned by this [`PseudoFs`].
    pub fn owns_fd(&self, fds: &FDTable<OfdKind>, fd: i32) -> bool {
        fds.get(fd)
            .ok()
            .and_then(|desc| self.node_for_ofd(desc))
            .is_some()
    }

    /// Increments the reference count for a pseudo-file OFD when duplicating an `FDTable` across `fork`.
    pub fn retain_ofd(&mut self, desc: &OpenFileDesc<OfdKind>) -> Result<(), Errno> {
        if let Some(open) = self.open_file_mut(desc) {
            open.refs = open.refs.checked_add(1).ok_or(Errno::EMFILE)?;
        }
        Ok(())
    }

    /// Decrements the reference count for a closed pseudo-file OFD, removing it at `0`.
    pub fn release_ofd(&mut self, desc: &OpenFileDesc<OfdKind>) {
        if let OfdKind::Custom(id) = desc.kind {
            let remove = match self.open_files.get_mut(&id) {
                Some(open) => {
                    open.refs = open.refs.saturating_sub(1);
                    open.refs == 0
                }
                None => false,
            };
            if remove {
                self.open_files.remove(&id);
            }
        }
    }

    /// Closes `fd` if it belongs to this [`PseudoFs`], returning `Ok(Some(0))` if handled or
    /// `Ok(None)` if `fd` belongs to another subsystem.
    pub fn try_close_fd(
        &mut self,
        fds: &mut FDTable<OfdKind>,
        fd: i32,
    ) -> Result<Option<u64>, Errno> {
        if !self.owns_fd(fds, fd) {
            return Ok(None);
        }
        if let Some(closed) = fds.close(fd)? {
            self.release_ofd(&closed);
        }
        Ok(Some(0))
    }

    /// Opens `node`. That fails for a terminal, which `PtyTable` opens, and for a symbolic link.
    pub fn open_node(
        &mut self,
        fds: &mut FDTable<OfdKind>,
        node: PseudoNode,
        raw_flags: u32,
    ) -> Result<i32, Errno> {
        let open_flags = OpenFlags::from_bits_truncate(raw_flags);
        if !open_flags.is_valid_access_mode() {
            return Err(Errno::EINVAL);
        }
        if (raw_flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
            return Err(Errno::EEXIST);
        }

        if node.is_symlink() {
            return Err(if raw_flags & O_DIRECTORY != 0 {
                Errno::ENOTDIR
            } else {
                Errno::ELOOP
            });
        }

        // Reject write-mode opens and truncations on read-only `/proc/*`.
        if node.is_proc()
            && !node.is_writable()
            && (open_flags.is_writable() || (raw_flags & O_TRUNC) != 0)
        {
            return Err(Errno::EROFS);
        }
        if node.is_dir() && open_flags.is_writable() {
            return Err(Errno::EISDIR);
        }
        if (raw_flags & O_DIRECTORY) != 0 && !node.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if node.is_terminal() {
            return Err(Errno::ENXIO);
        }

        let id = ObjectId::new(self.next_id);
        self.next_id = self.next_id.checked_add(1).ok_or(Errno::EMFILE)?;

        let fd_flags = if (raw_flags & O_CLOEXEC) != 0 {
            FdFlags::CLOEXEC
        } else {
            FdFlags::EMPTY
        };
        let desc = OpenFileDesc::new(OfdKind::Custom(id), open_flags);
        let fd = fds.alloc(desc, fd_flags)?;
        let open = OpenNode {
            node,
            refs: 1,
            process: None,
            memory: None,
            maps_position: MapsPosition::default(),
        };
        self.open_files.insert(id, open);
        Ok(fd)
    }

    /// Reads from an open device into user memory. Returns `Ok(None)` for other files. Those in
    /// `/proc` have a text, which the kernel renders.
    ///
    /// Returns `Ok(Some(EntropyIoOutcome::WouldBlock))` when a blocking `/dev/random` read hits an
    /// unready entropy pool so the dispatcher can park the task instead of returning `EAGAIN`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_read_fd<F, E>(
        &self,
        frame: &mut F,
        asid: u16,
        fds: &mut FDTable<OfdKind>,
        fd: i32,
        user_buf: u64,
        len: usize,
        entropy: &mut E,
    ) -> Result<Option<EntropyIoOutcome>, Errno>
    where
        F: VerifiedFrame,
        E: EntropySource,
    {
        self.try_read_fd_with_preempt(frame, asid, fds, fd, user_buf, len, entropy, |_, _| Ok(()))
    }

    /// Like [`Self::try_read_fd`], invoking `on_preempt_point` at [`PREEMPT_COPY_CHUNK`]
    /// boundaries and returning partial bytes copied on late fault/preempt/entropy failure.
    #[allow(clippy::too_many_arguments)]
    pub fn try_read_fd_with_preempt<F, E, P>(
        &self,
        frame: &mut F,
        asid: u16,
        fds: &mut FDTable<OfdKind>,
        fd: i32,
        user_buf: u64,
        len: usize,
        entropy: &mut E,
        on_preempt_point: P,
    ) -> Result<Option<EntropyIoOutcome>, Errno>
    where
        F: VerifiedFrame,
        E: EntropySource,
        P: FnMut(&mut F, EventMask) -> Result<(), Errno>,
    {
        let (node, flags) = {
            let desc = match fds.get(fd) {
                Ok(d) => d,
                Err(_) => return Ok(None),
            };
            let Some(node) = self.node_for_ofd(desc) else {
                return Ok(None);
            };
            (node, desc.flags())
        };
        if !flags.is_readable() {
            return Err(Errno::EBADF);
        }
        if node.is_dir() {
            return Err(Errno::EISDIR);
        }

        let nonblock = flags.contains(OpenFlags::from_bits_truncate(O_NONBLOCK));
        let outcome = match node {
            PseudoNode::DevNull => {
                validate_user_range(user_buf, len.min(GETRANDOM_MAX_LEN))?;
                EntropyIoOutcome::Copied(0)
            }
            PseudoNode::DevZero => stream_to_user_with_preempt(
                frame,
                asid,
                user_buf,
                len,
                EntropyMode::Insecure,
                false,
                |buf| {
                    buf.fill(0);
                    Ok(())
                },
                on_preempt_point,
            )?,
            PseudoNode::DevRandom | PseudoNode::DevUrandom => {
                let mode = match (node, nonblock) {
                    (PseudoNode::DevUrandom, _) => EntropyMode::Insecure,
                    (PseudoNode::DevRandom, true) => EntropyMode::NonBlock,
                    (PseudoNode::DevRandom, false) => EntropyMode::Block,
                    _ => unreachable!(),
                };
                stream_to_user_with_preempt(
                    frame,
                    asid,
                    user_buf,
                    len,
                    mode,
                    true,
                    |buf| entropy.fill_bytes(buf, mode),
                    on_preempt_point,
                )?
            }
            _ => return Ok(None),
        };
        Ok(Some(outcome))
    }

    /// Writes to an open pseudo-file descriptor (`discard` on `/dev/*`, `EROFS` on `/proc/*`).
    pub fn try_write_fd(
        &self,
        fds: &FDTable<OfdKind>,
        fd: i32,
        user_buf: u64,
        len: usize,
    ) -> Result<Option<u64>, Errno> {
        let (node, flags) = {
            let desc = match fds.get(fd) {
                Ok(d) => d,
                Err(_) => return Ok(None),
            };
            let Some(node) = self.node_for_ofd(desc) else {
                return Ok(None);
            };
            (node, desc.flags())
        };
        if !flags.is_writable() {
            return Err(Errno::EBADF);
        }
        if node.is_proc() {
            return Err(Errno::EROFS);
        }
        validate_user_range(user_buf, len)?;
        Ok(Some(len as u64))
    }

    /// `lseek` for pseudo-files (`/dev/*` always returns `0`, `/proc/*` seeks over offset).
    pub fn try_lseek_fd(
        &self,
        fds: &mut FDTable<OfdKind>,
        fd: i32,
        offset: i64,
        whence: i32,
    ) -> Result<Option<u64>, Errno> {
        let (node, position) = {
            let desc = match fds.get(fd) {
                Ok(d) => d,
                Err(_) => return Ok(None),
            };
            let Some(node) = self.node_for_ofd(desc) else {
                return Ok(None);
            };
            (node, desc.hold_offset())
        };
        if node.is_chr() {
            return match whence {
                SEEK_SET | SEEK_CUR | SEEK_END => Ok(Some(0)),
                _ => Err(Errno::EINVAL),
            };
        }
        let mut position = position?;
        let new_off = match whence {
            SEEK_SET => {
                if offset < 0 {
                    return Err(Errno::EINVAL);
                }
                offset as u64
            }
            SEEK_CUR => {
                let next = i128::from(position.get()) + i128::from(offset);
                if next < 0 {
                    return Err(Errno::EINVAL);
                }
                u64::try_from(next).map_err(|_| Errno::EINVAL)?
            }
            SEEK_END => {
                // Linux doesn't know the size of these files either.
                let size_is_zero = node.is_dir()
                    || matches!(
                        node,
                        PseudoNode::Process(_, ProcessFile::Cmdline | ProcessFile::Environ)
                            | PseudoNode::ProcSysKernel(_)
                            | PseudoNode::ProcSysKernelRandomBootId
                            | PseudoNode::ProcSysVmOvercommitMemory
                    );
                if !size_is_zero || offset < 0 {
                    return Err(Errno::EINVAL);
                }
                offset as u64
            }
            _ => return Err(Errno::EINVAL),
        };
        position.set(new_off);
        Ok(Some(new_off))
    }

    /// `getdents64` for open virtual directory descriptors.
    ///
    /// `numbers` are the names in the directory that are numbers, in ascending order. Only the
    /// kernel knows which processes, threads and descriptors there are.
    #[allow(clippy::too_many_arguments)]
    pub fn try_getdents64_fd<F: VerifiedFrame>(
        &self,
        frame: &mut F,
        asid: u16,
        fds: &mut FDTable<OfdKind>,
        fd: i32,
        buf_va: u64,
        buf_len: usize,
        numbers: &[u32],
    ) -> Result<Option<u64>, Errno> {
        let (node, position) = {
            let desc = match fds.get(fd) {
                Ok(d) => d,
                Err(_) => return Ok(None),
            };
            let Some(node) = self.node_for_ofd(desc) else {
                return Ok(None);
            };
            (node, desc.hold_offset())
        };
        if !node.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        validate_user_range(buf_va, buf_len)?;
        let mut position = position?;
        let terminals: Vec<u32> = self.terminals.keys().copied().collect();
        let numbers = match node {
            PseudoNode::DevPtsDir => &terminals,
            _ => numbers,
        };
        let entries = pseudo_dir_entries(node, numbers)?;
        let start = position.get();

        let cap = buf_len.min(PSEUDO_MAX_RENDER_BYTES);
        let mut out = alloc::vec![0u8; cap];
        let mut written = 0usize;
        let mut next = start;
        for entry in entries.iter().filter(|entry| entry.position >= start) {
            let after = entry.position + 1;
            match encode_dirent64(
                entry.node.ino(),
                after as i64,
                entry.node.d_type(),
                &entry.name,
                &mut out[written..],
            ) {
                Ok(reclen) => {
                    written += reclen;
                    next = after;
                }
                Err(_) if written == 0 => return Err(Errno::EINVAL),
                Err(_) => break,
            }
        }

        if written > 0 {
            copy_to_user_chunked(frame, asid, buf_va, &out[..written], |_, _| Ok(()))?;
        }
        position.set(next);
        Ok(Some(written as u64))
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    use frame_mock::MockFrame;
    use hv_abi::{ProtFlags, UserRegs, PAGE_SIZE};
    use snapfs_core::{ObjHandle, ObjectId};

    use super::*;
    use crate::fd_table::{O_RDONLY, O_RDWR, O_WRONLY};
    use crate::file_mmap::{FileCacheKey, FileStamp};
    use crate::file_syscalls::S_IFMT;
    use crate::process::{init_pid, CloneArgs};
    use crate::vm_mappings::VmMapSet;

    fn map_rw(frame: &mut MockFrame, asid: u16, va: u64, gpa: u64) {
        let prot = ProtFlags::READ.union(ProtFlags::WRITE);
        frame
            .user_space_mut()
            .map_untyped(asid, va, gpa, prot)
            .unwrap();
    }

    fn setup_proc_and_frame() -> (MockFrame, ProcessTable, MiscProcessState, TaskId, u16, u64) {
        let mut frame = MockFrame::default();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let asid = 1u16;
        let va = 0x4000_0000u64;
        for i in 0..4u64 {
            map_rw(
                &mut frame,
                asid,
                va + i * PAGE_SIZE,
                ram_base + i * PAGE_SIZE,
            );
        }
        let mut procs = ProcessTable::new();
        let pid = init_pid();
        let mut fds = FDTable::default();
        let _ = crate::console::init_stdio_fds(&mut fds);
        procs
            .register_process(
                pid,
                pid,
                asid,
                VmMapSet::new(),
                fds,
                UserRegs::default(),
                Credentials {
                    uid: 1000,
                    gid: 2000,
                    euid: 0,
                    egid: 2000,
                    suid: 0,
                    sgid: 2000,
                },
            )
            .unwrap();
        let mut boot_rng = DeterministicEntropySource::from_u64(0xB007_1D01);
        let boot_id = generate_boot_id(&mut boot_rng).unwrap();
        let misc = MiscProcessState::new(boot_id);
        (frame, procs, misc, pid, asid, va)
    }

    #[test]
    fn getrandom_flags_determinism_nonblock_and_efault() {
        let (mut frame, _procs, _misc, _pid, asid, va) = setup_proc_and_frame();

        // Unknown flags and GRND_RANDOM | GRND_INSECURE must fail with EINVAL.
        let mut rng = DeterministicEntropySource::from_u64(42);
        assert_eq!(
            sys_getrandom(&mut frame, asid, va, 16, 0x8000, &mut rng),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_getrandom(
                &mut frame,
                asid,
                va,
                16,
                GRND_RANDOM | GRND_INSECURE,
                &mut rng
            ),
            Err(Errno::EINVAL)
        );

        // Zero-length succeeds without touching memory.
        assert_eq!(
            sys_getrandom(&mut frame, asid, va, 0, 0, &mut rng),
            Ok(EntropyIoOutcome::Copied(0))
        );

        // EFAULT on unmapped buffer.
        assert_eq!(
            sys_getrandom(&mut frame, asid, 0x9000_0000, 32, 0, &mut rng),
            Err(Errno::EFAULT)
        );

        // Deterministic reproducibility across identical seeds; distinct across different seeds.
        let mut rng1 = DeterministicEntropySource::from_u64(12345);
        let mut rng2 = DeterministicEntropySource::from_u64(12345);
        let mut rng3 = DeterministicEntropySource::from_u64(99999);

        let n = 5000usize; // spans >1 GETRANDOM_CHUNK_SIZE chunk
        assert_eq!(
            sys_getrandom(&mut frame, asid, va, n, 0, &mut rng1),
            Ok(EntropyIoOutcome::Copied(n as u64))
        );
        let mut out1 = vec![0u8; n];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut out1)
            .unwrap();

        assert_eq!(
            sys_getrandom(&mut frame, asid, va, n, 0, &mut rng2),
            Ok(EntropyIoOutcome::Copied(n as u64))
        );
        let mut out2 = vec![0u8; n];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut out2)
            .unwrap();
        assert_eq!(out1, out2);

        assert_eq!(
            sys_getrandom(&mut frame, asid, va, n, 0, &mut rng3),
            Ok(EntropyIoOutcome::Copied(n as u64))
        );
        let mut out3 = vec![0u8; n];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut out3)
            .unwrap();
        assert_ne!(out1, out3);

        // Zero seed must be rejected; reseed changes output stream.
        assert_eq!(
            DeterministicEntropySource::from_seed([0u8; 32]),
            Err(Errno::EINVAL)
        );
        let mut reseed_rng = DeterministicEntropySource::from_u64(123);
        let mut before = [0u8; 16];
        let mut after = [0u8; 16];
        reseed_rng
            .fill_bytes(&mut before, EntropyMode::Block)
            .unwrap();
        reseed_rng.reseed([0xA5u8; 32]).unwrap();
        reseed_rng
            .fill_bytes(&mut after, EntropyMode::Block)
            .unwrap();
        assert_ne!(before, after);

        // When unready:
        // - Block mode returns Ok(EntropyIoOutcome::WouldBlock) (never collapses to EAGAIN)
        // - NonBlock mode returns Err(Errno::EAGAIN)
        // - Insecure mode succeeds
        // - generate_boot_id / MiscProcessState::from_entropy fail with EAGAIN
        rng1.set_ready(false);
        let mut probe = [0u8; 16];
        assert_eq!(
            rng1.fill_bytes(&mut probe, EntropyMode::Block),
            Err(EntropyError::WouldBlock)
        );
        assert_eq!(
            rng1.fill_bytes(&mut probe, EntropyMode::NonBlock),
            Err(EntropyError::WouldBlock)
        );
        assert_eq!(
            sys_getrandom(&mut frame, asid, va, 32, 0, &mut rng1),
            Ok(EntropyIoOutcome::WouldBlock)
        );
        assert_eq!(
            sys_getrandom(&mut frame, asid, va, 32, GRND_NONBLOCK, &mut rng1),
            Err(Errno::EAGAIN)
        );
        assert_eq!(
            sys_getrandom(&mut frame, asid, va, 32, GRND_INSECURE, &mut rng1),
            Ok(EntropyIoOutcome::Copied(32))
        );
        assert_eq!(generate_boot_id(&mut rng1), Err(Errno::EAGAIN));
        assert!(MiscProcessState::from_entropy(UtsName::skyuos_default(), &mut rng1).is_err());
    }

    #[test]
    fn getrandom_returns_partial_count_on_late_fault_preempt_or_entropy_error() {
        struct FailAfterCalls {
            inner: DeterministicEntropySource,
            ok_calls_left: usize,
            err: EntropyError,
        }

        impl EntropySource for FailAfterCalls {
            fn fill_bytes(
                &mut self,
                dst: &mut [u8],
                mode: EntropyMode,
            ) -> Result<(), EntropyError> {
                if self.ok_calls_left == 0 {
                    return Err(self.err);
                }
                self.ok_calls_left -= 1;
                self.inner.fill_bytes(dst, mode)
            }

            fn reseed(&mut self, seed: [u8; 32]) -> Result<(), Errno> {
                self.inner.reseed(seed)
            }
        }

        // MockFrame::default() provides ample RAM for 17 pages (64 KiB + 4 KiB).
        let mut frame = MockFrame::default();
        frame.set_events_masked(true);
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let asid = 1u16;
        let va = 0x4000_0000u64;

        // 1. Copy fault on the first chunk returns Err(Errno::EFAULT).
        let mut rng = DeterministicEntropySource::from_u64(2026);
        assert_eq!(
            sys_getrandom(&mut frame, asid, va, 2 * GETRANDOM_CHUNK_SIZE, 0, &mut rng),
            Err(Errno::EFAULT)
        );

        // 2. Copy fault after the first 4 KiB chunk returns Copied(4096) with exact bytes written.
        map_rw(&mut frame, asid, va, ram_base);
        let mut rng = DeterministicEntropySource::from_u64(2026);
        let mut expected_rng = DeterministicEntropySource::from_u64(2026);
        let mut expected_first = vec![0u8; GETRANDOM_CHUNK_SIZE];
        expected_rng
            .fill_bytes(&mut expected_first, EntropyMode::Block)
            .unwrap();

        assert_eq!(
            sys_getrandom(&mut frame, asid, va, 2 * GETRANDOM_CHUNK_SIZE, 0, &mut rng),
            Ok(EntropyIoOutcome::Copied(GETRANDOM_CHUNK_SIZE as u64))
        );
        let mut actual_first = vec![0u8; GETRANDOM_CHUNK_SIZE];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut actual_first)
            .unwrap();
        assert_eq!(actual_first, expected_first);

        // 3. Blocking WouldBlock on chunk 0 returns Ok(WouldBlock); after 1 chunk returns Copied(4096).
        map_rw(&mut frame, asid, va + PAGE_SIZE, ram_base + PAGE_SIZE);
        let mut fail_first = FailAfterCalls {
            inner: DeterministicEntropySource::from_u64(55),
            ok_calls_left: 0,
            err: EntropyError::WouldBlock,
        };
        assert_eq!(
            sys_getrandom(
                &mut frame,
                asid,
                va,
                2 * GETRANDOM_CHUNK_SIZE,
                0,
                &mut fail_first
            ),
            Ok(EntropyIoOutcome::WouldBlock)
        );
        let mut fail_second = FailAfterCalls {
            inner: DeterministicEntropySource::from_u64(55),
            ok_calls_left: 1,
            err: EntropyError::WouldBlock,
        };
        assert_eq!(
            sys_getrandom(
                &mut frame,
                asid,
                va,
                2 * GETRANDOM_CHUNK_SIZE,
                0,
                &mut fail_second
            ),
            Ok(EntropyIoOutcome::Copied(GETRANDOM_CHUNK_SIZE as u64))
        );

        // 4. Preemption callback returning EINTR after PREEMPT_COPY_CHUNK returns Copied(65536)
        //    and unconditionally re-masks guest events.
        let total_pages = (PREEMPT_COPY_CHUNK + GETRANDOM_CHUNK_SIZE) / (PAGE_SIZE as usize);
        for i in 2..total_pages {
            map_rw(
                &mut frame,
                asid,
                va + (i as u64) * PAGE_SIZE,
                ram_base + (i as u64) * PAGE_SIZE,
            );
        }
        let mut preempt_rng = DeterministicEntropySource::from_u64(7777);
        let mut expected_64k = vec![0u8; PREEMPT_COPY_CHUNK];
        let mut expected_64k_rng = DeterministicEntropySource::from_u64(7777);
        expected_64k_rng
            .fill_bytes(&mut expected_64k, EntropyMode::Block)
            .unwrap();

        let mut preempt_calls = 0usize;
        let ret = sys_getrandom_with_preempt(
            &mut frame,
            asid,
            va,
            PREEMPT_COPY_CHUNK + GETRANDOM_CHUNK_SIZE,
            0,
            &mut preempt_rng,
            |f, _events| {
                assert!(!f.events_masked());
                preempt_calls += 1;
                Err(Errno::EINTR)
            },
        );
        assert_eq!(ret, Ok(EntropyIoOutcome::Copied(PREEMPT_COPY_CHUNK as u64)));
        assert_eq!(preempt_calls, 1);
        assert!(frame.events_masked());
        let mut actual_64k = vec![0u8; PREEMPT_COPY_CHUNK];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut actual_64k)
            .unwrap();
        assert_eq!(actual_64k, expected_64k);
    }

    #[test]
    fn uname_layout_fields_and_efault() {
        let (mut frame, _procs, misc, _pid, asid, va) = setup_proc_and_frame();
        assert_eq!(size_of::<UtsName>(), UTSNAME_SIZE);
        assert_eq!(UTSNAME_SIZE, 390);

        assert_eq!(
            sys_uname(&mut frame, asid, 0, misc.uts()),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            sys_uname(&mut frame, asid, 0x9000_0000, misc.uts()),
            Err(Errno::EFAULT)
        );

        assert_eq!(sys_uname(&mut frame, asid, va, misc.uts()), Ok(0));
        let mut buf = [0u8; UTSNAME_SIZE];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut buf)
            .unwrap();

        assert!(buf[0..65].starts_with(b"Linux\0"));
        assert!(buf[65..130].starts_with(b"skyuos\0"));
        assert!(buf[130..195].starts_with(b"6.12.0-skyuos\0"));
        assert!(buf[195..260].starts_with(b"#1 SMP SkyuOS\0"));
        assert!(buf[260..325].starts_with(b"x86_64\0"));
        assert!(buf[325..390].starts_with(b"(none)\0"));

        // Overlong field is truncated and strictly NUL-terminated at byte 64.
        let long = [b'x'; 100];
        let field = copy_uts_field(&long);
        assert_eq!(field[63], b'x');
        assert_eq!(field[64], 0);
    }

    #[test]
    fn identity_session_and_umask_syscalls() {
        let (mut frame, mut procs, mut misc, init, asid, va) = setup_proc_and_frame();
        let rec = procs.process(init).unwrap();
        assert_eq!(sys_getpid(&rec.task), 1);
        assert_eq!(sys_gettid(&rec.task), 1);
        assert_eq!(sys_getppid(&procs, init), Ok(1));
        assert_eq!(sys_getuid(&rec.creds), 1000);
        assert_eq!(sys_geteuid(&rec.creds), 0);
        assert_eq!(sys_getgid(&rec.creds), 2000);
        assert_eq!(sys_getegid(&rec.creds), 2000);
        assert_eq!(sys_getpgrp(&procs, init), Ok(1));
        assert_eq!(sys_getpgid(&procs, init, 0), Ok(1));
        assert_eq!(sys_getsid(&procs, init, 0), Ok(1));
        assert_eq!(sys_getpgid(&procs, init, -5), Err(Errno::ESRCH));
        assert_eq!(sys_getsid(&procs, init, 999), Err(Errno::ESRCH));

        // getresuid / getresgid write expected values atomically.
        assert_eq!(
            sys_getresuid(&mut frame, asid, &rec.creds, va, va + 4, va + 8),
            Ok(0)
        );
        let mut ids = [0u8; 12];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut ids)
            .unwrap();
        assert_eq!(u32::from_le_bytes(ids[0..4].try_into().unwrap()), 1000);
        assert_eq!(u32::from_le_bytes(ids[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(ids[8..12].try_into().unwrap()), 0);

        // Partial fault restores previously written bytes.
        let sentinel = [0xAAu8; 4];
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &sentinel)
            .unwrap();
        assert_eq!(
            sys_getresgid(&mut frame, asid, &rec.creds, va, va + 4, 0x9000_0000),
            Err(Errno::EFAULT)
        );
        let mut check = [0u8; 4];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut check)
            .unwrap();
        assert_eq!(check, sentinel);

        // init is already a process group leader -> setsid returns EPERM.
        assert_eq!(sys_setsid(&mut procs, init), Err(Errno::EPERM));

        // Fork a child (inherits pgid = 1 != child_tgid = 2) -> inherits parent SID before setsid.
        let mut alloc = FrameAllocator::new(0x10_0000, 16 * PAGE_SIZE).unwrap();
        let child = procs
            .fork_process(frame.user_space_mut(), &mut alloc, init)
            .unwrap();
        misc.inherit_on_fork(init, child);
        assert_eq!(sys_getpgrp(&procs, child), Ok(1));
        assert_eq!(sys_getsid(&procs, child, 0), Ok(1));
        assert_eq!(sys_setsid(&mut procs, child), Ok(u64::from(child.get())));
        assert_eq!(sys_getpgrp(&procs, child), Ok(u64::from(child.get())));
        assert_eq!(sys_getsid(&procs, child, 0), Ok(u64::from(child.get())));
        assert_eq!(sys_setsid(&mut procs, child), Err(Errno::EPERM));

        // umask masks to 0o777 and returns previous value.
        let root_handle = snapfs_core::ObjHandle {
            id: snapfs_core::ObjectId::new(1),
            generation: 1,
        };
        let mut fs_ctx = FsContext::new(root_handle);
        assert_eq!(sys_umask(&mut fs_ctx, 0o1777), 0o022);
        assert_eq!(sys_umask(&mut fs_ctx, 0o077), 0o777);
        assert_eq!(fs_ctx.umask(), 0o077);
    }

    #[test]
    fn setpgid_moves_the_caller_and_children_within_their_session() {
        let (mut frame, mut procs, _misc, init, _asid, _va) = setup_proc_and_frame();
        let mut alloc = FrameAllocator::new(0x10_0000, 64 * PAGE_SIZE).unwrap();
        let mut fork = |procs: &mut ProcessTable, parent| {
            procs
                .fork_process(frame.user_space_mut(), &mut alloc, parent)
                .unwrap()
        };
        let shell = fork(&mut procs, init);
        assert_eq!(sys_setsid(&mut procs, shell), Ok(u64::from(shell.get())));
        let [a, b, c] = [0; 3].map(|_| fork(&mut procs, shell));
        let grandchild = fork(&mut procs, a);
        let id = |t: TaskId| t.get() as i32;
        let eperm = Err(Errno::EPERM);

        assert_eq!(sys_setpgid(&mut procs, shell, 0, -1), Err(Errno::EINVAL));
        assert_eq!(sys_setpgid(&mut procs, shell, -1, 0), Err(Errno::EINVAL));
        assert_eq!(sys_setpgid(&mut procs, shell, -1, 1), Err(Errno::ESRCH));
        assert_eq!(sys_setpgid(&mut procs, shell, 0, 0), eperm, "leads session");
        let (gc, top) = (id(grandchild), id(init));
        assert_eq!(sys_setpgid(&mut procs, shell, gc, 0), Err(Errno::ESRCH));
        assert_eq!(sys_setpgid(&mut procs, a, id(b), 0), Err(Errno::ESRCH));
        assert_eq!(sys_setpgid(&mut procs, a, 0, id(b)), eperm, "no group yet");
        assert_eq!(sys_setpgid(&mut procs, a, 0, top), eperm, "other session");
        assert_eq!(sys_setpgid(&mut procs, init, id(shell), 0), eperm);

        // A shell and its child both do this, so that it does not matter who is first.
        assert_eq!(sys_setpgid(&mut procs, shell, id(a), id(a)), Ok(0));
        assert_eq!(sys_setpgid(&mut procs, a, 0, 0), Ok(0));
        assert_eq!(sys_setpgid(&mut procs, b, 0, id(a)), Ok(0));
        assert_eq!(sys_getpgid(&procs, shell, id(b)), Ok(u64::from(a.get())));
        assert_eq!(sys_getpgrp(&procs, grandchild), Ok(u64::from(shell.get())));
        assert_eq!(sys_getsid(&procs, a, 0), Ok(u64::from(shell.get())));
        assert_eq!(sys_setsid(&mut procs, a), eperm, "leads group");

        // The first process of a pipeline may have exited before the next one joins its group.
        procs
            .exit(frame.user_space_mut(), &mut alloc, a, 0)
            .unwrap();
        assert!(procs.thread_group(a).unwrap().zombie);
        assert_eq!(sys_setpgid(&mut procs, shell, id(c), id(a)), Ok(0));

        procs.thread_group_mut(c).unwrap().has_execed = true;
        assert_eq!(sys_setpgid(&mut procs, shell, id(c), 0), Err(Errno::EACCES));
        assert_eq!(sys_setpgid(&mut procs, c, 0, 0), Ok(0));

        // Only processes are in a group, not their other threads.
        let args = CloneArgs::thread(0x5000_0000, 0x4000, 0);
        let thread = procs
            .clone3(frame.user_space_mut(), &mut alloc, c, &args)
            .unwrap();
        let einval = Err(Errno::EINVAL);
        assert_eq!(sys_setpgid(&mut procs, c, id(thread), 0), einval);
    }

    #[test]
    fn prlimit64_get_set_einval_eperm_and_ordering() {
        let (mut frame, mut procs, mut misc, init, asid, va) = setup_proc_and_frame();

        // Invalid resource ID -> EINVAL.
        assert_eq!(
            sys_getrlimit(&mut frame, &procs, &misc, init, RLIM_NLIMITS as u32, va),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_getrlimit(&mut frame, &procs, &misc, init, RLIMIT_NOFILE, 0),
            Err(Errno::EFAULT)
        );

        // Read default RLIMIT_NOFILE.
        assert_eq!(
            sys_getrlimit(&mut frame, &procs, &misc, init, RLIMIT_NOFILE, va),
            Ok(0)
        );
        let mut raw = [0u8; RLIMIT_SIZE];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut raw)
            .unwrap();
        let def = RLimit::from_le_bytes(raw);
        assert_eq!(
            def,
            RLimit::new(DEFAULT_MAX_FDS as u64, DEFAULT_RLIMIT_NOFILE_MAX)
        );

        // rlim_cur > rlim_max -> EINVAL.
        let bad = RLimit::new(5000, 1000).to_le_bytes();
        frame.user_space_mut().copy_to_user(asid, va, &bad).unwrap();
        assert_eq!(
            sys_setrlimit(&mut frame, &procs, &mut misc, init, RLIMIT_NOFILE, va),
            Err(Errno::EINVAL)
        );

        // Lower soft & hard limits as unprivileged user succeeds, then raising hard limit -> EPERM.
        procs.process_mut(init).unwrap().creds.euid = 1000;
        let lower = RLimit::new(256, 512).to_le_bytes();
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &lower)
            .unwrap();
        assert_eq!(
            sys_prlimit64(
                &mut frame,
                &procs,
                &mut misc,
                init,
                0,
                RLIMIT_NOFILE,
                va,
                va + 32
            ),
            Ok(0)
        );
        frame
            .user_space()
            .copy_from_user(asid, va + 32, &mut raw)
            .unwrap();
        assert_eq!(RLimit::from_le_bytes(raw), def);

        let raise = RLimit::new(256, 1024).to_le_bytes();
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &raise)
            .unwrap();
        assert_eq!(
            sys_setrlimit(&mut frame, &procs, &mut misc, init, RLIMIT_NOFILE, va),
            Err(Errno::EPERM)
        );

        // Raising hard limit fails with EFAULT on bad old_limit_va WITHOUT mutating stored limits.
        procs.process_mut(init).unwrap().creds.euid = 0;
        let privileged_raise = RLimit::new(2048, 8192).to_le_bytes();
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &privileged_raise)
            .unwrap();
        assert_eq!(
            sys_prlimit64(
                &mut frame,
                &procs,
                &mut misc,
                init,
                0,
                RLIMIT_NOFILE,
                va,
                0x9000_0000
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            misc.rlimits(init).get(RLIMIT_NOFILE).unwrap(),
            RLimit::new(256, 512)
        );
        assert_eq!(
            sys_setrlimit(&mut frame, &procs, &mut misc, init, RLIMIT_NOFILE, va),
            Ok(0)
        );
        assert_eq!(
            misc.rlimits(init).get(RLIMIT_NOFILE).unwrap(),
            RLimit::new(2048, 8192)
        );

        // Cross-PID prlimit64: nonexistent PID -> ESRCH; unprivileged target != self -> EPERM.
        assert_eq!(
            sys_prlimit64(
                &mut frame,
                &procs,
                &mut misc,
                init,
                999,
                RLIMIT_NOFILE,
                0,
                va
            ),
            Err(Errno::ESRCH)
        );
        let mut alloc = FrameAllocator::new(0x10_0000, 16 * PAGE_SIZE).unwrap();
        let child = procs
            .fork_process(frame.user_space_mut(), &mut alloc, init)
            .unwrap();
        procs.process_mut(init).unwrap().creds.euid = 1000;
        assert_eq!(
            sys_prlimit64(
                &mut frame,
                &procs,
                &mut misc,
                init,
                child.get() as i32,
                RLIMIT_NOFILE,
                0,
                va
            ),
            Err(Errno::EPERM)
        );
    }

    #[test]
    fn sysinfo_and_getcpu_layouts_and_null_handling() {
        let (mut frame, procs, _misc, _pid, asid, va) = setup_proc_and_frame();
        assert_eq!(size_of::<SysInfo>(), SYSINFO_SIZE);
        assert_eq!(SYSINFO_SIZE, 112);

        frame.advance_ns(12 * NSEC_PER_SEC + 500_000_000);
        assert_eq!(
            sys_sysinfo(
                &mut frame,
                asid,
                va,
                256 * 1024 * 1024,
                128 * 1024 * 1024,
                procs.thread_group_count()
            ),
            Ok(0)
        );
        let mut raw = [0u8; SYSINFO_SIZE];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut raw)
            .unwrap();
        assert_eq!(i64::from_le_bytes(raw[0..8].try_into().unwrap()), 12);
        assert_eq!(
            u64::from_le_bytes(raw[32..40].try_into().unwrap()),
            256 * 1024 * 1024
        );
        assert_eq!(
            u64::from_le_bytes(raw[40..48].try_into().unwrap()),
            128 * 1024 * 1024
        );
        assert_eq!(u16::from_le_bytes(raw[80..82].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(raw[104..108].try_into().unwrap()), 1);

        // getcpu accepts NULL pointers and restores cpu on node fault.
        assert_eq!(sys_getcpu(&mut frame, asid, 0, 0, 0), Ok(0));
        assert_eq!(sys_getcpu(&mut frame, asid, va, va + 4, 0), Ok(0));
        let mut pair = [0xFFu8; 8];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut pair)
            .unwrap();
        assert_eq!(pair, [0u8; 8]);

        let sentinel = [0x5Au8; 4];
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &sentinel)
            .unwrap();
        assert_eq!(
            sys_getcpu_with_id(&mut frame, asid, va, 0x9000_0000, 0, 3, 1),
            Err(Errno::EFAULT)
        );
        let mut check = [0u8; 4];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut check)
            .unwrap();
        assert_eq!(check, sentinel);
    }

    /// The thread 9 of the process 7.
    fn reader() -> ProcTask {
        ProcTask {
            tgid: TaskId::new(7).unwrap(),
            tid: TaskId::new(9),
        }
    }

    fn own_file(file: ProcessFile) -> Result<PseudoPathMatch, Errno> {
        let task = ProcTask::process(reader().tgid);
        Ok(PseudoPathMatch::Node(PseudoNode::Process(task, file)))
    }

    #[test]
    fn pseudo_path_boundary_and_malformed_paths() {
        let resolve = |path: &[u8]| resolve_pseudo_path(path, reader());
        assert_eq!(
            resolve(b"/dev/null"),
            Ok(PseudoPathMatch::Node(PseudoNode::DevNull))
        );
        assert_eq!(
            resolve(b"/dev/./urandom"),
            Ok(PseudoPathMatch::Node(PseudoNode::DevUrandom))
        );
        assert_eq!(
            resolve(b"/proc/self/../version"),
            Ok(PseudoPathMatch::Node(PseudoNode::ProcVersion))
        );
        assert_eq!(
            resolve(b"/proc/self/fd/3"),
            own_file(ProcessFile::FdLink(3))
        );

        // Strict boundary checks: /proc/self2 must NOT match /proc/self!
        assert_eq!(
            resolve(b"/proc/self2"),
            Ok(PseudoPathMatch::MissingInPseudo)
        );
        assert_eq!(
            resolve(b"/proc/self2/maps"),
            Ok(PseudoPathMatch::MissingInPseudo)
        );
        assert_eq!(resolve(b"/proc2/self/maps"), Ok(PseudoPathMatch::NotPseudo));
        assert_eq!(resolve(b"/dev2/null"), Ok(PseudoPathMatch::NotPseudo));
        assert_eq!(
            resolve(b"/dev/../etc/passwd"),
            Ok(PseudoPathMatch::NotPseudo)
        );

        // Trailing slash on non-directory returns ENOTDIR.
        assert_eq!(resolve(b"/dev/null/"), Err(Errno::ENOTDIR));
        assert_eq!(resolve(b"/proc/self/fd/"), own_file(ProcessFile::FdDir));

        // Malformed FD names do not alias valid FDs.
        for bad in [
            &b"/proc/self/fd/00"[..],
            &b"/proc/self/fd/01"[..],
            &b"/proc/self/fd/-1"[..],
            &b"/proc/self/fd/+1"[..],
            &b"/proc/self/fd/abc"[..],
            &b"/proc/self/fd/9999999999999999999"[..],
        ] {
            assert_eq!(resolve(bad), Ok(PseudoPathMatch::MissingInPseudo));
        }

        // Long/deep non-pseudo paths (e.g. node_modules, site-packages, Cargo trees) MUST pass
        // through as NotPseudo so SnapFS handles them normally.
        let long_non_pseudo = alloc::format!("/{}", "a".repeat(PSEUDO_MAX_PATH_LEN + 64));
        assert_eq!(
            resolve(long_non_pseudo.as_bytes()),
            Ok(PseudoPathMatch::NotPseudo)
        );
        let deep_non_pseudo = alloc::format!("/{}", ["pkg"; 20].join("/"));
        assert_eq!(
            resolve(deep_non_pseudo.as_bytes()),
            Ok(PseudoPathMatch::NotPseudo)
        );
        let deep_with_dev_subdir = alloc::format!("/var/cache/{}/dev/lib", ["pkg"; 20].join("/"));
        assert_eq!(
            resolve(deep_with_dev_subdir.as_bytes()),
            Ok(PseudoPathMatch::NotPseudo)
        );

        // So do paths inside /dev or /proc that match nothing. Only a name can be too long.
        let missing = Ok(PseudoPathMatch::MissingInPseudo);
        for (name, count, want) in [
            ("sub", 20, missing),
            (&*"a".repeat(255), 15, missing),
            (&*"a".repeat(256), 1, Err(Errno::ENAMETOOLONG)),
        ] {
            for dir in ["dev", "proc"] {
                let path = alloc::format!("/{dir}/{}", vec![name; count].join("/"));
                assert_eq!(resolve(path.as_bytes()), want, "{path}");
            }
        }
        // Deep/slash-padded paths that normalize back inside limits must succeed.
        let deep_cancelled =
            alloc::format!("/dev/{}/{}/null", ["a"; 17].join("/"), [".."; 17].join("/"));
        assert_eq!(
            resolve(deep_cancelled.as_bytes()),
            Ok(PseudoPathMatch::Node(PseudoNode::DevNull))
        );
        let slash_padded = alloc::format!("/dev{}null", "/".repeat(300));
        assert_eq!(
            resolve(slash_padded.as_bytes()),
            Ok(PseudoPathMatch::Node(PseudoNode::DevNull))
        );
        assert_eq!(resolve(b"/dev/null\0"), Err(Errno::EINVAL));
    }

    #[test]
    fn paths_of_processes_and_threads() {
        let resolve = |path: &str| resolve_pseudo_path(path.as_bytes(), reader());
        let node = |node| Ok(PseudoPathMatch::Node(node));
        let thread = |tgid, tid| ProcTask {
            tgid: TaskId::new(tgid).unwrap(),
            tid: TaskId::new(tid),
        };
        let file = |task, file| node(PseudoNode::Process(task, file));

        // The links themselves, and what is behind them.
        assert_eq!(resolve("/proc/self"), node(PseudoNode::ProcSelf));
        assert_eq!(resolve("/proc/self/"), own_file(ProcessFile::Dir));
        assert_eq!(resolve("/proc/self/stat"), own_file(ProcessFile::Stat));
        assert_eq!(
            resolve("/proc/thread-self"),
            node(PseudoNode::ProcThreadSelf)
        );
        assert_eq!(
            resolve("/proc/thread-self/comm"),
            file(reader(), ProcessFile::Comm)
        );
        assert_eq!(resolve("/dev/fd"), node(PseudoNode::DevFd));
        assert_eq!(resolve("/dev/fd/"), own_file(ProcessFile::FdDir));
        assert_eq!(resolve("/dev/fd/4"), own_file(ProcessFile::FdLink(4)));

        let other = ProcTask::process(TaskId::new(31).unwrap());
        assert_eq!(resolve("/proc/31"), file(other, ProcessFile::Dir));
        assert_eq!(resolve("/proc/31/"), file(other, ProcessFile::Dir));
        for (name, named) in ProcessFile::NAMED {
            let name = String::from_utf8(name.to_vec()).unwrap();
            let path = alloc::format!("/proc/31/{name}");
            assert_eq!(resolve(&path), file(other, named), "{path}");
            // A thread has no threads.
            let path = alloc::format!("/proc/31/task/33/{name}");
            let expected = match named {
                ProcessFile::TaskDir => Ok(PseudoPathMatch::MissingInPseudo),
                _ => file(thread(31, 33), named),
            };
            assert_eq!(resolve(&path), expected, "{path}");
        }
        assert_eq!(
            resolve("/proc/31/task/33/fd/5"),
            file(thread(31, 33), ProcessFile::FdLink(5))
        );
        for missing in [
            "/proc/0",
            "/proc/031",
            "/proc/-1",
            "/proc/4294967297",
            "/proc/31/nothing",
            "/proc/31/task/x",
            "/proc/31/task/0",
            "/proc/31/stat/x",
            "/proc/31/fd/x",
        ] {
            let found = resolve(missing);
            assert_eq!(found, Ok(PseudoPathMatch::MissingInPseudo), "{missing}");
        }
        assert_eq!(resolve("/proc/31/stat/"), Err(Errno::ENOTDIR));

        // Links of a process can lead anywhere.
        let behind = |task, link, names| Ok(PseudoPathMatch::BehindLink { task, link, names });
        assert_eq!(
            resolve("/proc/31/cwd/a/b"),
            behind(other, ProcessFile::Cwd, 3)
        );
        assert_eq!(
            resolve("/proc/31/root/"),
            behind(other, ProcessFile::Root, 3)
        );
        assert_eq!(
            resolve("/proc/31/task/33/fd/5/x"),
            behind(thread(31, 33), ProcessFile::FdLink(5), 6)
        );
        assert_eq!(
            resolve("/dev/fd/5/x"),
            behind(ProcTask::process(reader().tgid), ProcessFile::FdLink(5), 3)
        );
        let deep = alloc::format!("/proc/self/root/{}", ["sub"; 40].join("/"));
        assert_eq!(
            resolve(&deep),
            behind(ProcTask::process(reader().tgid), ProcessFile::Root, 3)
        );
    }

    fn read_device(
        frame: &mut MockFrame,
        pseudo: &PseudoFs,
        fds: &mut FDTable<OfdKind>,
        (fd, len): (i32, usize),
        rng: &mut DeterministicEntropySource,
    ) -> Result<Option<EntropyIoOutcome>, Errno> {
        pseudo.try_read_fd(frame, 1, fds, fd, 0x4000_0000, len, rng)
    }

    #[test]
    fn dev_null_zero_random_urandom_and_statx() {
        let (mut frame, _procs, _misc, _pid, asid, va) = setup_proc_and_frame();
        let mut fds = FDTable::default();
        let mut pseudo = PseudoFs::new();
        let mut rng = DeterministicEntropySource::from_u64(777);
        let copied = |len| Ok(Some(EntropyIoOutcome::Copied(len)));

        // O_CREAT | O_EXCL on existing pseudo node returns EEXIST.
        assert_eq!(
            pseudo.open_node(&mut fds, PseudoNode::DevNull, O_RDWR | O_CREAT | O_EXCL),
            Err(Errno::EEXIST)
        );

        // /dev/null
        let null_fd = pseudo
            .open_node(&mut fds, PseudoNode::DevNull, O_RDWR)
            .unwrap();
        let read = read_device(&mut frame, &pseudo, &mut fds, (null_fd, 64), &mut rng);
        assert_eq!(read, copied(0));
        assert_eq!(pseudo.try_write_fd(&fds, null_fd, va, 1234), Ok(Some(1234)));

        // statx reports S_IFCHR | 0o666 and rdev 1:3
        let statx = pseudo.statx(PseudoNode::DevNull);
        assert_eq!(u32::from(statx.stx_mode) & S_IFMT, S_IFCHR);
        assert_eq!(statx.stx_mode & 0o777, 0o666);
        assert_eq!((statx.stx_rdev_major, statx.stx_rdev_minor), (1, 3));

        // /dev/zero fills buffer with zeros and discards writes.
        let zero_fd = pseudo
            .open_node(&mut fds, PseudoNode::DevZero, O_RDWR)
            .unwrap();
        let dirty = [0xABu8; 32];
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &dirty)
            .unwrap();
        let read = read_device(&mut frame, &pseudo, &mut fds, (zero_fd, 32), &mut rng);
        assert_eq!(read, copied(32));
        let mut out = [0xFFu8; 32];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut out)
            .unwrap();
        assert_eq!(out, [0u8; 32]);
        assert_eq!(pseudo.try_write_fd(&fds, zero_fd, va, 42), Ok(Some(42)));

        // /dev/urandom draws from EntropySource (rdev 1:9); /dev/random honors O_NONBLOCK (rdev 1:8).
        let urand_fd = pseudo
            .open_node(&mut fds, PseudoNode::DevUrandom, O_RDONLY | O_NONBLOCK)
            .unwrap();
        let read = read_device(&mut frame, &pseudo, &mut fds, (urand_fd, 32), &mut rng);
        assert_eq!(read, copied(32));
        frame
            .user_space()
            .copy_from_user(asid, va, &mut out)
            .unwrap();
        assert_ne!(out, [0u8; 32]);
        let node = pseudo.node_for_ofd(fds.get(urand_fd).unwrap());
        assert_eq!(node, Some(PseudoNode::DevUrandom));
        for (node, minor) in [(PseudoNode::DevUrandom, 9), (PseudoNode::DevRandom, 8)] {
            let statx = pseudo.statx(node);
            assert_eq!((statx.stx_rdev_major, statx.stx_rdev_minor), (1, minor));
        }

        // Unready pool: /dev/urandom (Insecure) succeeds; non-blocking /dev/random -> EAGAIN;
        // blocking /dev/random -> Ok(Some(EntropyIoOutcome::WouldBlock)) (never EAGAIN).
        rng.set_ready(false);
        let read = read_device(&mut frame, &pseudo, &mut fds, (urand_fd, 16), &mut rng);
        assert_eq!(read, copied(16));
        for (flags, expected) in [
            (O_RDONLY | O_NONBLOCK, Err(Errno::EAGAIN)),
            (O_RDONLY, Ok(Some(EntropyIoOutcome::WouldBlock))),
        ] {
            let fd = pseudo
                .open_node(&mut fds, PseudoNode::DevRandom, flags)
                .unwrap();
            let read = read_device(&mut frame, &pseudo, &mut fds, (fd, 16), &mut rng);
            assert_eq!(read, expected);
        }
        // An unmapped address returns EFAULT cleanly (scrubbing entropy buffer).
        assert_eq!(
            pseudo.try_read_fd(
                &mut frame,
                asid,
                &mut fds,
                urand_fd,
                0x9000_0000,
                64,
                &mut rng
            ),
            Err(Errno::EFAULT)
        );
        // /dev/zero & /dev/urandom streaming >64 KiB invokes preempt point & returns partial count.
        let mut big_frame = MockFrame::default();
        big_frame.set_events_masked(true);
        let (big_ram, _) = big_frame.user_space().untyped_ram_range();
        let big_pages = (PREEMPT_COPY_CHUNK + GETRANDOM_CHUNK_SIZE) / (PAGE_SIZE as usize);
        for i in 0..big_pages {
            map_rw(
                &mut big_frame,
                asid,
                va + (i as u64) * PAGE_SIZE,
                big_ram + (i as u64) * PAGE_SIZE,
            );
        }
        let mut calls = 0usize;
        assert_eq!(
            pseudo.try_read_fd_with_preempt(
                &mut big_frame,
                asid,
                &mut fds,
                zero_fd,
                va,
                PREEMPT_COPY_CHUNK + GETRANDOM_CHUNK_SIZE,
                &mut rng,
                |f, _| {
                    assert!(!f.events_masked());
                    calls += 1;
                    Err(Errno::EINTR)
                }
            ),
            Ok(Some(EntropyIoOutcome::Copied(PREEMPT_COPY_CHUNK as u64)))
        );
        assert_eq!(calls, 1);
        assert!(big_frame.events_masked());
        assert_eq!(
            pseudo.try_read_fd_with_preempt(
                &mut big_frame,
                asid,
                &mut fds,
                urand_fd,
                va,
                PREEMPT_COPY_CHUNK + GETRANDOM_CHUNK_SIZE,
                &mut rng,
                |_, _| Err(Errno::EINTR)
            ),
            Ok(Some(EntropyIoOutcome::Copied(PREEMPT_COPY_CHUNK as u64)))
        );
    }

    fn system<'a>(memory: &'a FrameAllocator, misc: &'a MiscProcessState) -> SystemView<'a> {
        SystemView {
            memory,
            monotonic_ns: 42 * NSEC_PER_SEC + 70_000_000,
            busy_ns: &[2 * NSEC_PER_SEC + 50_000_000],
            boot_ns: 1_700_000_000 * NSEC_PER_SEC,
            threads: 5,
            running: 2,
            last_id: 31,
            uts: misc.uts(),
            boot_id: misc.boot_id(),
        }
    }

    #[test]
    fn files_about_the_system() {
        let (_frame, _procs, misc, _pid, _asid, _va) = setup_proc_and_frame();
        let mut memory = FrameAllocator::new(0x10_0000, 32 * PAGE_SIZE).unwrap();
        for page_index in 0..12 {
            let frame = memory.alloc().unwrap();
            let key = FileCacheKey {
                handle: ObjHandle::new(ObjectId::new(2), 1),
                page_index,
            };
            if page_index < 5 {
                assert!(memory.file_pages.insert(key, frame, FileStamp::default()));
            }
            if page_index < 2 {
                memory.inc_ref(frame.gpa()).unwrap();
            }
        }
        let system = system(&memory, &misc);
        let text = |node| {
            let mut out = TextWindow::all();
            render_proc_node(node, &system, &mut out).unwrap();
            String::from_utf8(out.into_text()).unwrap()
        };
        let meminfo = text(PseudoNode::ProcMeminfo);
        assert!(meminfo.contains("MemTotal:       128 kB\n"));
        assert!(meminfo.contains("MemFree:        80 kB\n"));
        assert!(meminfo.contains("MemAvailable:   92 kB\n"));
        assert!(meminfo.contains("\nCached:         20 kB\n"));

        let cpuinfo = text(PseudoNode::ProcCpuinfo);
        assert!(cpuinfo.contains("processor\t: 0\n"));
        assert!(cpuinfo.contains("SkyuOS"));

        assert_eq!(text(PseudoNode::ProcUptime), "42.07 40.02\n");
        assert_eq!(text(PseudoNode::ProcLoadavg), "0.00 0.00 0.00 2/5 31\n");
        let stat = text(PseudoNode::ProcStat);
        assert!(stat.starts_with("cpu  205 0 0 4002 0 0 0 0 0 0\ncpu0 205 "));
        assert!(stat.contains("\nbtime 1700000000\nprocesses 31\nprocs_running 2\n"));
        assert!(text(PseudoNode::ProcVersion).starts_with("Linux version 6.12.0-skyuos"));

        let boot_id = text(PseudoNode::ProcSysKernelRandomBootId);
        assert_eq!(boot_id.trim().len(), 36);
        assert_eq!(boot_id.as_bytes()[8], b'-');
        assert_eq!(boot_id.as_bytes()[13], b'-');
        assert_eq!(text(PseudoNode::ProcSysVmOvercommitMemory), "0\n");
        assert!(text(PseudoNode::ProcVmstat).starts_with("nr_free_pages 20\npgpgin 0\n"));
        for (parameter, expected) in [
            (KernelParameter::Osrelease, "6.12.0-skyuos\n"),
            (KernelParameter::Ostype, "Linux\n"),
            (KernelParameter::PidMax, "4194304\n"),
        ] {
            assert_eq!(text(PseudoNode::ProcSysKernel(parameter)), expected);
        }

        // Only the part that was asked for.
        let mut part = TextWindow::new(6, 5);
        render_proc_node(PseudoNode::ProcUptime, &system, &mut part).unwrap();
        assert_eq!(part.into_text(), b"40.02");
        for (node, error) in [
            (PseudoNode::ProcDir, Errno::EISDIR),
            (PseudoNode::ProcSelf, Errno::EINVAL),
        ] {
            let mut out = TextWindow::all();
            assert_eq!(render_proc_node(node, &system, &mut out), Err(error));
        }
    }

    #[test]
    fn open_files_of_proc() {
        let (mut frame, _procs, _misc, _pid, asid, va) = setup_proc_and_frame();
        let mut fds = FDTable::default();
        let mut pseudo = PseudoFs::new();
        let own = |file| PseudoNode::Process(ProcTask::process(reader().tgid), file);

        for (node, flags, error) in [
            // Nearly everything is read-only.
            (PseudoNode::ProcVersion, O_WRONLY, Errno::EROFS),
            (own(ProcessFile::Stat), O_RDWR, Errno::EROFS),
            (
                own(ProcessFile::Stat),
                O_RDONLY | O_DIRECTORY,
                Errno::ENOTDIR,
            ),
            // The kernel follows links before it opens a node.
            (own(ProcessFile::Exe), O_RDONLY, Errno::ELOOP),
            (
                own(ProcessFile::FdLink(0)),
                O_RDONLY | O_NOFOLLOW,
                Errno::ELOOP,
            ),
            (PseudoNode::ProcSelf, O_RDONLY, Errno::ELOOP),
        ] {
            assert_eq!(
                pseudo.open_node(&mut fds, node, flags),
                Err(error),
                "{node:?}"
            );
        }
        let comm = pseudo.open_node(&mut fds, own(ProcessFile::Comm), O_RDWR);
        assert_eq!(pseudo.try_close_fd(&mut fds, comm.unwrap()), Ok(Some(0)));

        // `lseek` goes anywhere, but there is no end to go to unless Linux knows the size, too.
        let mut open = |node, flags| pseudo.open_node(&mut fds, node, flags).unwrap();
        let stat_fd = open(own(ProcessFile::Stat), O_RDONLY);
        let cmdline_fd = open(own(ProcessFile::Cmdline), O_RDONLY);
        let dir_fd = open(own(ProcessFile::FdDir), O_RDONLY | O_DIRECTORY);
        for (fd, offset, whence, expected) in [
            (stat_fd, 5, SEEK_SET, Ok(Some(5))),
            (stat_fd, -2, SEEK_CUR, Ok(Some(3))),
            (stat_fd, -4, SEEK_CUR, Err(Errno::EINVAL)),
            (stat_fd, -1, SEEK_SET, Err(Errno::EINVAL)),
            (stat_fd, 0, SEEK_END, Err(Errno::EINVAL)),
            (cmdline_fd, 0, SEEK_END, Ok(Some(0))),
        ] {
            let moved = pseudo.try_lseek_fd(&mut fds, fd, offset, whence);
            assert_eq!(moved, expected, "{offset} {whence}");
        }
        assert_eq!(pseudo.try_write_fd(&fds, stat_fd, va, 1), Err(Errno::EBADF));

        // While a call through a cloned table (`fork`) holds the offset, others are refused.
        let forked = fds.clone();
        let held = [stat_fd, dir_fd].map(|fd| forked.get(fd).unwrap().hold_offset().unwrap());
        assert_eq!(
            pseudo.try_lseek_fd(&mut fds, stat_fd, 0, SEEK_SET),
            Err(Errno::EAGAIN)
        );
        assert_eq!(
            pseudo.try_getdents64_fd(&mut frame, asid, &mut fds, dir_fd, va, 512, &[]),
            Err(Errno::EAGAIN)
        );
        drop(held);
        assert_eq!(forked.get(stat_fd).unwrap().offset(), 3);

        // A buffer for a few names, and descriptors that open and close in between.
        let mut names = Vec::new();
        for numbers in [&[0, 1, 2, 5][..], &[0, 2, 5, 6], &[1, 5, 6], &[1, 5, 6]] {
            let len = pseudo
                .try_getdents64_fd(&mut frame, asid, &mut fds, dir_fd, va, 72, numbers)
                .unwrap()
                .unwrap();
            let mut entries = vec![0u8; len as usize];
            let space = frame.user_space();
            space.copy_from_user(asid, va, &mut entries).unwrap();
            let mut entries = entries.as_slice();
            while !entries.is_empty() {
                let len = u16::from_le_bytes([entries[16], entries[17]]);
                let (entry, rest) = entries.split_at(usize::from(len));
                let name = entry[19..].split(|&byte| byte == 0).next().unwrap();
                names.push(String::from_utf8(name.to_vec()).unwrap());
                entries = rest;
            }
        }
        assert_eq!(names, [".", "..", "0", "2", "5", "6"]);

        for fd in [stat_fd, cmdline_fd, dir_fd] {
            assert_eq!(pseudo.try_close_fd(&mut fds, fd), Ok(Some(0)));
        }
        assert_eq!(pseudo.open_count(), 0);

        // Verify caller-driven release_ofd on dup2_replacing eviction and FDTable::close_all.
        let mut open = |node| pseudo.open_node(&mut fds, node, O_RDWR).unwrap();
        let (p1, p2) = (open(PseudoNode::DevNull), open(PseudoNode::DevZero));
        assert_eq!(pseudo.open_count(), 2);
        let (_, evicted) = fds.dup2_replacing(p1, p2).unwrap();
        if let Some(ofd) = evicted {
            pseudo.release_ofd(&ofd);
        }
        assert_eq!(pseudo.open_count(), 1);
        for ofd in fds.close_all() {
            pseudo.release_ofd(&ofd);
        }
        assert_eq!(pseudo.open_count(), 0);
    }

    #[test]
    fn nodes_have_paths_and_inodes() {
        let task = ProcTask::process(TaskId::new(31).unwrap());
        let thread = ProcTask {
            tid: TaskId::new(33),
            ..task
        };
        let dirs = [
            PseudoNode::DevDir,
            PseudoNode::DevPtsDir,
            PseudoNode::ProcDir,
            PseudoNode::ProcSysDir,
            PseudoNode::ProcSysKernelDir,
            PseudoNode::ProcSysKernelRandomDir,
            PseudoNode::ProcSysVmDir,
            PseudoNode::Process(task, ProcessFile::Dir),
            PseudoNode::Process(task, ProcessFile::FdDir),
            PseudoNode::Process(task, ProcessFile::TaskDir),
            PseudoNode::Process(thread, ProcessFile::Dir),
            PseudoNode::Process(thread, ProcessFile::FdDir),
        ];
        let mut inodes = BTreeMap::new();
        for dir in dirs {
            let dir_path = String::from_utf8(dir.dir_path().unwrap()).unwrap();
            for entry in pseudo_dir_entries(dir, &[3, 33]).unwrap() {
                let name = String::from_utf8(entry.name).unwrap();
                let earlier = inodes.insert(entry.node.ino(), entry.node);
                assert!(earlier.is_none_or(|node| node == entry.node), "{earlier:?}");
                if name == "." || name == ".." {
                    continue;
                }
                let path = alloc::format!("{dir_path}/{name}");
                let found = resolve_pseudo_path(path.as_bytes(), reader());
                assert_eq!(found, Ok(PseudoPathMatch::Node(entry.node)), "{path}");
                // `/dev/ptmx` is in two directories.
                if entry.node != PseudoNode::DevPtmx {
                    assert_eq!(entry.node.path(), Some(path.into_bytes()));
                    assert_eq!(parent_dir(entry.node), dir);
                }
            }
        }
    }
}
