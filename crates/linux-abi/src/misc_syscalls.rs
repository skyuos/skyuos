//! Miscellaneous Linux syscalls (`getrandom`, `uname`, identity/session/`umask`,
//! `prlimit64`/`getrlimit`/`setrlimit`, `sysinfo`, `getcpu`) and virtual `/dev/*`
//! and `/proc/*` pseudo-files (design §5).
//!
//! All state transitions run sequentially under `&self`/`&mut self` (no `Rc`/`RefCell`,
//! no `unsafe`, `#![no_std]` + `alloc`), leaving `snapfs-core` and `process.rs` untouched.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::mem::size_of;

use frame_api::{EventMask, VerifiedFrame, VmSpaceOps};
use hv_abi::{ProtFlags, PAGE_SIZE};

use crate::errno::Errno;
use crate::fd_table::{
    FDTable, FdFlags, ObjectId, OfdKind, OpenFileDesc, OpenFlags, DEFAULT_MAX_FDS, O_CLOEXEC,
    O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK, O_TRUNC,
};
use crate::file_syscalls::{
    encode_dirent64, FsContext, LinuxStat, Statx, StatxTimestamp, AT_EMPTY_PATH, DT_DIR, DT_LNK,
    DT_REG, SEEK_CUR, SEEK_END, SEEK_SET, STATX_BASIC_STATS, S_IFDIR, S_IFLNK, S_IFREG,
};
use crate::process::{Credentials, ProcessTable};
use crate::pty::{slave_device, PtyEnd, PtySide, PTS_MAJOR};
use crate::scheduler::NSEC_PER_SEC;
use crate::task::{Task, TaskId};
use crate::user_copy::{copy_to_user_chunked, validate_user_range, PREEMPT_COPY_CHUNK};
use crate::vm_mappings::{MmapFlags, VmMapSet};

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

/// Maximum path length accepted by [`PseudoFs`] resolution.
pub const PSEUDO_MAX_PATH_LEN: usize = 256;
/// Maximum number of path components accepted by [`PseudoFs`] resolution.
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
/// SkyuOS agent microVMs run 1 vCPU on NUMA node `0` (design §4.2).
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
    /// `/proc/self`
    ProcSelfDir,
    /// `/proc/self/cmdline`
    ProcSelfCmdline,
    /// `/proc/self/environ`
    ProcSelfEnviron,
    /// `/proc/self/exe` (symlink)
    ProcSelfExe,
    /// `/proc/self/maps`
    ProcSelfMaps,
    /// `/proc/self/stat`
    ProcSelfStat,
    /// `/proc/self/status`
    ProcSelfStatus,
    /// `/proc/self/fd` (directory)
    ProcSelfFdDir,
    /// `/proc/self/fd/<fd>` (symlink)
    ProcSelfFdLink(i32),
    /// `/proc/meminfo`
    ProcMeminfo,
    /// `/proc/cpuinfo`
    ProcCpuinfo,
    /// `/proc/uptime`
    ProcUptime,
    /// `/proc/version`
    ProcVersion,
    /// `/proc/sys`
    ProcSysDir,
    /// `/proc/sys/kernel`
    ProcSysKernelDir,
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
        matches!(
            self,
            Self::DevDir
                | Self::DevPtsDir
                | Self::ProcDir
                | Self::ProcSelfDir
                | Self::ProcSelfFdDir
                | Self::ProcSysDir
                | Self::ProcSysKernelDir
                | Self::ProcSysKernelRandomDir
                | Self::ProcSysVmDir
        )
    }

    /// Returns the path of this directory, or `None` if this node is not a directory.
    pub const fn dir_path(self) -> Option<&'static [u8]> {
        Some(match self {
            Self::DevDir => b"/dev",
            Self::DevPtsDir => b"/dev/pts",
            Self::ProcDir => b"/proc",
            Self::ProcSelfDir => b"/proc/self",
            Self::ProcSelfFdDir => b"/proc/self/fd",
            Self::ProcSysDir => b"/proc/sys",
            Self::ProcSysKernelDir => b"/proc/sys/kernel",
            Self::ProcSysKernelRandomDir => b"/proc/sys/kernel/random",
            Self::ProcSysVmDir => b"/proc/sys/vm",
            _ => return None,
        })
    }

    /// Returns `true` if this node is a virtual symlink.
    pub const fn is_symlink(self) -> bool {
        matches!(
            self,
            Self::DevFd | Self::DevStd(_) | Self::ProcSelfExe | Self::ProcSelfFdLink(_)
        )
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

    /// Returns how many bytes one read of this node gives at most.
    pub(crate) const fn most_to_read(self) -> u64 {
        match self {
            Self::DevNull => 0,
            Self::DevZero | Self::DevRandom | Self::DevUrandom => u64::MAX,
            _ => PSEUDO_MAX_RENDER_BYTES as u64,
        }
    }

    /// Returns `true` if this node belongs to `/proc`.
    pub const fn is_proc(self) -> bool {
        !self.is_chr() && !matches!(self, Self::DevDir | Self::DevPtsDir)
    }

    /// Returns `true` if writes are permitted on this node (`/dev/*` devices only).
    pub const fn is_writable(self) -> bool {
        self.is_chr()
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
        } else if self.is_chr() {
            S_IFCHR | 0o666
        } else if self.is_dir() {
            S_IFDIR | 0o555
        } else if self.is_symlink() {
            S_IFLNK | 0o500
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
            Self::ProcSelfDir => BASE + 101,
            Self::ProcSelfCmdline => BASE + 102,
            Self::ProcSelfEnviron => BASE + 103,
            Self::ProcSelfExe => BASE + 104,
            Self::ProcSelfMaps => BASE + 105,
            Self::ProcSelfStat => BASE + 106,
            Self::ProcSelfStatus => BASE + 107,
            Self::ProcSelfFdDir => BASE + 108,
            Self::ProcMeminfo => BASE + 120,
            Self::ProcCpuinfo => BASE + 121,
            Self::ProcUptime => BASE + 122,
            Self::ProcVersion => BASE + 123,
            Self::ProcSysDir => BASE + 130,
            Self::ProcSysKernelDir => BASE + 131,
            Self::ProcSysKernelRandomDir => BASE + 132,
            Self::ProcSysKernelRandomBootId => BASE + 133,
            Self::ProcSysVmDir => BASE + 134,
            Self::ProcSysVmOvercommitMemory => BASE + 135,
            Self::ProcSelfFdLink(fd) => BASE + 0x0100_0000 + (fd as u64),
            Self::DevPts(index) => BASE + 0x0200_0000_0000 + (index as u64),
        }
    }
}

/// Result of classifying a path against the virtual `/dev` and `/proc` mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PseudoPathMatch {
    /// Path does not belong to `/dev` or `/proc`; caller should fall through to SnapFS `FsOps`.
    NotPseudo,
    /// Path matched a valid virtual node.
    Node(PseudoNode),
    /// The path goes on behind `/proc/self/fd/<n>`, so it is one in the directory that the
    /// descriptor refers to.
    BehindDescriptor(i32),
    /// Path falls under `/dev` or `/proc`, but no such entry exists (`ENOENT`).
    MissingInPseudo,
}

/// Parses a strictly canonical non-negative ASCII decimal FD name (`"0"` or `[1-9][0-9]*`).
fn parse_canonical_fd(bytes: &[u8]) -> Option<i32> {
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

/// Normalizes an absolute path and classifies whether it falls inside `/dev` or `/proc`.
///
/// Paths can have any length and depth. Those with more than [`PSEUDO_MAX_COMPONENTS`] names inside
/// of `/dev` or `/proc` match no node, so a directory tree in `/dev/shm` can be as deep as any other.
///
/// Enforces exact component boundary matching so paths like `/proc/self2`, `/proc2/meminfo`,
/// or `/dev2/null` never alias `/proc/self`, `/proc`, or `/dev`. Returns [`Errno::ENOTDIR`] if a
/// trailing slash targets a non-directory pseudo node.
pub fn resolve_pseudo_path(path: &[u8]) -> Result<PseudoPathMatch, Errno> {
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
    if let [b"proc", b"self", b"fd", fd, _, ..] | [b"dev", b"fd", fd, _, ..] =
        &parts[..depth.min(PSEUDO_MAX_COMPONENTS)]
    {
        return Ok(match parse_canonical_fd(fd) {
            Some(fd) => PseudoPathMatch::BehindDescriptor(fd),
            None => PseudoPathMatch::MissingInPseudo,
        });
    }
    let names = &parts[..depth.min(PSEUDO_MAX_COMPONENTS)];
    if names
        .iter()
        .any(|name| name.len() > snapfs_core::MAX_DIR_NAME_LEN)
    {
        return Err(Errno::ENAMETOOLONG);
    }

    let matched = match names {
        [b"dev"] => PseudoPathMatch::Node(PseudoNode::DevDir),
        [b"dev", b"null"] => PseudoPathMatch::Node(PseudoNode::DevNull),
        [b"dev", b"zero"] => PseudoPathMatch::Node(PseudoNode::DevZero),
        [b"dev", b"random"] => PseudoPathMatch::Node(PseudoNode::DevRandom),
        [b"dev", b"urandom"] => PseudoPathMatch::Node(PseudoNode::DevUrandom),
        [b"dev", b"tty"] => PseudoPathMatch::Node(PseudoNode::DevTty),
        [b"dev", b"ptmx"] | [b"dev", b"pts", b"ptmx"] => PseudoPathMatch::Node(PseudoNode::DevPtmx),
        [b"dev", b"pts"] => PseudoPathMatch::Node(PseudoNode::DevPtsDir),
        [b"dev", b"fd"] if trailing_slash => PseudoPathMatch::Node(PseudoNode::ProcSelfFdDir),
        [b"dev", b"fd"] => PseudoPathMatch::Node(PseudoNode::DevFd),
        [b"dev", b"stdin"] => PseudoPathMatch::Node(PseudoNode::DevStd(0)),
        [b"dev", b"stdout"] => PseudoPathMatch::Node(PseudoNode::DevStd(1)),
        [b"dev", b"stderr"] => PseudoPathMatch::Node(PseudoNode::DevStd(2)),
        [b"dev", b"pts", index] => match parse_canonical_fd(index) {
            Some(index) => PseudoPathMatch::Node(PseudoNode::DevPts(index as u32)),
            None => PseudoPathMatch::MissingInPseudo,
        },
        [b"proc"] => PseudoPathMatch::Node(PseudoNode::ProcDir),
        [b"proc", b"self"] => PseudoPathMatch::Node(PseudoNode::ProcSelfDir),
        [b"proc", b"self", b"cmdline"] => PseudoPathMatch::Node(PseudoNode::ProcSelfCmdline),
        [b"proc", b"self", b"environ"] => PseudoPathMatch::Node(PseudoNode::ProcSelfEnviron),
        [b"proc", b"self", b"exe"] => PseudoPathMatch::Node(PseudoNode::ProcSelfExe),
        [b"proc", b"self", b"maps"] => PseudoPathMatch::Node(PseudoNode::ProcSelfMaps),
        [b"proc", b"self", b"stat"] => PseudoPathMatch::Node(PseudoNode::ProcSelfStat),
        [b"proc", b"self", b"status"] => PseudoPathMatch::Node(PseudoNode::ProcSelfStatus),
        [b"proc", b"self", b"fd"] => PseudoPathMatch::Node(PseudoNode::ProcSelfFdDir),
        [b"proc", b"self", b"fd", fd] | [b"dev", b"fd", fd] => match parse_canonical_fd(fd) {
            Some(fd) if trailing_slash => PseudoPathMatch::BehindDescriptor(fd),
            Some(fd) => PseudoPathMatch::Node(PseudoNode::ProcSelfFdLink(fd)),
            None => PseudoPathMatch::MissingInPseudo,
        },
        [b"proc", b"meminfo"] => PseudoPathMatch::Node(PseudoNode::ProcMeminfo),
        [b"proc", b"cpuinfo"] => PseudoPathMatch::Node(PseudoNode::ProcCpuinfo),
        [b"proc", b"uptime"] => PseudoPathMatch::Node(PseudoNode::ProcUptime),
        [b"proc", b"version"] => PseudoPathMatch::Node(PseudoNode::ProcVersion),
        [b"proc", b"sys"] => PseudoPathMatch::Node(PseudoNode::ProcSysDir),
        [b"proc", b"sys", b"kernel"] => PseudoPathMatch::Node(PseudoNode::ProcSysKernelDir),
        [b"proc", b"sys", b"kernel", b"random"] => {
            PseudoPathMatch::Node(PseudoNode::ProcSysKernelRandomDir)
        }
        [b"proc", b"sys", b"kernel", b"random", b"boot_id"] => {
            PseudoPathMatch::Node(PseudoNode::ProcSysKernelRandomBootId)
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

/// Borrowed snapshot of process and host metadata used to render `/proc/*` files.
#[derive(Clone, Debug)]
pub struct ProcSnapshot<'a> {
    pub pid: TaskId,
    pub ppid: TaskId,
    pub pgid: TaskId,
    pub sid: TaskId,
    pub creds: Credentials,
    pub thread_count: usize,
    pub comm: &'a [u8],
    pub cmdline: &'a [u8],
    pub environ: &'a [u8],
    pub exe_path: &'a [u8],
    pub vmas: Option<&'a VmMapSet>,
    pub fds: Option<&'a FDTable<OfdKind>>,
    pub fd_targets: Option<&'a BTreeMap<i32, Vec<u8>>>,
    /// Number of the controlling terminal, and its foreground process group.
    pub terminal: Option<(u32, Option<TaskId>)>,
    pub total_mem_bytes: u64,
    pub free_mem_bytes: u64,
    pub monotonic_ns: u64,
    pub uts: &'a UtsName,
    pub boot_id: [u8; 16],
}

impl<'a> ProcSnapshot<'a> {
    /// Builds a minimal snapshot for callers that only need basic `/proc` fields.
    pub const fn minimal(
        pid: TaskId,
        ppid: TaskId,
        creds: Credentials,
        uts: &'a UtsName,
        boot_id: [u8; 16],
    ) -> Self {
        Self {
            pid,
            ppid,
            pgid: pid,
            sid: pid,
            creds,
            thread_count: 1,
            comm: b"skyuos",
            cmdline: b"",
            environ: b"",
            exe_path: b"/bin/init",
            vmas: None,
            fds: None,
            fd_targets: None,
            terminal: None,
            total_mem_bytes: 0,
            free_mem_bytes: 0,
            monotonic_ns: 0,
            uts,
            boot_id,
        }
    }

    fn memory_usage(&self) -> (u64, u64) {
        let Some(vmas) = self.vmas else {
            return (0, 0);
        };
        let mut vsize = 0u64;
        let mut rss_pages = 0u64;
        for vma in vmas.iter() {
            vsize = vsize.saturating_add(vma.len());
            rss_pages = rss_pages.saturating_add(vma.allocated_page_count() as u64);
        }
        (vsize, rss_pages)
    }

    fn sanitized_comm(&self) -> [u8; 15] {
        let mut out = [0u8; 15];
        for (n, &b) in self.comm.iter().enumerate() {
            if n >= out.len() {
                break;
            }
            if b == 0 || b == b'\n' || b == b')' {
                break;
            }
            out[n] = b;
        }
        out
    }

    fn comm_str<'b>(&self, buf: &'b [u8; 15]) -> &'b str {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        core::str::from_utf8(&buf[..end]).unwrap_or("skyuos")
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

/// Renders `/proc/self/maps` from a [`VmMapSet`] into a bounded buffer.
pub fn render_proc_maps(vmas: Option<&VmMapSet>, max_bytes: usize) -> Vec<u8> {
    let cap = max_bytes.min(PSEUDO_MAX_RENDER_BYTES);
    let mut out = BoundedBuf::new(cap);
    let Some(vmas) = vmas else {
        return out.into_vec();
    };
    for vma in vmas.iter() {
        let r = if vma.prot.contains(ProtFlags::READ) {
            'r'
        } else {
            '-'
        };
        let w = if vma.prot.contains(ProtFlags::WRITE) {
            'w'
        } else {
            '-'
        };
        let x = if vma.prot.contains(ProtFlags::EXEC) {
            'x'
        } else {
            '-'
        };
        let s = if vma.flags.contains(MmapFlags::SHARED) {
            's'
        } else {
            'p'
        };
        let mut line = BoundedBuf::new(128);
        if writeln!(
            line,
            "{:08x}-{:08x} {r}{w}{x}{s} 00000000 00:00 0",
            vma.start, vma.end
        )
        .is_err()
        {
            break;
        }
        if out.push_bytes(&line.data).is_err() {
            break;
        }
    }
    out.into_vec()
}

/// Renders the byte content of any readable `/proc/*` regular pseudo-file, strictly bounded by
/// [`PSEUDO_MAX_RENDER_BYTES`].
pub fn render_proc_node(node: PseudoNode, snap: &ProcSnapshot<'_>) -> Result<Vec<u8>, Errno> {
    let mut out = BoundedBuf::new(PSEUDO_MAX_RENDER_BYTES);
    match node {
        PseudoNode::ProcSelfCmdline => {
            out.push_bytes_trunc(snap.cmdline);
        }
        PseudoNode::ProcSelfEnviron => {
            out.push_bytes_trunc(snap.environ);
        }
        PseudoNode::ProcSelfMaps => {
            return Ok(render_proc_maps(snap.vmas, PSEUDO_MAX_RENDER_BYTES));
        }
        PseudoNode::ProcSelfStat => {
            let comm_buf = snap.sanitized_comm();
            let comm = snap.comm_str(&comm_buf);
            let (vsize, rss_pages) = snap.memory_usage();
            let threads = snap.thread_count.max(1);
            // Exact 52-field Linux `proc_pid_stat(5)` layout:
            //  1 pid, 2 (comm), 3 state, 4 ppid, 5 pgrp, 6 session, 7 tty_nr, 8 tpgid, 9 flags,
            //  10..17 minflt/cminflt/majflt/cmajflt/utime/stime/cutime/cstime (8 zeros),
            //  18 priority (20), 19 nice (0), 20 num_threads, 21 itrealvalue (0), 22 starttime (0),
            //  23 vsize, 24 rss, 25 rsslim, 26..37 (12 zeros), 38 exit_signal (17), 39 processor (0),
            //  40..52 (13 zeros).
            let (tty_nr, tpgid) = snap.terminal.map_or((0, -1), |(index, group)| {
                (
                    slave_device(index),
                    group.map_or(-1, |g| i64::from(g.get())),
                )
            });
            let _ = writeln!(
                out,
                "{} ({comm}) R {} {} {} {tty_nr} {tpgid} 0 0 0 0 0 0 0 0 0 20 0 {threads} 0 0 {vsize} {rss_pages} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
                snap.pid.get(),
                snap.ppid.get(),
                snap.pgid.get(),
                snap.sid.get(),
            );
        }
        PseudoNode::ProcSelfStatus => {
            let comm_buf = snap.sanitized_comm();
            let comm = snap.comm_str(&comm_buf);
            let (vsize, rss_pages) = snap.memory_usage();
            let vsize_kb = vsize / 1024;
            let rss_kb = rss_pages.saturating_mul(PAGE_SIZE / 1024);
            let threads = snap.thread_count.max(1);
            let _ = writeln!(out, "Name:\t{comm}");
            let _ = writeln!(out, "State:\tR (running)");
            let _ = writeln!(out, "Tgid:\t{}", snap.pid.get());
            let _ = writeln!(out, "Pid:\t{}", snap.pid.get());
            let _ = writeln!(out, "PPid:\t{}", snap.ppid.get());
            let _ = writeln!(
                out,
                "Uid:\t{}\t{}\t{}\t{}",
                snap.creds.uid, snap.creds.euid, snap.creds.suid, snap.creds.euid
            );
            let _ = writeln!(
                out,
                "Gid:\t{}\t{}\t{}\t{}",
                snap.creds.gid, snap.creds.egid, snap.creds.sgid, snap.creds.egid
            );
            let _ = writeln!(out, "Threads:\t{threads}");
            let _ = writeln!(out, "VmSize:\t{vsize_kb} kB");
            let _ = writeln!(out, "VmRSS:\t{rss_kb} kB");
        }
        PseudoNode::ProcMeminfo => {
            let total_kb = snap.total_mem_bytes / 1024;
            let free_kb = snap.free_mem_bytes / 1024;
            let _ = writeln!(out, "MemTotal:       {total_kb} kB");
            let _ = writeln!(out, "MemFree:        {free_kb} kB");
            let _ = writeln!(out, "MemAvailable:   {free_kb} kB");
            let _ = writeln!(out, "Buffers:        0 kB");
            let _ = writeln!(out, "Cached:         0 kB");
            let _ = writeln!(out, "SwapTotal:      0 kB");
            let _ = writeln!(out, "SwapFree:       0 kB");
        }
        PseudoNode::ProcCpuinfo => {
            let _ = writeln!(out, "processor\t: 0");
            let _ = writeln!(out, "vendor_id\t: SkyuOS");
            let _ = writeln!(out, "model name\t: SkyuOS vCPU");
            let _ = writeln!(out, "cpu cores\t: 1");
            let _ = writeln!(out, "siblings\t: 1");
            let _ = writeln!(out, "flags\t\t: fpu sse sse2 sse4_1 sse4_2 x2apic rdrand");
        }
        PseudoNode::ProcUptime => {
            let secs = snap.monotonic_ns / NSEC_PER_SEC;
            let centisecs = (snap.monotonic_ns % NSEC_PER_SEC) / 10_000_000;
            let _ = writeln!(out, "{secs}.{centisecs:02} {secs}.{centisecs:02}");
        }
        PseudoNode::ProcVersion => {
            let sysname =
                core::str::from_utf8(uts_field_bytes(&snap.uts.sysname)).unwrap_or("Linux");
            let release =
                core::str::from_utf8(uts_field_bytes(&snap.uts.release)).unwrap_or("6.12.0-skyuos");
            let version =
                core::str::from_utf8(uts_field_bytes(&snap.uts.version)).unwrap_or("#1 SMP SkyuOS");
            let _ = writeln!(out, "{sysname} version {release} (skyuos) {version}");
        }
        PseudoNode::ProcSysKernelRandomBootId => {
            let b = &snap.boot_id;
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
    Ok(out.into_vec())
}

/// Returns the target of a symlink in `/dev`, or `None` if `node` is something else.
pub(crate) const fn fixed_link_target(node: PseudoNode) -> Option<&'static [u8]> {
    match node {
        PseudoNode::DevFd => Some(b"/proc/self/fd"),
        PseudoNode::DevStd(0) => Some(b"/proc/self/fd/0"),
        PseudoNode::DevStd(1) => Some(b"/proc/self/fd/1"),
        PseudoNode::DevStd(_) => Some(b"/proc/self/fd/2"),
        _ => None,
    }
}

/// Returns the target of a symlink in `/dev` or `/proc`.
pub fn readlink_pseudo_node(node: PseudoNode, snap: &ProcSnapshot<'_>) -> Result<Vec<u8>, Errno> {
    match node {
        PseudoNode::ProcSelfExe => {
            let cap = snap.exe_path.len().min(PSEUDO_MAX_PATH_LEN);
            Ok(snap.exe_path[..cap].to_vec())
        }
        PseudoNode::ProcSelfFdLink(fd) => {
            let fds = snap.fds.ok_or(Errno::ENOENT)?;
            let desc = fds.get(fd).map_err(|_| Errno::ENOENT)?;
            if let Some(targets) = snap.fd_targets {
                if let Some(path) = targets.get(&fd) {
                    let cap = path.len().min(PSEUDO_MAX_PATH_LEN);
                    return Ok(path[..cap].to_vec());
                }
            }
            Ok(default_fd_target(desc))
        }
        _ => fixed_link_target(node)
            .map(<[u8]>::to_vec)
            .ok_or(Errno::EINVAL),
    }
}

/// Builds a [`Statx`] record for a [`PseudoNode`].
pub fn statx_for_pseudo_node(node: PseudoNode, snap: Option<&ProcSnapshot<'_>>) -> Statx {
    let (dev_major, dev_minor) = node.dev();
    let (rdev_major, rdev_minor) = node.rdev();
    let zero_ts = StatxTimestamp {
        tv_sec: 0,
        tv_nsec: 0,
        reserved: 0,
    };
    let size = if let Some(target) = fixed_link_target(node) {
        target.len() as u64
    } else if node.is_symlink() {
        snap.and_then(|s| readlink_pseudo_node(node, s).ok())
            .map_or(0, |v| v.len() as u64)
    } else {
        0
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

/// Builds a [`LinuxStat`] record for a [`PseudoNode`].
pub fn fstat_for_pseudo_node(node: PseudoNode, snap: Option<&ProcSnapshot<'_>>) -> LinuxStat {
    LinuxStat::from_statx(&statx_for_pseudo_node(node, snap))
}

/// Returns a slice of `data` starting at byte `offset`, clamped to `dst_len` (EOF = `&[]`).
fn slice_at_offset(data: &[u8], offset: u64, dst_len: usize) -> &[u8] {
    let Ok(off) = usize::try_from(offset) else {
        return &[];
    };
    if off >= data.len() {
        return &[];
    }
    let end = off.saturating_add(dst_len).min(data.len());
    &data[off..end]
}

/// Lists directory entries `(name, ino, d_type)` for a virtual directory node.
fn pseudo_dir_entries(
    node: PseudoNode,
    fds: Option<&FDTable<OfdKind>>,
    terminals: &BTreeMap<u32, TerminalNode>,
) -> Result<Vec<(Vec<u8>, u64, u8)>, Errno> {
    let mut entries = Vec::new();
    entries.push((b".".to_vec(), node.ino(), DT_DIR));
    entries.push((b"..".to_vec(), PseudoNode::ProcDir.ino(), DT_DIR));

    match node {
        PseudoNode::DevDir => {
            entries[1].1 = node.ino();
            for (name, child) in [
                (&b"null"[..], PseudoNode::DevNull),
                (&b"zero"[..], PseudoNode::DevZero),
                (&b"random"[..], PseudoNode::DevRandom),
                (&b"urandom"[..], PseudoNode::DevUrandom),
                (&b"tty"[..], PseudoNode::DevTty),
                (&b"ptmx"[..], PseudoNode::DevPtmx),
                (&b"pts"[..], PseudoNode::DevPtsDir),
                (&b"fd"[..], PseudoNode::DevFd),
                (&b"stdin"[..], PseudoNode::DevStd(0)),
                (&b"stdout"[..], PseudoNode::DevStd(1)),
                (&b"stderr"[..], PseudoNode::DevStd(2)),
            ] {
                entries.push((name.to_vec(), child.ino(), child.d_type()));
            }
        }
        PseudoNode::DevPtsDir => {
            entries[1].1 = PseudoNode::DevDir.ino();
            entries.push((b"ptmx".to_vec(), PseudoNode::DevPtmx.ino(), DT_CHR));
            for &index in terminals.keys() {
                let mut name = BoundedBuf::new(16);
                let _ = write!(name, "{index}");
                let ino = PseudoNode::DevPts(index).ino();
                entries.push((name.into_vec(), ino, DT_CHR));
            }
        }
        PseudoNode::ProcDir => {
            for (name, child) in [
                (&b"cpuinfo"[..], PseudoNode::ProcCpuinfo),
                (&b"meminfo"[..], PseudoNode::ProcMeminfo),
                (&b"self"[..], PseudoNode::ProcSelfDir),
                (&b"sys"[..], PseudoNode::ProcSysDir),
                (&b"uptime"[..], PseudoNode::ProcUptime),
                (&b"version"[..], PseudoNode::ProcVersion),
            ] {
                entries.push((name.to_vec(), child.ino(), child.d_type()));
            }
        }
        PseudoNode::ProcSelfDir => {
            for (name, child) in [
                (&b"cmdline"[..], PseudoNode::ProcSelfCmdline),
                (&b"environ"[..], PseudoNode::ProcSelfEnviron),
                (&b"exe"[..], PseudoNode::ProcSelfExe),
                (&b"fd"[..], PseudoNode::ProcSelfFdDir),
                (&b"maps"[..], PseudoNode::ProcSelfMaps),
                (&b"stat"[..], PseudoNode::ProcSelfStat),
                (&b"status"[..], PseudoNode::ProcSelfStatus),
            ] {
                entries.push((name.to_vec(), child.ino(), child.d_type()));
            }
        }
        PseudoNode::ProcSelfFdDir => {
            entries[1].1 = PseudoNode::ProcSelfDir.ino();
            if let Some(fds) = fds {
                for (fd, _) in fds.open_fds() {
                    if entries.len() >= 1026 {
                        break;
                    }
                    let mut name_buf = BoundedBuf::new(16);
                    let _ = write!(name_buf, "{fd}");
                    let child = PseudoNode::ProcSelfFdLink(fd);
                    entries.push((name_buf.into_vec(), child.ino(), DT_LNK));
                }
            }
        }
        PseudoNode::ProcSysDir => {
            for (name, child) in [
                (&b"kernel"[..], PseudoNode::ProcSysKernelDir),
                (&b"vm"[..], PseudoNode::ProcSysVmDir),
            ] {
                entries.push((name.to_vec(), child.ino(), child.d_type()));
            }
        }
        PseudoNode::ProcSysKernelDir => {
            entries[1].1 = PseudoNode::ProcSysDir.ino();
            entries.push((
                b"random".to_vec(),
                PseudoNode::ProcSysKernelRandomDir.ino(),
                DT_DIR,
            ));
        }
        PseudoNode::ProcSysKernelRandomDir => {
            entries[1].1 = PseudoNode::ProcSysKernelDir.ino();
            entries.push((
                b"boot_id".to_vec(),
                PseudoNode::ProcSysKernelRandomBootId.ino(),
                DT_REG,
            ));
        }
        PseudoNode::ProcSysVmDir => {
            entries[1].1 = PseudoNode::ProcSysDir.ino();
            entries.push((
                b"overcommit_memory".to_vec(),
                PseudoNode::ProcSysVmOvercommitMemory.ino(),
                DT_REG,
            ));
        }
        _ => return Err(Errno::ENOTDIR),
    }
    Ok(entries)
}

/// Virtual open-file table intercepting `/dev/*` and `/proc/*` alongside `LX06` [`snapfs_core::FsOps`].
///
/// Tracks open pseudo-file descriptions using [`OfdKind::Custom`] under
/// [`PSEUDO_OBJECT_ID_BASE`] with explicit reference counts for `fork`/`close`.
#[derive(Clone, Debug)]
pub struct PseudoFs {
    next_id: u64,
    open_files: BTreeMap<ObjectId, (PseudoNode, usize)>,
    /// The files in `/dev/pts`, by their numbers.
    terminals: BTreeMap<u32, TerminalNode>,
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

    /// Returns `true` if `node` exists. Only the files in `/dev/pts` come and go.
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
    pub fn statx(&self, node: PseudoNode, snap: Option<&ProcSnapshot<'_>>) -> Statx {
        let mut statx = statx_for_pseudo_node(node, snap);
        if let PseudoNode::DevPts(index) = node {
            if let Some(terminal) = self.terminals.get(&index) {
                statx.stx_mode = terminal.mode as u16;
                statx.stx_uid = terminal.uid;
                statx.stx_gid = terminal.gid;
            }
        }
        statx
    }

    /// Returns what `stat` reports for `node`.
    pub fn stat(&self, node: PseudoNode, snap: Option<&ProcSnapshot<'_>>) -> LinuxStat {
        LinuxStat::from_statx(&self.statx(node, snap))
    }

    /// Returns the number of live open pseudo-file descriptions.
    pub fn open_count(&self) -> usize {
        self.open_files.len()
    }

    /// Returns the [`PseudoNode`] that `desc` was opened by, or `None` if there is none.
    pub fn node_for_ofd(&self, desc: &OpenFileDesc<OfdKind>) -> Option<PseudoNode> {
        match desc.kind {
            OfdKind::Custom(id) => self.open_files.get(&id).map(|(node, _)| *node),
            OfdKind::Pty(PtyEnd { index, side }) => Some(match side {
                PtySide::Master => PseudoNode::DevPtmx,
                PtySide::Slave => PseudoNode::DevPts(index),
            }),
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
        if let OfdKind::Custom(id) = desc.kind {
            if let Some((_, refcount)) = self.open_files.get_mut(&id) {
                *refcount = refcount.checked_add(1).ok_or(Errno::EMFILE)?;
            }
        }
        Ok(())
    }

    /// Decrements the reference count for a closed pseudo-file OFD, removing it at `0`.
    pub fn release_ofd(&mut self, desc: &OpenFileDesc<OfdKind>) {
        if let OfdKind::Custom(id) = desc.kind {
            let remove = match self.open_files.get_mut(&id) {
                Some((_, refcount)) => {
                    *refcount = refcount.saturating_sub(1);
                    *refcount == 0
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

    /// Attempts to open `path` in [`PseudoFs`], returning `Ok(None)` if `path` is not under
    /// `/dev` or `/proc` so the caller can fall through to SnapFS `FsOps`.
    pub fn try_open_path(
        &mut self,
        fds: &mut FDTable<OfdKind>,
        path: &[u8],
        raw_flags: u32,
        _snap: &ProcSnapshot<'_>,
    ) -> Result<Option<i32>, Errno> {
        match resolve_pseudo_path(path)? {
            PseudoPathMatch::NotPseudo => Ok(None),
            PseudoPathMatch::MissingInPseudo | PseudoPathMatch::BehindDescriptor(_) => {
                Err(Errno::ENOENT)
            }
            PseudoPathMatch::Node(node) => self.open_node(fds, node, raw_flags).map(Some),
        }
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

        // Verify dynamic `/proc/self/fd/<n>` targets exist in the live FD table.
        if let PseudoNode::ProcSelfFdLink(target_fd) = node {
            if !fds.is_open(target_fd) {
                return Err(Errno::ENOENT);
            }
        }
        if node.is_symlink() {
            return Err(if raw_flags & O_DIRECTORY != 0 {
                Errno::ENOTDIR
            } else {
                Errno::ELOOP
            });
        }

        // Reject write-mode opens and truncations on read-only `/proc/*`.
        if node.is_proc() && (open_flags.is_writable() || (raw_flags & O_TRUNC) != 0) {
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
        self.open_files.insert(id, (node, 1));
        Ok(fd)
    }

    /// Reads directly from a [`PseudoNode`] at `offset` into `dst`.
    ///
    /// Preserves [`EntropyError::WouldBlock`] so blocking `/dev/random` callers can park the task
    /// rather than collapsing it to `EAGAIN`.
    pub fn read_node<E: EntropySource>(
        node: PseudoNode,
        offset: u64,
        dst: &mut [u8],
        mode: EntropyMode,
        snap: &ProcSnapshot<'_>,
        entropy: &mut E,
    ) -> Result<usize, EntropyError> {
        if node.is_dir() {
            return Err(EntropyError::Errno(Errno::EISDIR));
        }
        match node {
            PseudoNode::DevNull => Ok(0),
            PseudoNode::DevZero => {
                dst.fill(0);
                Ok(dst.len())
            }
            PseudoNode::DevRandom => {
                entropy.fill_bytes(dst, mode)?;
                Ok(dst.len())
            }
            PseudoNode::DevUrandom => {
                entropy.fill_bytes(dst, EntropyMode::Insecure)?;
                Ok(dst.len())
            }
            _ => {
                let rendered = render_proc_node(node, snap).map_err(EntropyError::Errno)?;
                let slice = slice_at_offset(&rendered, offset, dst.len());
                dst[..slice.len()].copy_from_slice(slice);
                Ok(slice.len())
            }
        }
    }

    /// Writes directly to a [`PseudoNode`], discarding bytes on `/dev/*` and rejecting `/proc/*`
    /// with [`Errno::EROFS`].
    pub fn write_node(node: PseudoNode, len: usize) -> Result<usize, Errno> {
        if node.is_proc() {
            return Err(Errno::EROFS);
        }
        if node.is_dir() {
            return Err(Errno::EISDIR);
        }
        Ok(len)
    }

    /// Reads from an open pseudo-file descriptor into user memory (updating `ofd.offset`).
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
        snap: &ProcSnapshot<'_>,
        entropy: &mut E,
    ) -> Result<Option<EntropyIoOutcome>, Errno>
    where
        F: VerifiedFrame,
        E: EntropySource,
    {
        self.try_read_fd_with_preempt(
            frame,
            asid,
            fds,
            fd,
            user_buf,
            len,
            snap,
            entropy,
            |_, _| Ok(()),
        )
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
        snap: &ProcSnapshot<'_>,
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
            _ => {
                validate_user_range(user_buf, len)?;
                let mut offset = fds.get(fd)?.hold_offset()?;
                let rendered = render_proc_node(node, snap)?;
                let slice = slice_at_offset(&rendered, offset.get(), len);
                copy_to_user_chunked(frame, asid, user_buf, slice, on_preempt_point)?;
                let n = slice.len() as u64;
                offset.set(offset.get().saturating_add(n));
                EntropyIoOutcome::Copied(n)
            }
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
        let written = Self::write_node(node, len)?;
        Ok(Some(written as u64))
    }

    /// `pread64` for pseudo-files (does not update `ofd.offset`).
    ///
    /// Always scrubs generated entropy from the temporary buffer even if `copy_to_user` fails, and
    /// preserves [`EntropyIoOutcome::WouldBlock`] for blocking `/dev/random` reads.
    #[allow(clippy::too_many_arguments)]
    pub fn try_pread64_fd<F, E>(
        &self,
        frame: &mut F,
        asid: u16,
        fds: &FDTable<OfdKind>,
        fd: i32,
        user_buf: u64,
        len: usize,
        offset: i64,
        snap: &ProcSnapshot<'_>,
        entropy: &mut E,
    ) -> Result<Option<EntropyIoOutcome>, Errno>
    where
        F: VerifiedFrame,
        E: EntropySource,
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
        if offset < 0 {
            return Err(Errno::EINVAL);
        }
        if !flags.is_readable() {
            return Err(Errno::EBADF);
        }
        validate_user_range(user_buf, len)?;
        let nonblock = flags.contains(OpenFlags::from_bits_truncate(O_NONBLOCK));
        let mode = match (node, nonblock) {
            (PseudoNode::DevUrandom, _) => EntropyMode::Insecure,
            (PseudoNode::DevRandom, true) => EntropyMode::NonBlock,
            _ => EntropyMode::Block,
        };
        let capped = len.min(PSEUDO_MAX_RENDER_BYTES);
        let mut buf = alloc::vec![0u8; capped];
        let n = match Self::read_node(node, offset as u64, &mut buf, mode, snap, entropy) {
            Ok(n) => n,
            Err(EntropyError::WouldBlock) if matches!(mode, EntropyMode::Block) => {
                if matches!(node, PseudoNode::DevRandom | PseudoNode::DevUrandom) {
                    buf.fill(0);
                }
                return Ok(Some(EntropyIoOutcome::WouldBlock));
            }
            Err(err) => {
                if matches!(node, PseudoNode::DevRandom | PseudoNode::DevUrandom) {
                    buf.fill(0);
                }
                return Err(Errno::from(err));
            }
        };
        let copy_res = copy_to_user_chunked(frame, asid, user_buf, &buf[..n], |_, _| Ok(()));
        if matches!(node, PseudoNode::DevRandom | PseudoNode::DevUrandom) {
            buf.fill(0);
        }
        copy_res?;
        Ok(Some(EntropyIoOutcome::Copied(n as u64)))
    }

    /// `lseek` for pseudo-files (`/dev/*` always returns `0`, `/proc/*` seeks over offset).
    pub fn try_lseek_fd(
        &self,
        fds: &mut FDTable<OfdKind>,
        fd: i32,
        offset: i64,
        whence: i32,
        snap: &ProcSnapshot<'_>,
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
                let size = if node.is_dir() {
                    0
                } else {
                    render_proc_node(node, snap)?.len() as i128
                };
                let next = size + (offset as i128);
                if next < 0 {
                    return Err(Errno::EINVAL);
                }
                u64::try_from(next).map_err(|_| Errno::EINVAL)?
            }
            _ => return Err(Errno::EINVAL),
        };
        position.set(new_off);
        Ok(Some(new_off))
    }

    /// `statx` for a pseudo path (or open pseudo FD when `AT_EMPTY_PATH` is set).
    #[allow(clippy::too_many_arguments)]
    pub fn try_statx<F: VerifiedFrame>(
        &self,
        frame: &mut F,
        asid: u16,
        fds: &FDTable<OfdKind>,
        dirfd: i32,
        path: &[u8],
        flags: u32,
        statx_va: u64,
        snap: &ProcSnapshot<'_>,
    ) -> Result<Option<u64>, Errno> {
        let node = if path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            let desc = match fds.get(dirfd) {
                Ok(d) => d,
                Err(_) => return Ok(None),
            };
            match self.node_for_ofd(desc) {
                Some(n) => n,
                None => return Ok(None),
            }
        } else {
            match resolve_pseudo_path(path)? {
                PseudoPathMatch::NotPseudo => return Ok(None),
                PseudoPathMatch::MissingInPseudo | PseudoPathMatch::BehindDescriptor(_) => {
                    return Err(Errno::ENOENT)
                }
                PseudoPathMatch::Node(n) => n,
            }
        };

        if let PseudoNode::ProcSelfFdLink(target_fd) = node {
            if !snap.fds.unwrap_or(fds).is_open(target_fd) {
                return Err(Errno::ENOENT);
            }
        }

        let bytes = self.statx(node, Some(snap)).to_le_bytes();
        validate_user_range(statx_va, bytes.len())?;
        frame
            .user_space_mut()
            .copy_to_user(asid, statx_va, &bytes)
            .map_err(Errno::from)?;
        Ok(Some(0))
    }

    /// `readlink` / `readlinkat` for pseudo symlinks (`/proc/self/exe`, `/proc/self/fd/<n>`).
    pub fn try_readlink<F: VerifiedFrame>(
        &self,
        frame: &mut F,
        asid: u16,
        path: &[u8],
        buf_va: u64,
        buf_len: usize,
        snap: &ProcSnapshot<'_>,
    ) -> Result<Option<u64>, Errno> {
        let node = match resolve_pseudo_path(path)? {
            PseudoPathMatch::NotPseudo => return Ok(None),
            PseudoPathMatch::MissingInPseudo | PseudoPathMatch::BehindDescriptor(_) => {
                return Err(Errno::ENOENT)
            }
            PseudoPathMatch::Node(n) => n,
        };
        if buf_len == 0 {
            return Err(Errno::EINVAL);
        }
        let target = readlink_pseudo_node(node, snap)?;
        let take = target.len().min(buf_len);
        validate_user_range(buf_va, take)?;
        if take > 0 {
            frame
                .user_space_mut()
                .copy_to_user(asid, buf_va, &target[..take])
                .map_err(Errno::from)?;
        }
        Ok(Some(take as u64))
    }

    /// `getdents64` for open virtual directory descriptors (`/dev`, `/proc`, `/proc/self`, `/proc/self/fd`, ...).
    #[allow(clippy::too_many_arguments)]
    pub fn try_getdents64_fd<F: VerifiedFrame>(
        &self,
        frame: &mut F,
        asid: u16,
        fds: &mut FDTable<OfdKind>,
        fd: i32,
        buf_va: u64,
        buf_len: usize,
        _snap: &ProcSnapshot<'_>,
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
        let start_idx = position.get() as usize;
        let entries = pseudo_dir_entries(node, Some(fds), &self.terminals)?;
        if start_idx >= entries.len() {
            return Ok(Some(0));
        }

        let cap = buf_len.min(PSEUDO_MAX_RENDER_BYTES);
        let mut out = alloc::vec![0u8; cap];
        let mut written = 0usize;
        let mut next_idx = start_idx;

        for (name, ino, d_type) in entries.iter().skip(start_idx) {
            match encode_dirent64(
                *ino,
                (next_idx + 1) as i64,
                *d_type,
                name,
                &mut out[written..],
            ) {
                Ok(reclen) => {
                    written += reclen;
                    next_idx += 1;
                }
                Err(_) => {
                    if written == 0 {
                        return Err(Errno::EINVAL);
                    }
                    break;
                }
            }
        }

        if written > 0 {
            copy_to_user_chunked(frame, asid, buf_va, &out[..written], |_, _| Ok(()))?;
        }
        position.set(next_idx as u64);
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
    use hv_abi::{UserRegs, PAGE_SIZE};

    use super::*;
    use crate::file_syscalls::{STATX_SIZE_BYTES, S_IFMT};
    use crate::frame_alloc::FrameAllocator;
    use crate::process::{init_pid, CloneArgs};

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

    #[test]
    fn pseudo_path_boundary_and_malformed_paths() {
        assert_eq!(
            resolve_pseudo_path(b"/dev/null"),
            Ok(PseudoPathMatch::Node(PseudoNode::DevNull))
        );
        assert_eq!(
            resolve_pseudo_path(b"/dev/./urandom"),
            Ok(PseudoPathMatch::Node(PseudoNode::DevUrandom))
        );
        assert_eq!(
            resolve_pseudo_path(b"/proc/self/../version"),
            Ok(PseudoPathMatch::Node(PseudoNode::ProcVersion))
        );
        assert_eq!(
            resolve_pseudo_path(b"/proc/self/fd/3"),
            Ok(PseudoPathMatch::Node(PseudoNode::ProcSelfFdLink(3)))
        );

        // Strict boundary checks: /proc/self2 must NOT match /proc/self!
        assert_eq!(
            resolve_pseudo_path(b"/proc/self2"),
            Ok(PseudoPathMatch::MissingInPseudo)
        );
        assert_eq!(
            resolve_pseudo_path(b"/proc/self2/maps"),
            Ok(PseudoPathMatch::MissingInPseudo)
        );
        assert_eq!(
            resolve_pseudo_path(b"/proc2/self/maps"),
            Ok(PseudoPathMatch::NotPseudo)
        );
        assert_eq!(
            resolve_pseudo_path(b"/dev2/null"),
            Ok(PseudoPathMatch::NotPseudo)
        );
        assert_eq!(
            resolve_pseudo_path(b"/dev/../etc/passwd"),
            Ok(PseudoPathMatch::NotPseudo)
        );

        // Trailing slash on non-directory returns ENOTDIR.
        assert_eq!(resolve_pseudo_path(b"/dev/null/"), Err(Errno::ENOTDIR));
        assert_eq!(
            resolve_pseudo_path(b"/proc/self/fd/"),
            Ok(PseudoPathMatch::Node(PseudoNode::ProcSelfFdDir))
        );

        // Malformed FD names do not alias valid FDs.
        for bad in [
            &b"/proc/self/fd/00"[..],
            &b"/proc/self/fd/01"[..],
            &b"/proc/self/fd/-1"[..],
            &b"/proc/self/fd/+1"[..],
            &b"/proc/self/fd/abc"[..],
            &b"/proc/self/fd/9999999999999999999"[..],
        ] {
            assert_eq!(
                resolve_pseudo_path(bad),
                Ok(PseudoPathMatch::MissingInPseudo)
            );
        }

        // Long/deep non-pseudo paths (e.g. node_modules, site-packages, Cargo trees) MUST pass
        // through as NotPseudo so SnapFS handles them normally.
        let long_non_pseudo = alloc::format!("/{}", "a".repeat(PSEUDO_MAX_PATH_LEN + 64));
        assert_eq!(
            resolve_pseudo_path(long_non_pseudo.as_bytes()),
            Ok(PseudoPathMatch::NotPseudo)
        );
        let deep_non_pseudo = alloc::format!("/{}", ["pkg"; 20].join("/"));
        assert_eq!(
            resolve_pseudo_path(deep_non_pseudo.as_bytes()),
            Ok(PseudoPathMatch::NotPseudo)
        );
        let deep_with_dev_subdir = alloc::format!("/var/cache/{}/dev/lib", ["pkg"; 20].join("/"));
        assert_eq!(
            resolve_pseudo_path(deep_with_dev_subdir.as_bytes()),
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
                assert_eq!(resolve_pseudo_path(path.as_bytes()), want, "{path}");
            }
        }
        // Deep/slash-padded paths that normalize back inside limits must succeed.
        let deep_cancelled =
            alloc::format!("/dev/{}/{}/null", ["a"; 17].join("/"), [".."; 17].join("/"));
        assert_eq!(
            resolve_pseudo_path(deep_cancelled.as_bytes()),
            Ok(PseudoPathMatch::Node(PseudoNode::DevNull))
        );
        let slash_padded = alloc::format!("/dev{}null", "/".repeat(300));
        assert_eq!(
            resolve_pseudo_path(slash_padded.as_bytes()),
            Ok(PseudoPathMatch::Node(PseudoNode::DevNull))
        );
        assert_eq!(resolve_pseudo_path(b"/dev/null\0"), Err(Errno::EINVAL));
    }

    #[test]
    fn dev_null_zero_random_urandom_and_statx() {
        let (mut frame, _procs, misc, pid, asid, va) = setup_proc_and_frame();
        let mut fds = FDTable::default();
        let mut pseudo = PseudoFs::new();
        let mut rng = DeterministicEntropySource::from_u64(777);
        let snap =
            ProcSnapshot::minimal(pid, pid, Credentials::default(), misc.uts(), misc.boot_id());

        // Deep/long non-pseudo paths fall through as Ok(None) across open/statx/readlink.
        let long_snapfs_path = alloc::format!("/{}", ["node_modules"; 24].join("/"));
        assert_eq!(
            pseudo.try_open_path(
                &mut fds,
                long_snapfs_path.as_bytes(),
                crate::fd_table::O_RDONLY,
                &snap
            ),
            Ok(None)
        );
        assert_eq!(
            pseudo.try_statx(
                &mut frame,
                asid,
                &fds,
                0,
                long_snapfs_path.as_bytes(),
                0,
                va,
                &snap
            ),
            Ok(None)
        );
        assert_eq!(
            pseudo.try_readlink(&mut frame, asid, long_snapfs_path.as_bytes(), va, 64, &snap),
            Ok(None)
        );

        // O_CREAT | O_EXCL on existing pseudo node returns EEXIST.
        assert_eq!(
            pseudo.try_open_path(
                &mut fds,
                b"/dev/null",
                crate::fd_table::O_RDWR | O_CREAT | O_EXCL,
                &snap
            ),
            Err(Errno::EEXIST)
        );

        // /dev/null
        let null_fd = pseudo
            .try_open_path(&mut fds, b"/dev/null", crate::fd_table::O_RDWR, &snap)
            .unwrap()
            .unwrap();
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, null_fd, va, 64, &snap, &mut rng),
            Ok(Some(EntropyIoOutcome::Copied(0)))
        );
        assert_eq!(pseudo.try_write_fd(&fds, null_fd, va, 1234), Ok(Some(1234)));

        // statx reports S_IFCHR | 0o666 and rdev 1:3
        assert_eq!(
            pseudo.try_statx(&mut frame, asid, &fds, 0, b"/dev/null", 0, va, &snap),
            Ok(Some(0))
        );
        let mut stx_raw = [0u8; STATX_SIZE_BYTES];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut stx_raw)
            .unwrap();
        let mode = u16::from_le_bytes(stx_raw[28..30].try_into().unwrap()) as u32;
        assert_eq!(mode & S_IFMT, S_IFCHR);
        assert_eq!(mode & 0o777, 0o666);
        assert_eq!(u32::from_le_bytes(stx_raw[128..132].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(stx_raw[132..136].try_into().unwrap()), 3);

        // /dev/zero fills buffer with zeros and discards writes.
        let zero_fd = pseudo
            .try_open_path(&mut fds, b"/dev/zero", crate::fd_table::O_RDWR, &snap)
            .unwrap()
            .unwrap();
        let dirty = [0xABu8; 32];
        frame
            .user_space_mut()
            .copy_to_user(asid, va, &dirty)
            .unwrap();
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, zero_fd, va, 32, &snap, &mut rng),
            Ok(Some(EntropyIoOutcome::Copied(32)))
        );
        let mut out = [0xFFu8; 32];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut out)
            .unwrap();
        assert_eq!(out, [0u8; 32]);
        assert_eq!(pseudo.try_write_fd(&fds, zero_fd, va, 42), Ok(Some(42)));

        // /dev/urandom draws from EntropySource (rdev 1:9); /dev/random honors O_NONBLOCK (rdev 1:8).
        let urand_fd = pseudo
            .try_open_path(
                &mut fds,
                b"/dev/urandom",
                crate::fd_table::O_RDONLY | O_NONBLOCK,
                &snap,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, urand_fd, va, 32, &snap, &mut rng),
            Ok(Some(EntropyIoOutcome::Copied(32)))
        );
        frame
            .user_space()
            .copy_from_user(asid, va, &mut out)
            .unwrap();
        assert_ne!(out, [0u8; 32]);
        let node = pseudo.node_for_ofd(fds.get(urand_fd).unwrap()).unwrap();
        let st_raw = pseudo.stat(node, None).to_le_bytes();
        assert_eq!(
            u64::from_le_bytes(st_raw[40..48].try_into().unwrap()),
            makedev(1, 9)
        );

        // Unready pool: /dev/urandom (Insecure) succeeds; non-blocking /dev/random -> EAGAIN;
        // blocking /dev/random -> Ok(Some(EntropyIoOutcome::WouldBlock)) (never EAGAIN).
        rng.set_ready(false);
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, urand_fd, va, 16, &snap, &mut rng),
            Ok(Some(EntropyIoOutcome::Copied(16)))
        );
        let rand_fd = pseudo
            .try_open_path(
                &mut fds,
                b"/dev/random",
                crate::fd_table::O_RDONLY | O_NONBLOCK,
                &snap,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, rand_fd, va, 16, &snap, &mut rng),
            Err(Errno::EAGAIN)
        );
        let rand_blk_fd = pseudo
            .try_open_path(&mut fds, b"/dev/random", crate::fd_table::O_RDONLY, &snap)
            .unwrap()
            .unwrap();
        assert_eq!(
            pseudo.try_read_fd(
                &mut frame,
                asid,
                &mut fds,
                rand_blk_fd,
                va,
                16,
                &snap,
                &mut rng
            ),
            Ok(Some(EntropyIoOutcome::WouldBlock))
        );
        assert_eq!(
            pseudo.try_pread64_fd(
                &mut frame,
                asid,
                &fds,
                rand_blk_fd,
                va,
                16,
                0,
                &snap,
                &mut rng
            ),
            Ok(Some(EntropyIoOutcome::WouldBlock))
        );
        // try_pread64_fd on unmapped address returns EFAULT cleanly (scrubbing entropy buffer).
        assert_eq!(
            pseudo.try_pread64_fd(
                &mut frame,
                asid,
                &fds,
                urand_fd,
                0x9000_0000,
                64,
                0,
                &snap,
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
                &snap,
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
                &snap,
                &mut rng,
                |_, _| Err(Errno::EINTR)
            ),
            Ok(Some(EntropyIoOutcome::Copied(PREEMPT_COPY_CHUNK as u64)))
        );

        assert_eq!(
            pseudo.try_statx(&mut frame, asid, &fds, 0, b"/dev/random", 0, va, &snap),
            Ok(Some(0))
        );
        frame
            .user_space()
            .copy_from_user(asid, va, &mut stx_raw)
            .unwrap();
        assert_eq!(u32::from_le_bytes(stx_raw[132..136].try_into().unwrap()), 8);
    }

    #[test]
    fn proc_entries_maps_fd_readonly_and_short_reads() {
        let (mut frame, _procs, misc, pid, asid, va) = setup_proc_and_frame();
        let (ram_base, _) = frame.user_space().untyped_ram_range();
        let mut fds = FDTable::default();
        let _ = crate::console::init_stdio_fds(&mut fds);
        let mut pipes = crate::pipe::PipeTable::new();
        let [rfd, _wfd] = pipes.pipe2(&mut fds, 0).unwrap();

        let mut vmas = VmMapSet::new();
        let mut alloc = FrameAllocator::new(ram_base + 8 * PAGE_SIZE, 8 * PAGE_SIZE).unwrap();
        vmas.mmap(
            frame.user_space_mut(),
            &mut alloc,
            asid,
            0x2000_0000,
            2 * PAGE_SIZE,
            ProtFlags::READ.union(ProtFlags::EXEC),
            MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
        )
        .unwrap();
        // Map a demand-zero region and fault in one page so VmRSS == 4 kB.
        vmas.mmap_demand_zero(
            frame.user_space_mut(),
            &mut alloc,
            asid,
            0x3000_0000,
            PAGE_SIZE,
            ProtFlags::READ.union(ProtFlags::WRITE),
            MmapFlags::PRIVATE | MmapFlags::ANONYMOUS | MmapFlags::FIXED,
        )
        .unwrap();
        crate::page_fault::resolve_page_fault(
            frame.user_space_mut(),
            &mut alloc,
            &mut vmas,
            asid,
            0x3000_0000,
            crate::page_fault::PF_ERR_USER | crate::page_fault::PF_ERR_WRITE,
        )
        .unwrap();

        let snap = ProcSnapshot {
            pid,
            ppid: pid,
            pgid: pid,
            sid: pid,
            creds: Credentials {
                uid: 1000,
                gid: 1000,
                euid: 1000,
                egid: 1000,
                suid: 1000,
                sgid: 1000,
            },
            thread_count: 3,
            comm: b"agent-rt\nignored",
            cmdline: b"/bin/agent\0--flag\0",
            environ: b"PATH=/bin\0HOME=/\0",
            exe_path: b"/bin/agent",
            vmas: Some(&vmas),
            fds: None,
            fd_targets: None,
            total_mem_bytes: 512 * 1024 * 1024,
            free_mem_bytes: 256 * 1024 * 1024,
            monotonic_ns: 42 * NSEC_PER_SEC + 70_000_000,
            uts: misc.uts(),
            boot_id: misc.boot_id(),
            terminal: None,
        };

        let mut pseudo = PseudoFs::new();
        let mut rng = DeterministicEntropySource::from_u64(999);

        // Read-only enforcement on /proc/* (open and write).
        assert_eq!(
            pseudo.try_open_path(&mut fds, b"/proc/version", crate::fd_table::O_WRONLY, &snap),
            Err(Errno::EROFS)
        );
        assert_eq!(
            pseudo.try_open_path(&mut fds, b"/proc/self/stat", crate::fd_table::O_RDWR, &snap),
            Err(Errno::EROFS)
        );
        assert_eq!(
            PseudoFs::write_node(PseudoNode::ProcMeminfo, 10),
            Err(Errno::EROFS)
        );

        // The kernel follows links before it opens a node, so a node that is a link is an error.
        assert_eq!(
            pseudo.try_open_path(
                &mut fds,
                b"/proc/self/exe",
                crate::fd_table::O_RDONLY | O_NOFOLLOW,
                &snap
            ),
            Err(Errno::ELOOP)
        );
        assert_eq!(
            pseudo.try_open_path(
                &mut fds,
                b"/proc/self/exe",
                crate::fd_table::O_RDONLY,
                &snap
            ),
            Err(Errno::ELOOP)
        );
        let fd_link_path = alloc::format!("/proc/self/fd/{rfd}");
        assert_eq!(
            pseudo.try_open_path(
                &mut fds,
                fd_link_path.as_bytes(),
                crate::fd_table::O_RDONLY | O_NOFOLLOW,
                &snap
            ),
            Err(Errno::ELOOP)
        );
        assert_eq!(
            pseudo.try_open_path(
                &mut fds,
                fd_link_path.as_bytes(),
                crate::fd_table::O_RDONLY,
                &snap
            ),
            Err(Errno::ELOOP)
        );

        // try_statx on /proc/self/fd/<n> uses `fds` parameter even when `snap.fds` is None.
        assert_eq!(
            pseudo.try_statx(
                &mut frame,
                asid,
                &fds,
                0,
                fd_link_path.as_bytes(),
                0,
                va,
                &snap
            ),
            Ok(Some(0))
        );
        assert_eq!(
            pseudo.try_statx(&mut frame, asid, &fds, 0, b"/proc/self/fd/99", 0, va, &snap),
            Err(Errno::ENOENT)
        );

        // Verify key /proc/* contents.
        let maps =
            String::from_utf8(render_proc_node(PseudoNode::ProcSelfMaps, &snap).unwrap()).unwrap();
        assert!(maps.contains("20000000-20002000 r-xp 00000000 00:00 0\n"));
        assert!(maps.contains("30000000-30001000 rw-p 00000000 00:00 0\n"));

        // Verify exact 52-field Linux /proc/self/stat layout by 1-based field index.
        let stat =
            String::from_utf8(render_proc_node(PseudoNode::ProcSelfStat, &snap).unwrap()).unwrap();
        let fields: Vec<&str> = stat.split_whitespace().collect();
        assert_eq!(fields.len(), 52, "stat must have exactly 52 fields: {stat}");
        assert_eq!(fields[0], "1"); // field 1: pid
        assert_eq!(fields[1], "(agent-rt)"); // field 2: comm
        assert_eq!(fields[2], "R"); // field 3: state
        assert_eq!(fields[17], "20"); // field 18: priority
        assert_eq!(fields[18], "0"); // field 19: nice
        assert_eq!(fields[19], "3"); // field 20: num_threads
        assert_eq!(fields[22], "12288"); // field 23: vsize
        assert_eq!(fields[23], "3"); // field 24: rss (pages)
        assert_eq!(fields[37], "17"); // field 38: exit_signal
        assert_eq!(fields[38], "0"); // field 39: processor

        let status =
            String::from_utf8(render_proc_node(PseudoNode::ProcSelfStatus, &snap).unwrap())
                .unwrap();
        assert!(status.contains("Name:\tagent-rt\n"));
        assert!(status.contains("Threads:\t3\n"));
        assert!(status.contains("VmSize:\t12 kB\n"));
        assert!(status.contains("VmRSS:\t12 kB\n"));

        let meminfo =
            String::from_utf8(render_proc_node(PseudoNode::ProcMeminfo, &snap).unwrap()).unwrap();
        assert!(meminfo.contains("MemTotal:       524288 kB\n"));
        assert!(meminfo.contains("MemFree:        262144 kB\n"));

        let cpuinfo =
            String::from_utf8(render_proc_node(PseudoNode::ProcCpuinfo, &snap).unwrap()).unwrap();
        assert!(cpuinfo.contains("processor\t: 0\n"));
        assert!(cpuinfo.contains("SkyuOS"));

        let uptime =
            String::from_utf8(render_proc_node(PseudoNode::ProcUptime, &snap).unwrap()).unwrap();
        assert_eq!(uptime, "42.07 42.07\n");

        let version =
            String::from_utf8(render_proc_node(PseudoNode::ProcVersion, &snap).unwrap()).unwrap();
        assert!(version.starts_with("Linux version 6.12.0-skyuos"));

        let boot_id = String::from_utf8(
            render_proc_node(PseudoNode::ProcSysKernelRandomBootId, &snap).unwrap(),
        )
        .unwrap();
        assert_eq!(boot_id.trim().len(), 36);
        assert_eq!(boot_id.as_bytes()[8], b'-');
        assert_eq!(boot_id.as_bytes()[13], b'-');

        let overcommit = String::from_utf8(
            render_proc_node(PseudoNode::ProcSysVmOvercommitMemory, &snap).unwrap(),
        )
        .unwrap();
        assert_eq!(overcommit, "0\n");

        // cmdline & environ exact bytes, plus short reads & offset tracking.
        let cmd_fd = pseudo
            .try_open_path(
                &mut fds,
                b"/proc/self/cmdline",
                crate::fd_table::O_RDONLY,
                &snap,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, cmd_fd, va, 5, &snap, &mut rng),
            Ok(Some(EntropyIoOutcome::Copied(5)))
        );
        let mut part = [0u8; 5];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut part)
            .unwrap();
        assert_eq!(&part, b"/bin/");

        // While a call through a cloned table (`fork`) holds the offset, others are refused.
        let dir_fd = pseudo
            .try_open_path(&mut fds, b"/proc", crate::fd_table::O_RDONLY, &snap)
            .unwrap()
            .unwrap();
        let forked = fds.clone();
        let held = [cmd_fd, dir_fd].map(|fd| forked.get(fd).unwrap().hold_offset().unwrap());
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, cmd_fd, va, 64, &snap, &mut rng),
            Err(Errno::EAGAIN)
        );
        assert_eq!(
            pseudo.try_lseek_fd(&mut fds, cmd_fd, 0, SEEK_SET, &snap),
            Err(Errno::EAGAIN)
        );
        assert_eq!(
            pseudo.try_getdents64_fd(&mut frame, asid, &mut fds, dir_fd, va, 512, &snap),
            Err(Errno::EAGAIN)
        );
        drop(held);
        assert_eq!(forked.get(cmd_fd).unwrap().offset(), 5);
        assert_eq!(pseudo.try_close_fd(&mut fds, dir_fd), Ok(Some(0)));

        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, cmd_fd, va, 64, &snap, &mut rng),
            Ok(Some(EntropyIoOutcome::Copied(
                (snap.cmdline.len() - 5) as u64
            )))
        );
        let mut rest = vec![0u8; snap.cmdline.len() - 5];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut rest)
            .unwrap();
        assert_eq!(&rest[..], &snap.cmdline[5..]);

        // EOF after full read.
        assert_eq!(
            pseudo.try_read_fd(&mut frame, asid, &mut fds, cmd_fd, va, 16, &snap, &mut rng),
            Ok(Some(EntropyIoOutcome::Copied(0)))
        );

        // readlink on /proc/self/exe and /proc/self/fd/<pipe_rfd>
        {
            let snap_with_fds = ProcSnapshot {
                fds: Some(&fds),
                ..snap.clone()
            };
            assert_eq!(
                pseudo.try_readlink(&mut frame, asid, b"/proc/self/exe", va, 64, &snap_with_fds),
                Ok(Some(10))
            );
            let mut exe = [0u8; 10];
            frame
                .user_space()
                .copy_from_user(asid, va, &mut exe)
                .unwrap();
            assert_eq!(&exe, b"/bin/agent");

            let pipe_path = alloc::format!("/proc/self/fd/{rfd}");
            let n = pseudo
                .try_readlink(
                    &mut frame,
                    asid,
                    pipe_path.as_bytes(),
                    va,
                    64,
                    &snap_with_fds,
                )
                .unwrap()
                .unwrap() as usize;
            let mut link = vec![0u8; n];
            frame
                .user_space()
                .copy_from_user(asid, va, &mut link)
                .unwrap();
            assert!(link.starts_with(b"pipe:["));

            // Closed FD symlink returns ENOENT; zero-length buffer returns EINVAL.
            assert_eq!(
                pseudo.try_readlink(
                    &mut frame,
                    asid,
                    b"/proc/self/fd/99",
                    va,
                    64,
                    &snap_with_fds
                ),
                Err(Errno::ENOENT)
            );
            assert_eq!(
                pseudo.try_readlink(&mut frame, asid, b"/proc/self/exe", va, 0, &snap_with_fds),
                Err(Errno::EINVAL)
            );
        }

        // /proc/self/fd directory listing via getdents64.
        let snap_no_fds = snap.clone();
        let fd_dir = pseudo
            .try_open_path(
                &mut fds,
                b"/proc/self/fd",
                crate::fd_table::O_RDONLY | O_DIRECTORY,
                &snap_no_fds,
            )
            .unwrap()
            .unwrap();
        let n_dents = pseudo
            .try_getdents64_fd(&mut frame, asid, &mut fds, fd_dir, va, 512, &snap_no_fds)
            .unwrap()
            .unwrap() as usize;
        assert!(n_dents > 0);
        let mut dent_buf = vec![0u8; n_dents];
        frame
            .user_space()
            .copy_from_user(asid, va, &mut dent_buf)
            .unwrap();
        let mut off = 0usize;
        let mut names = Vec::new();
        while off < n_dents {
            let reclen =
                u16::from_le_bytes(dent_buf[off + 16..off + 18].try_into().unwrap()) as usize;
            let name_slice = &dent_buf[off + 19..off + reclen];
            let end = name_slice.iter().position(|&b| b == 0).unwrap();
            names.push(String::from_utf8(name_slice[..end].to_vec()).unwrap());
            off += reclen;
        }
        assert!(names.contains(&String::from(".")));
        assert!(names.contains(&String::from("..")));
        assert!(names.contains(&String::from("0")));
        assert!(names.contains(&alloc::format!("{rfd}")));

        // Second getdents64 returns 0 (EOF).
        assert_eq!(
            pseudo.try_getdents64_fd(&mut frame, asid, &mut fds, fd_dir, va, 512, &snap_no_fds),
            Ok(Some(0))
        );

        // Cleanup closes pseudo FDs cleanly.
        assert_eq!(pseudo.try_close_fd(&mut fds, cmd_fd), Ok(Some(0)));
        assert_eq!(pseudo.try_close_fd(&mut fds, fd_dir), Ok(Some(0)));
        assert_eq!(pseudo.open_count(), 0);

        // Verify caller-driven release_ofd on dup2_replacing eviction and FDTable::close_all.
        let p1 = pseudo
            .try_open_path(&mut fds, b"/dev/null", crate::fd_table::O_RDWR, &snap)
            .unwrap()
            .unwrap();
        let p2 = pseudo
            .try_open_path(&mut fds, b"/dev/zero", crate::fd_table::O_RDWR, &snap)
            .unwrap()
            .unwrap();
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
}
