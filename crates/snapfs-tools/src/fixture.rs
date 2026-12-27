//! Reusable `IT02` encrypted SnapFS root fixture builder (`IT02`, reused by `IT03`, `IT05`, `IT06`).
//!
//! Emits a pure-Rust static x86-64 `ET_EXEC` ELF64 `/init` binary that writes a
//! marker string to stdout (`fd 1`) and calls `exit_group(exit_status)`, packs it
//! into an `FS28` SnapFS root image, and encrypts every 4 KiB block through `IO07`'s
//! [`VolumeCrypto<FixedKeyTestProvider>`] under a fixed test DEK and volume ID
//! (`volume_id = 1`).
//!
//! **Security note:** [`IT02_FIXTURE_DEK`] is a public, deterministic test-only
//! key for plain-VM integration tests (`IT02`, `IT03`, `IT05`, `IT06`). Production
//! and TEE bring-up (`IT07`, `IT08`) MUST obtain distinct KMS-released DEKs.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use partition0_io::{FixedKeyTestProvider, VolumeCrypto, XTS_DATA_UNIT_SIZE};
use snapfs_core::{BLOCK_SIZE, DEFAULT_LOG_BLOCKS};

use crate::build_image::{build_image_from_dir, BuildImageOptions, BuildImageSummary};
use crate::error::ToolsError;

/// Fixed test-only 256-bit DEK used to encrypt the `IT02` fixture volume.
pub const IT02_FIXTURE_DEK: [u8; 32] = [
    0x49, 0x54, 0x30, 0x32, 0x5f, 0x46, 0x49, 0x58, 0x54, 0x55, 0x52, 0x45, 0x5f, 0x44, 0x45, 0x4b,
    0x91, 0x73, 0x55, 0x37, 0x19, 0xfb, 0xdd, 0xbf, 0x20, 0x42, 0x64, 0x86, 0xa8, 0xca, 0xec, 0x0e,
];

/// Fixed volume ID for the `IT02` root volume (`volume_id = 1`).
pub const IT02_FIXTURE_VOLUME_ID: u64 = 1;

/// Marker printed to stdout by the default `IT02` `/init` binary.
pub const IT02_FIRST_BOOT_MARKER: &[u8] = b"IT02_FIRST_BOOT_MARKER\n";

/// Nonzero exit status emitted by the default `IT02` `/init` binary.
pub const IT02_EXPECTED_EXIT_STATUS: i32 = 42;

/// Default total image size for the `IT02` encrypted fixture (16 MiB).
///
/// Accommodates `DEFAULT_LOG_BLOCKS = 2048` (8 MiB log ring) plus ample free
/// data blocks for `IT02`, `IT03`, `IT05`, and `IT06`.
pub const IT02_DEFAULT_IMAGE_SIZE_BYTES: u64 = 16 * 1024 * 1024;

/// Virtual/physical base address of the static `/init` `R-X` `PT_LOAD` segment.
const INIT_LOAD_VADDR: u64 = 0x0040_1000;
/// File offset of the static `/init` `R-X` `PT_LOAD` segment (congruent mod 4 KiB).
const INIT_LOAD_OFFSET: u64 = 0x1000;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Additional file packaged into the encrypted SnapFS root image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraFixtureFile {
    /// Guest path relative to `/` inside the image (leading `/` optional, e.g. `/bin/echo_exit`).
    pub guest_path: String,
    /// File contents written into the image.
    pub contents: Vec<u8>,
    /// Unix permission bits (e.g. `0o755` for executables, `0o644` for data files).
    pub mode: u32,
}

/// Options controlling [`build_encrypted_fixture_image`].
#[derive(Clone, Debug)]
pub struct FixtureOptions {
    /// Total image size in bytes (multiple of 4 KiB; default 16 MiB).
    pub size_bytes: u64,
    /// Number of 4 KiB SnapFS intent-log blocks (default [`DEFAULT_LOG_BLOCKS`]).
    pub log_blocks: u64,
    /// Test DEK passed to [`FixedKeyTestProvider`] (default [`IT02_FIXTURE_DEK`]).
    pub dek: [u8; 32],
    /// Volume ID passed to [`VolumeCrypto`] (default [`IT02_FIXTURE_VOLUME_ID`]).
    pub volume_id: u64,
    /// Marker bytes written by the default `/init` to stdout (`fd 1`).
    pub marker: Vec<u8>,
    /// Exit status passed by the default `/init` to `exit_group`.
    pub exit_status: i32,
    /// Optional custom static x86-64 ELF64 binary replacing the generated marker `/init`.
    pub custom_init_elf: Option<Vec<u8>>,
    /// Optional extra files placed inside the SnapFS root directory tree.
    pub extra_files: Vec<ExtraFixtureFile>,
    /// Overwrite an existing output image when `true`.
    pub force: bool,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            size_bytes: IT02_DEFAULT_IMAGE_SIZE_BYTES,
            log_blocks: DEFAULT_LOG_BLOCKS,
            dek: IT02_FIXTURE_DEK,
            volume_id: IT02_FIXTURE_VOLUME_ID,
            marker: IT02_FIRST_BOOT_MARKER.to_vec(),
            exit_status: IT02_EXPECTED_EXIT_STATUS,
            custom_init_elf: None,
            extra_files: Vec::new(),
            force: false,
        }
    }
}

/// Builds a minimal pure-Rust static x86-64 `ET_EXEC` ELF64 executable that
/// writes `marker` to stdout (`fd 1`) and invokes `exit_group(exit_status)`.
///
/// Satisfies `linux-abi`'s `LX08` (`parse_elf64`) strict W^X validation rules:
/// single `PF_R | PF_X` `PT_LOAD` segment at `0x40_1000` (file offset `0x1000`),
/// canonical user VA `>= USER_MMAP_MIN`, entry point inside the executable
/// segment, and zero external assembler dependency.
pub fn build_marker_init_elf(marker: &[u8], exit_status: i32) -> Result<Vec<u8>, ToolsError> {
    let marker_len = u32::try_from(marker.len()).map_err(|_| {
        ToolsError::Cli(format!("fixture marker too large: {} bytes", marker.len()))
    })?;
    let status_u32 = (exit_status & 0xFF) as u32;

    // Code layout (38 bytes total):
    //   0..5   : mov eax, 1            (SYS_write)
    //   5..10  : mov edi, 1            (stdout fd)
    //   10..17 : lea rsi, [rip + 21]   (points to offset 38)
    //   17..22 : mov edx, marker_len
    //   22..24 : syscall
    //   24..29 : mov eax, 231          (SYS_exit_group)
    //   29..34 : mov edi, status_u32
    //   34..36 : syscall
    //   36..38 : ud2
    //   38..   : marker bytes
    let mut seg = Vec::with_capacity(38 + marker.len());
    seg.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
    seg.extend_from_slice(&[0xBF, 0x01, 0x00, 0x00, 0x00]); // mov edi, 1
    seg.extend_from_slice(&[0x48, 0x8D, 0x35]); // lea rsi, [rip + disp32]
    seg.extend_from_slice(&21i32.to_le_bytes()); // 38 - 17 = 21
    seg.push(0xBA); // mov edx, imm32
    seg.extend_from_slice(&marker_len.to_le_bytes());
    seg.extend_from_slice(&[0x0F, 0x05]); // syscall
    seg.extend_from_slice(&[0xB8, 0xE7, 0x00, 0x00, 0x00]); // mov eax, 231 (SYS_exit_group)
    seg.push(0xBF); // mov edi, imm32
    seg.extend_from_slice(&status_u32.to_le_bytes());
    seg.extend_from_slice(&[0x0F, 0x05]); // syscall
    seg.extend_from_slice(&[0x0F, 0x0B]); // ud2
    seg.extend_from_slice(marker);

    let seg_len = seg.len() as u64;
    let total_len = (INIT_LOAD_OFFSET as usize)
        .checked_add(seg.len())
        .ok_or_else(|| ToolsError::Cli("fixture ELF size overflow".to_string()))?;

    let mut elf = vec![0u8; total_len];
    // ELF64 header (64 bytes)
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&INIT_LOAD_VADDR.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header 0: PT_LOAD, PF_R | PF_X
    let ph = &mut elf[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    ph[8..16].copy_from_slice(&INIT_LOAD_OFFSET.to_le_bytes()); // p_offset
    ph[16..24].copy_from_slice(&INIT_LOAD_VADDR.to_le_bytes()); // p_vaddr
    ph[24..32].copy_from_slice(&INIT_LOAD_VADDR.to_le_bytes()); // p_paddr
    ph[32..40].copy_from_slice(&seg_len.to_le_bytes()); // p_filesz
    ph[40..48].copy_from_slice(&seg_len.to_le_bytes()); // p_memsz
    ph[48..56].copy_from_slice(&(BLOCK_SIZE as u64).to_le_bytes()); // p_align

    elf[INIT_LOAD_OFFSET as usize..].copy_from_slice(&seg);
    Ok(elf)
}

/// Encrypts a 4 KiB-aligned SnapFS volume image in place using `IO07`
/// [`VolumeCrypto<FixedKeyTestProvider>`] with volume-logical block LBA tweaks
/// starting at `0`.
pub fn encrypt_volume_inplace(
    image: &mut [u8],
    dek: &[u8; 32],
    volume_id: u64,
) -> Result<(), ToolsError> {
    if !image.len().is_multiple_of(XTS_DATA_UNIT_SIZE) {
        return Err(ToolsError::Cli(format!(
            "image length {} is not a multiple of {XTS_DATA_UNIT_SIZE}",
            image.len()
        )));
    }
    let mut provider = FixedKeyTestProvider::empty();
    provider
        .insert_volume(volume_id, *dek)
        .map_err(|e| ToolsError::Cli(format!("invalid fixture DEK: {e}")))?;
    let mut crypto = VolumeCrypto::new(provider);
    crypto
        .encrypt_blocks(volume_id, 0, image)
        .map_err(|e| ToolsError::Cli(format!("volume encryption failed: {e}")))
}

/// Decrypts a 4 KiB-aligned volume image encrypted by [`encrypt_volume_inplace`].
pub fn decrypt_volume_inplace(
    image: &mut [u8],
    dek: &[u8; 32],
    volume_id: u64,
) -> Result<(), ToolsError> {
    if !image.len().is_multiple_of(XTS_DATA_UNIT_SIZE) {
        return Err(ToolsError::Cli(format!(
            "image length {} is not a multiple of {XTS_DATA_UNIT_SIZE}",
            image.len()
        )));
    }
    let mut provider = FixedKeyTestProvider::empty();
    provider
        .insert_volume(volume_id, *dek)
        .map_err(|e| ToolsError::Cli(format!("invalid fixture DEK: {e}")))?;
    let crypto = VolumeCrypto::new(provider);
    crypto
        .decrypt_blocks(volume_id, 0, image)
        .map_err(|e| ToolsError::Cli(format!("volume decryption failed: {e}")))
}

/// Encrypts an existing 4 KiB-aligned disk image file in place using `IO07`
/// [`VolumeCrypto<FixedKeyTestProvider>`].
pub fn encrypt_image_file(path: &Path, dek: &[u8; 32], volume_id: u64) -> Result<(), ToolsError> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| ToolsError::IoWithPath {
            path: path.to_path_buf(),
            error,
        })?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|error| ToolsError::IoWithPath {
            path: path.to_path_buf(),
            error,
        })?;
    encrypt_volume_inplace(&mut buf, dek, volume_id)?;
    file.seek(SeekFrom::Start(0))
        .map_err(|error| ToolsError::IoWithPath {
            path: path.to_path_buf(),
            error,
        })?;
    file.write_all(&buf)
        .map_err(|error| ToolsError::IoWithPath {
            path: path.to_path_buf(),
            error,
        })?;
    file.sync_all().map_err(|error| ToolsError::IoWithPath {
        path: path.to_path_buf(),
        error,
    })?;
    Ok(())
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_unique_temp_dir(prefix: &str) -> Result<PathBuf, ToolsError> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for attempt in 0..1024u64 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!("{prefix}-{pid}-{nanos:x}-{seq}-{attempt}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(ToolsError::IoWithPath {
                    path: candidate,
                    error,
                });
            }
        }
    }
    Err(ToolsError::Cli(
        "failed to create unique temporary directory for fixture build".to_string(),
    ))
}

fn unique_temp_sibling(output_path: &Path) -> PathBuf {
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fixture.img");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    parent.join(format!(
        ".{fname}.tmp-{}-{nanos:x}-{seq}",
        std::process::id()
    ))
}

/// Atomically publishes `tmp_path` to `output_path`.
///
/// When `force == false`, uses [`fs::hard_link`] (POSIX `link(2)`), which
/// fails atomically with `AlreadyExists` without clobbering a concurrent
/// destination file; `tmp_guard` always removes `tmp_path` on exit.
/// When `force == true`, uses atomic [`fs::rename`] and disarms `tmp_guard`
/// after the rename succeeds.
fn commit_fixture_file(
    tmp_path: &Path,
    output_path: &Path,
    force: bool,
    tmp_guard: &mut TempFileGuard,
) -> Result<(), ToolsError> {
    if force {
        fs::rename(tmp_path, output_path).map_err(|error| ToolsError::IoWithPath {
            path: output_path.to_path_buf(),
            error,
        })?;
        tmp_guard.disarm();
        Ok(())
    } else {
        match fs::hard_link(tmp_path, output_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(ToolsError::ImageAlreadyExists(output_path.to_path_buf()))
            }
            Err(error) => Err(ToolsError::IoWithPath {
                path: output_path.to_path_buf(),
                error,
            }),
        }
    }
}

fn validate_custom_init_elf(elf: &[u8]) -> Result<(), ToolsError> {
    if elf.len() < 64 {
        return Err(ToolsError::Cli(format!(
            "custom /init ELF too small: {} bytes (minimum 64)",
            elf.len()
        )));
    }
    if &elf[0..4] != b"\x7fELF" {
        return Err(ToolsError::Cli(
            "custom /init is not an ELF binary (bad magic)".to_string(),
        ));
    }
    if elf[4] != 2 || elf[5] != 1 || elf[6] != 1 {
        return Err(ToolsError::Cli(
            "custom /init must be ELF64 little-endian EV_CURRENT".to_string(),
        ));
    }
    let e_type = u16::from_le_bytes([elf[16], elf[17]]);
    let e_machine = u16::from_le_bytes([elf[18], elf[19]]);
    let e_ehsize = u16::from_le_bytes([elf[52], elf[53]]);
    let e_phentsize = u16::from_le_bytes([elf[54], elf[55]]);
    let e_phnum = u16::from_le_bytes([elf[56], elf[57]]);
    if e_type != 2 && e_type != 3 {
        return Err(ToolsError::Cli(format!(
            "custom /init must be ET_EXEC or ET_DYN (got e_type={e_type})"
        )));
    }
    if e_machine != 62 {
        return Err(ToolsError::Cli(format!(
            "custom /init must be EM_X86_64 (62), got {e_machine}"
        )));
    }
    if e_ehsize != 64 || e_phentsize != 56 || e_phnum == 0 {
        return Err(ToolsError::Cli(
            "custom /init has invalid ELF64 header/phdr dimensions".to_string(),
        ));
    }
    Ok(())
}

fn validate_guest_extra_path(guest_path: &str) -> Result<PathBuf, ToolsError> {
    let trimmed = guest_path.strip_prefix('/').unwrap_or(guest_path);
    if trimmed.is_empty() || trimmed.ends_with('/') || trimmed.contains('\0') {
        return Err(ToolsError::Cli(format!(
            "invalid extra fixture guest path: '{guest_path}'"
        )));
    }
    let mut rel = PathBuf::new();
    for comp in trimmed.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(ToolsError::Cli(format!(
                "invalid extra fixture guest path component in '{guest_path}'"
            )));
        }
        rel.push(comp);
    }
    if rel == Path::new("init") {
        return Err(ToolsError::Cli(
            "extra fixture file must not overwrite /init; use --init-bin".to_string(),
        ));
    }
    Ok(rel)
}

fn write_fixture_file(path: &Path, contents: &[u8], mode: u32) -> Result<(), ToolsError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| ToolsError::IoWithPath {
            path: parent.to_path_buf(),
            error,
        })?;
    }
    fs::write(path, contents).map_err(|error| ToolsError::IoWithPath {
        path: path.to_path_buf(),
        error,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777)).map_err(|error| {
            ToolsError::IoWithPath {
                path: path.to_path_buf(),
                error,
            }
        })?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Builds a fresh `FS28` SnapFS root image containing `/init` (either
/// [`FixtureOptions::custom_init_elf`] or the default binary generated by
/// [`build_marker_init_elf`]) plus any [`FixtureOptions::extra_files`], encrypts
/// every 4 KiB block through `IO07` [`VolumeCrypto<FixedKeyTestProvider>`] in a
/// sibling temp file, and atomically publishes it (`hard_link` when `force == false`,
/// `rename` when `force == true`) so failures never leave plaintext or zero-byte
/// files at `output_path` and `force == false` never clobbers a concurrent file.
pub fn build_encrypted_fixture_image(
    output_path: &Path,
    options: &FixtureOptions,
) -> Result<BuildImageSummary, ToolsError> {
    if !options.force && output_path.exists() {
        return Err(ToolsError::ImageAlreadyExists(output_path.to_path_buf()));
    }

    let tmp_dir = create_unique_temp_dir("skyuos-it02-root")?;
    let _dir_guard = TempDirGuard(tmp_dir.clone());

    let generated_init;
    let init_bytes: &[u8] = match options.custom_init_elf.as_deref() {
        Some(custom) => {
            validate_custom_init_elf(custom)?;
            custom
        }
        None => {
            generated_init = build_marker_init_elf(&options.marker, options.exit_status)?;
            &generated_init
        }
    };
    let init_path = tmp_dir.join("init");
    write_fixture_file(&init_path, init_bytes, 0o755)?;

    let mut seen_extra = std::collections::BTreeSet::new();
    for extra in &options.extra_files {
        let rel = validate_guest_extra_path(&extra.guest_path)?;
        if !seen_extra.insert(rel.clone()) {
            return Err(ToolsError::Cli(format!(
                "duplicate extra fixture guest path: '{}'",
                extra.guest_path
            )));
        }
        let dst = tmp_dir.join(rel);
        write_fixture_file(&dst, &extra.contents, extra.mode)?;
    }

    let tmp_img = unique_temp_sibling(output_path);
    let mut tmp_img_guard = TempFileGuard::new(tmp_img.clone());

    let mut build_opts = BuildImageOptions::new(options.size_bytes);
    build_opts.log_blocks = options.log_blocks;
    build_opts.force = false;
    build_opts.try_lz4 = false; // deterministic and minimal guest read path

    let mut summary = build_image_from_dir(&tmp_dir, &tmp_img, &build_opts)?;
    encrypt_image_file(&tmp_img, &options.dek, options.volume_id)?;

    commit_fixture_file(&tmp_img, output_path, options.force, &mut tmp_img_guard)?;
    summary.image_path = output_path.to_path_buf();
    Ok(summary)
}

/// Parses a human-friendly byte size such as `"64M"`, `"256MiB"`, `"16384K"`, or `"67108864"`.
pub fn parse_size_bytes(raw: &str) -> Result<u64, ToolsError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ToolsError::Cli("empty size string".to_string()));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_str, suffix) = s.split_at(split);
    if num_str.is_empty() {
        return Err(ToolsError::Cli(format!("invalid size '{raw}'")));
    }
    let base = num_str
        .parse::<u64>()
        .map_err(|e| ToolsError::Cli(format!("invalid size '{raw}': {e}")))?;
    let mult: u64 = match suffix.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return Err(ToolsError::Cli(format!("unknown size suffix in '{raw}'"))),
    };
    base.checked_mul(mult)
        .ok_or_else(|| ToolsError::Cli(format!("size overflow in '{raw}'")))
}

/// Packs an existing host directory tree (regular files, subdirectories, and symlinks) into an
/// encrypted `FS28` SnapFS root image using `IO07` [`VolumeCrypto<FixedKeyTestProvider>`].
///
/// The directory MUST contain an `/init` executable if booted directly by `cvm-hv`.
pub fn build_encrypted_fixture_from_dir(
    src_dir: &Path,
    output_path: &Path,
    options: &FixtureOptions,
) -> Result<BuildImageSummary, ToolsError> {
    if !options.force && output_path.exists() {
        return Err(ToolsError::ImageAlreadyExists(output_path.to_path_buf()));
    }
    let tmp_img = unique_temp_sibling(output_path);
    let mut tmp_img_guard = TempFileGuard::new(tmp_img.clone());

    let mut build_opts = BuildImageOptions::new(options.size_bytes);
    build_opts.log_blocks = options.log_blocks;
    build_opts.force = false;
    build_opts.try_lz4 = false;

    let mut summary = build_image_from_dir(src_dir, &tmp_img, &build_opts)?;
    encrypt_image_file(&tmp_img, &options.dek, options.volume_id)?;
    commit_fixture_file(&tmp_img, output_path, options.force, &mut tmp_img_guard)?;
    summary.image_path = output_path.to_path_buf();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use snapfs_core::{BlockId, BlockIo, BlockIoError, FsOps, PoolLayout, SnapFs};

    struct MemDev(Vec<u8>);

    impl BlockIo for MemDev {
        fn num_blocks(&self) -> u64 {
            (self.0.len() / BLOCK_SIZE) as u64
        }

        fn read_blocks(
            &mut self,
            start_block: BlockId,
            buf: &mut [u8],
        ) -> Result<(), BlockIoError> {
            let off = (start_block.get() as usize)
                .checked_mul(BLOCK_SIZE)
                .ok_or(BlockIoError::OutOfBounds)?;
            let end = off
                .checked_add(buf.len())
                .ok_or(BlockIoError::OutOfBounds)?;
            let src = self.0.get(off..end).ok_or(BlockIoError::OutOfBounds)?;
            buf.copy_from_slice(src);
            Ok(())
        }

        fn write_blocks(&mut self, start_block: BlockId, buf: &[u8]) -> Result<(), BlockIoError> {
            let off = (start_block.get() as usize)
                .checked_mul(BLOCK_SIZE)
                .ok_or(BlockIoError::OutOfBounds)?;
            let end = off
                .checked_add(buf.len())
                .ok_or(BlockIoError::OutOfBounds)?;
            let dst = self.0.get_mut(off..end).ok_or(BlockIoError::OutOfBounds)?;
            dst.copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), BlockIoError> {
            Ok(())
        }
    }

    #[test]
    fn encrypted_fixture_round_trips_and_hides_plaintext() {
        let out_path = std::env::temp_dir().join(format!(
            "skyuos-it02-fixture-test-{}.img",
            std::process::id()
        ));
        let opts = FixtureOptions {
            force: true,
            ..FixtureOptions::default()
        };
        let summary = build_encrypted_fixture_image(&out_path, &opts).unwrap();
        assert_eq!(summary.files, 1);
        let raw = fs::read(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        // Ciphertext on disk must not contain plaintext marker or ELF magic.
        assert!(
            !raw.windows(IT02_FIRST_BOOT_MARKER.len())
                .any(|w| w == IT02_FIRST_BOOT_MARKER),
            "plaintext marker leaked into encrypted fixture"
        );
        assert!(
            !raw.windows(4).any(|w| w == b"\x7fELF"),
            "plaintext ELF magic leaked into encrypted fixture"
        );

        // Decrypting through IO07 VolumeCrypto restores a valid SnapFS image with /init.
        let mut decrypted = raw.clone();
        decrypt_volume_inplace(&mut decrypted, &IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID).unwrap();
        let layout = PoolLayout::new(
            IT02_DEFAULT_IMAGE_SIZE_BYTES / (BLOCK_SIZE as u64),
            DEFAULT_LOG_BLOCKS,
        )
        .unwrap();
        let mut fs = SnapFs::open(MemDev(decrypted), layout, None, 32, false)
            .unwrap()
            .expect("SnapFs mounts decrypted IT02 fixture");
        let root = fs.root();
        let init = fs.lookup_at(root, b"init").unwrap().handle;
        let attr = fs.getattr(init).unwrap();
        let expected_elf =
            build_marker_init_elf(IT02_FIRST_BOOT_MARKER, IT02_EXPECTED_EXIT_STATUS).unwrap();
        assert_eq!(attr.size, expected_elf.len() as u64);
        let mut read_back = vec![0u8; expected_elf.len()];
        let n = fs.read(init, 0, &mut read_back).unwrap();
        assert_eq!(n, expected_elf.len());
        assert_eq!(read_back, expected_elf);
    }

    #[test]
    fn failed_fixture_build_leaves_no_output_or_temp_and_respects_force() {
        let dir = create_unique_temp_dir("skyuos-it02-atomic-test").unwrap();
        let _dir_guard = TempDirGuard(dir.clone());
        let out_path = dir.join("out.img");

        // All-zero DEK causes encryption to fail; output path and temp siblings must be absent.
        let bad_opts = FixtureOptions {
            dek: [0u8; 32],
            ..FixtureOptions::default()
        };
        assert!(build_encrypted_fixture_image(&out_path, &bad_opts).is_err());
        assert!(
            !out_path.exists(),
            "failed build must not leave output file"
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed build leaked temp files: {leftovers:?}"
        );

        // Existing file without force=true is rejected without touching its contents.
        fs::write(&out_path, b"sentinel").unwrap();
        let no_force = FixtureOptions::default();
        assert!(matches!(
            build_encrypted_fixture_image(&out_path, &no_force),
            Err(ToolsError::ImageAlreadyExists(_))
        ));
        assert_eq!(fs::read(&out_path).unwrap(), b"sentinel");
    }

    #[test]
    fn commit_fixture_file_hard_link_refuses_concurrent_overwrite() {
        let dir = create_unique_temp_dir("skyuos-it02-commit-race").unwrap();
        let _dir_guard = TempDirGuard(dir.clone());
        let out_path = dir.join("out.img");
        let tmp_path = dir.join("out.img.tmp");

        fs::write(&tmp_path, b"new-ciphertext").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let barrier_bg = barrier.clone();
        let out_bg = out_path.clone();
        let racer = std::thread::spawn(move || {
            barrier_bg.wait();
            fs::write(&out_bg, b"winner-content").unwrap();
        });
        barrier.wait();
        racer.join().unwrap();

        let res = {
            let mut guard = TempFileGuard::new(tmp_path.clone());
            commit_fixture_file(&tmp_path, &out_path, false, &mut guard)
        };
        assert!(matches!(res, Err(ToolsError::ImageAlreadyExists(_))));
        assert_eq!(fs::read(&out_path).unwrap(), b"winner-content");
        assert!(
            !tmp_path.exists(),
            "temp file must be cleaned up on conflict"
        );

        // force=false succeeds cleanly when destination does not exist and removes tmp_path.
        let fresh_out = dir.join("fresh.img");
        fs::write(&tmp_path, b"fresh-ciphertext").unwrap();
        {
            let mut guard = TempFileGuard::new(tmp_path.clone());
            commit_fixture_file(&tmp_path, &fresh_out, false, &mut guard).unwrap();
        }
        assert_eq!(fs::read(&fresh_out).unwrap(), b"fresh-ciphertext");
        assert!(
            !tmp_path.exists(),
            "temp link must be unlinked after hard_link"
        );

        // force=true atomically replaces existing destination and removes tmp_path.
        fs::write(&tmp_path, b"replacement").unwrap();
        {
            let mut guard = TempFileGuard::new(tmp_path.clone());
            commit_fixture_file(&tmp_path, &out_path, true, &mut guard).unwrap();
        }
        assert_eq!(fs::read(&out_path).unwrap(), b"replacement");
        assert!(!tmp_path.exists());
    }

    #[test]
    fn custom_init_and_extra_files_round_trip_and_reject_bad_paths() {
        let dir = create_unique_temp_dir("skyuos-lx30-fixture-custom").unwrap();
        let _dir_guard = TempDirGuard(dir.clone());
        let out_path = dir.join("custom.img");

        let custom_init = build_marker_init_elf(b"CUSTOM_INIT\n", 7).unwrap();
        let helper = build_marker_init_elf(b"ECHO_EXIT\n", 19).unwrap();

        let opts = FixtureOptions {
            custom_init_elf: Some(custom_init.clone()),
            extra_files: vec![ExtraFixtureFile {
                guest_path: "/bin/echo_exit".to_string(),
                contents: helper.clone(),
                mode: 0o755,
            }],
            force: true,
            ..FixtureOptions::default()
        };
        let summary = build_encrypted_fixture_image(&out_path, &opts).unwrap();
        assert_eq!(summary.files, 2);

        let mut decrypted = fs::read(&out_path).unwrap();
        decrypt_volume_inplace(&mut decrypted, &IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID).unwrap();
        let layout = PoolLayout::new(
            IT02_DEFAULT_IMAGE_SIZE_BYTES / (BLOCK_SIZE as u64),
            DEFAULT_LOG_BLOCKS,
        )
        .unwrap();
        let mut fs = SnapFs::open(MemDev(decrypted), layout, None, 32, false)
            .unwrap()
            .expect("SnapFs mounts decrypted custom fixture");
        let root = fs.root();
        let init_h = fs.lookup_at(root, b"init").unwrap().handle;
        let mut init_buf = vec![0u8; custom_init.len()];
        assert_eq!(
            fs.read(init_h, 0, &mut init_buf).unwrap(),
            custom_init.len()
        );
        assert_eq!(init_buf, custom_init);

        let bin_h = fs.lookup_at(root, b"bin").unwrap().handle;
        let helper_h = fs.lookup_at(bin_h, b"echo_exit").unwrap().handle;
        let mut helper_buf = vec![0u8; helper.len()];
        assert_eq!(fs.read(helper_h, 0, &mut helper_buf).unwrap(), helper.len());
        assert_eq!(helper_buf, helper);

        for bad in [
            "",
            "/",
            "/bin/",
            "../escape",
            "bin/../x",
            "init",
            "/init",
            "a//b",
            "a/./b",
        ] {
            assert!(
                validate_guest_extra_path(bad).is_err(),
                "expected invalid guest path rejection for '{bad}'"
            );
        }

        // Duplicate normalized extra-file paths must be rejected.
        let dup_opts = FixtureOptions {
            custom_init_elf: Some(custom_init.clone()),
            extra_files: vec![
                ExtraFixtureFile {
                    guest_path: "/bin/echo_exit".to_string(),
                    contents: helper.clone(),
                    mode: 0o755,
                },
                ExtraFixtureFile {
                    guest_path: "bin/echo_exit".to_string(),
                    contents: helper.clone(),
                    mode: 0o755,
                },
            ],
            force: true,
            ..FixtureOptions::default()
        };
        assert!(build_encrypted_fixture_image(&dir.join("dup.img"), &dup_opts).is_err());

        // /init collision in extra_files must be rejected.
        let init_col_opts = FixtureOptions {
            extra_files: vec![ExtraFixtureFile {
                guest_path: "/init".to_string(),
                contents: helper,
                mode: 0o755,
            }],
            force: true,
            ..FixtureOptions::default()
        };
        assert!(build_encrypted_fixture_image(&dir.join("initcol.img"), &init_col_opts).is_err());

        // Invalid custom_init_elf binaries (empty, non-ELF, wrong machine, wrong class) must fail.
        assert!(validate_custom_init_elf(&[]).is_err());
        assert!(validate_custom_init_elf(b"not-an-elf-at-all").is_err());
        let mut wrong_arch = custom_init.clone();
        wrong_arch[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        assert!(validate_custom_init_elf(&wrong_arch).is_err());
        let mut wrong_class = custom_init;
        wrong_class[4] = 1; // ELFCLASS32
        assert!(validate_custom_init_elf(&wrong_class).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dir_fixture_symlinks_readlink_eloop_and_size_parser() {
        assert_eq!(parse_size_bytes("64M").unwrap(), 64 * 1024 * 1024);
        assert_eq!(parse_size_bytes("256MiB").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_size_bytes("4096").unwrap(), 4096);
        assert_eq!(parse_size_bytes("16K").unwrap(), 16 * 1024);
        assert!(parse_size_bytes("").is_err());
        assert!(parse_size_bytes("12Z").is_err());

        let dir = create_unique_temp_dir("skyuos-lx31b-symlink-fixture").unwrap();
        let _dir_guard = TempDirGuard(dir.clone());
        let root_src = dir.join("rootfs");
        fs::create_dir_all(root_src.join("lib/x86_64-linux-gnu")).unwrap();
        fs::create_dir_all(root_src.join("lib64")).unwrap();
        fs::write(root_src.join("init"), b"INIT_BYTES").unwrap();
        fs::write(
            root_src.join("lib/x86_64-linux-gnu/libtest.so.1.0"),
            b"LIB_DATA",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "libtest.so.1.0",
            root_src.join("lib/x86_64-linux-gnu/libtest.so.1"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../lib/x86_64-linux-gnu/libtest.so.1",
            root_src.join("lib64/libtest.so.1"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/lib/x86_64-linux-gnu/libtest.so.1.0",
            root_src.join("abs_link"),
        )
        .unwrap();
        std::os::unix::fs::symlink("loop_b", root_src.join("loop_a")).unwrap();
        std::os::unix::fs::symlink("loop_a", root_src.join("loop_b")).unwrap();

        let out_path = dir.join("rootfs.img");
        let opts = FixtureOptions {
            force: true,
            ..FixtureOptions::default()
        };
        let summary = build_encrypted_fixture_from_dir(&root_src, &out_path, &opts).unwrap();
        assert_eq!(summary.symlinks, 5);

        let mut decrypted = fs::read(&out_path).unwrap();
        decrypt_volume_inplace(&mut decrypted, &IT02_FIXTURE_DEK, IT02_FIXTURE_VOLUME_ID).unwrap();
        let layout = PoolLayout::new(
            IT02_DEFAULT_IMAGE_SIZE_BYTES / (BLOCK_SIZE as u64),
            DEFAULT_LOG_BLOCKS,
        )
        .unwrap();
        let mut fs = SnapFs::open(MemDev(decrypted), layout, None, 32, false)
            .unwrap()
            .expect("SnapFs mounts symlink fixture");

        let root = fs.root();
        // readlink on nofollow handle returns exact stored target.
        let link_entry = fs
            .lookup_path_at_nofollow(root, b"/lib64/libtest.so.1")
            .unwrap();
        assert_eq!(
            fs.readlink(link_entry.handle).unwrap(),
            b"../lib/x86_64-linux-gnu/libtest.so.1"
        );
        // Following chained relative + parent symlinks resolves to regular file.
        let followed = fs.lookup_path_at(root, b"/lib64/libtest.so.1").unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(fs.read(followed.handle, 0, &mut buf).unwrap(), 8);
        assert_eq!(&buf, b"LIB_DATA");
        // Absolute symlink resolves from dataset root.
        let abs_followed = fs.lookup_path_at(root, b"/abs_link").unwrap();
        assert_eq!(fs.read(abs_followed.handle, 0, &mut buf).unwrap(), 8);
        assert_eq!(&buf, b"LIB_DATA");
        // Symlink cycle returns TooManySymlinks (mapped to ELOOP).
        assert_eq!(
            fs.lookup_path_at(root, b"/loop_a"),
            Err(snapfs_core::FsError::TooManySymlinks)
        );
    }
}
