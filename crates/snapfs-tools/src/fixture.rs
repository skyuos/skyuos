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
    /// Marker bytes written by `/init` to stdout (`fd 1`).
    pub marker: Vec<u8>,
    /// Exit status passed by `/init` to `exit_group`.
    pub exit_status: i32,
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

/// Builds a fresh `FS28` SnapFS root image containing `/init` (generated by
/// [`build_marker_init_elf`]) and encrypts every 4 KiB block through `IO07`
/// [`VolumeCrypto<FixedKeyTestProvider>`].
pub fn build_encrypted_fixture_image(
    output_path: &Path,
    options: &FixtureOptions,
) -> Result<BuildImageSummary, ToolsError> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("skyuos-it02-root-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|error| ToolsError::IoWithPath {
        path: tmp_dir.clone(),
        error,
    })?;
    let _guard = TempDirGuard(tmp_dir.clone());

    let init_bytes = build_marker_init_elf(&options.marker, options.exit_status)?;
    let init_path = tmp_dir.join("init");
    fs::write(&init_path, &init_bytes).map_err(|error| ToolsError::IoWithPath {
        path: init_path.clone(),
        error,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&init_path, fs::Permissions::from_mode(0o755)).map_err(|error| {
            ToolsError::IoWithPath {
                path: init_path.clone(),
                error,
            }
        })?;
    }

    let mut build_opts = BuildImageOptions::new(options.size_bytes);
    build_opts.log_blocks = options.log_blocks;
    build_opts.force = options.force;
    build_opts.try_lz4 = false; // deterministic and minimal guest read path

    let summary = build_image_from_dir(&tmp_dir, output_path, &build_opts)?;
    encrypt_image_file(output_path, &options.dek, options.volume_id)?;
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
}
