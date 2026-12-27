//! CLI wrapper building the reusable `IT02` encrypted SnapFS root fixture image.
//!
//! Usage:
//! `it02-fixture <output-image-path> [--size <SIZE>] [--size-bytes <N>] [--log-blocks <N>] [--volume-id <N>] [--root-dir <dir>] [--init-bin <path>] [--extra-file <guest_path>=<host_path>]... [--force]`

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use snapfs_tools::fixture::{
    build_encrypted_fixture_from_dir, build_encrypted_fixture_image, parse_size_bytes,
    ExtraFixtureFile, FixtureOptions, IT02_EXPECTED_EXIT_STATUS, IT02_FIRST_BOOT_MARKER,
};

fn read_host_file(path: &Path) -> Result<(Vec<u8>, u32), String> {
    let contents =
        fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o644)
    };
    #[cfg(not(unix))]
    let mode = 0o755;
    Ok((contents, mode))
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut output: Option<PathBuf> = None;
    let mut root_dir: Option<PathBuf> = None;
    let mut opts = FixtureOptions::default();
    let mut positional_only = false;

    while let Some(arg) = args.next() {
        if !positional_only {
            match arg.as_str() {
                "--" => {
                    positional_only = true;
                    continue;
                }
                "--force" => {
                    opts.force = true;
                    continue;
                }
                "--size" => {
                    let Some(val) = args.next() else {
                        eprintln!("error: --size requires an argument");
                        return ExitCode::from(2);
                    };
                    match parse_size_bytes(&val) {
                        Ok(n) => opts.size_bytes = n,
                        Err(e) => {
                            eprintln!("error: invalid --size '{val}': {e}");
                            return ExitCode::from(2);
                        }
                    }
                    continue;
                }
                "--size-bytes" => {
                    let Some(val) = args.next() else {
                        eprintln!("error: --size-bytes requires an argument");
                        return ExitCode::from(2);
                    };
                    match val.parse::<u64>() {
                        Ok(n) => opts.size_bytes = n,
                        Err(e) => {
                            eprintln!("error: invalid --size-bytes '{val}': {e}");
                            return ExitCode::from(2);
                        }
                    }
                    continue;
                }
                "--log-blocks" => {
                    let Some(val) = args.next() else {
                        eprintln!("error: --log-blocks requires an argument");
                        return ExitCode::from(2);
                    };
                    match val.parse::<u64>() {
                        Ok(n) if n > 0 => opts.log_blocks = n,
                        Ok(_) => {
                            eprintln!("error: --log-blocks must be nonzero");
                            return ExitCode::from(2);
                        }
                        Err(e) => {
                            eprintln!("error: invalid --log-blocks '{val}': {e}");
                            return ExitCode::from(2);
                        }
                    }
                    continue;
                }
                "--root-dir" => {
                    let Some(val) = args.next() else {
                        eprintln!("error: --root-dir requires a directory path");
                        return ExitCode::from(2);
                    };
                    root_dir = Some(PathBuf::from(val));
                    continue;
                }
                "--volume-id" => {
                    let Some(val) = args.next() else {
                        eprintln!("error: --volume-id requires an argument");
                        return ExitCode::from(2);
                    };
                    match val.parse::<u64>() {
                        Ok(0) => {
                            eprintln!("error: --volume-id must be nonzero");
                            return ExitCode::from(2);
                        }
                        Ok(n) => opts.volume_id = n,
                        Err(e) => {
                            eprintln!("error: invalid --volume-id '{val}': {e}");
                            return ExitCode::from(2);
                        }
                    }
                    continue;
                }
                "--init-bin" => {
                    let Some(val) = args.next() else {
                        eprintln!("error: --init-bin requires a host path");
                        return ExitCode::from(2);
                    };
                    let host_path = PathBuf::from(val);
                    match read_host_file(&host_path) {
                        Ok((bytes, _)) => opts.custom_init_elf = Some(bytes),
                        Err(msg) => {
                            eprintln!("error: {msg}");
                            return ExitCode::from(1);
                        }
                    }
                    continue;
                }
                "--extra-file" => {
                    let Some(val) = args.next() else {
                        eprintln!("error: --extra-file requires <guest_path>=<host_path>");
                        return ExitCode::from(2);
                    };
                    let Some((guest_path, host_str)) = val.split_once('=') else {
                        eprintln!(
                            "error: invalid --extra-file '{val}': expected <guest_path>=<host_path>"
                        );
                        return ExitCode::from(2);
                    };
                    let host_path = PathBuf::from(host_str);
                    match read_host_file(&host_path) {
                        Ok((contents, mode)) => opts.extra_files.push(ExtraFixtureFile {
                            guest_path: guest_path.to_string(),
                            contents,
                            mode,
                        }),
                        Err(msg) => {
                            eprintln!("error: {msg}");
                            return ExitCode::from(1);
                        }
                    }
                    continue;
                }
                s if s.starts_with('-') => {
                    eprintln!("error: unknown flag: {s}");
                    return ExitCode::from(2);
                }
                _ => {}
            }
        }
        if output.is_some() {
            eprintln!("error: unexpected extra positional argument: {arg}");
            return ExitCode::from(2);
        }
        output = Some(PathBuf::from(arg));
    }

    let Some(out_path) = output else {
        eprintln!(
            "usage: it02-fixture <output-image-path> [--size <SIZE>] [--size-bytes <N>] [--log-blocks <N>] [--volume-id <N>] [--root-dir <dir>] [--init-bin <path>] [--extra-file <guest_path>=<host_path>]... [--force]"
        );
        return ExitCode::from(2);
    };

    if let Some(dir) = root_dir {
        if opts.custom_init_elf.is_some() || !opts.extra_files.is_empty() {
            eprintln!("error: --root-dir cannot be combined with --init-bin or --extra-file");
            return ExitCode::from(2);
        }
        return match build_encrypted_fixture_from_dir(&dir, &out_path, &opts) {
            Ok(summary) => {
                println!(
                    "built encrypted fixture from dir: {} ({} bytes, volume_id={}, files={}, dirs={}, symlinks={})",
                    summary.image_path.display(),
                    summary.total_image_bytes,
                    opts.volume_id,
                    summary.files,
                    summary.dirs,
                    summary.symlinks,
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(1)
            }
        };
    }

    let has_custom_init = opts.custom_init_elf.is_some();
    let extra_count = opts.extra_files.len();
    match build_encrypted_fixture_image(&out_path, &opts) {
        Ok(summary) => {
            if has_custom_init {
                println!(
                    "built encrypted fixture: {} ({} bytes, volume_id={}, custom_init=true, extra_files={})",
                    summary.image_path.display(),
                    summary.total_image_bytes,
                    opts.volume_id,
                    extra_count,
                );
            } else {
                println!(
                    "built encrypted IT02 fixture: {} ({} bytes, volume_id={}, marker={:?}, exit_status={})",
                    summary.image_path.display(),
                    summary.total_image_bytes,
                    opts.volume_id,
                    String::from_utf8_lossy(IT02_FIRST_BOOT_MARKER),
                    IT02_EXPECTED_EXIT_STATUS,
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}
