//! CLI wrapper building the reusable `IT02` encrypted SnapFS root fixture image.
//!
//! Usage: `it02-fixture <output-image-path> [--size-bytes <N>] [--force]`

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use snapfs_tools::fixture::{
    build_encrypted_fixture_image, FixtureOptions, IT02_EXPECTED_EXIT_STATUS,
    IT02_FIRST_BOOT_MARKER, IT02_FIXTURE_VOLUME_ID,
};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut output: Option<PathBuf> = None;
    let mut opts = FixtureOptions::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--force" => opts.force = true,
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
            }
            "--volume-id" => {
                let Some(val) = args.next() else {
                    eprintln!("error: --volume-id requires an argument");
                    return ExitCode::from(2);
                };
                match val.parse::<u64>() {
                    Ok(n) => opts.volume_id = n,
                    Err(e) => {
                        eprintln!("error: invalid --volume-id '{val}': {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            s if s.starts_with('-') => {
                eprintln!("error: unknown flag: {s}");
                return ExitCode::from(2);
            }
            _ => {
                if output.is_some() {
                    eprintln!("error: unexpected extra positional argument: {arg}");
                    return ExitCode::from(2);
                }
                output = Some(PathBuf::from(arg));
            }
        }
    }

    let Some(out_path) = output else {
        eprintln!("usage: it02-fixture <output-image-path> [--size-bytes <N>] [--volume-id <N>] [--force]");
        return ExitCode::from(2);
    };

    match build_encrypted_fixture_image(&out_path, &opts) {
        Ok(summary) => {
            println!(
                "built encrypted IT02 fixture: {} ({} bytes, volume_id={}, marker={:?}, exit_status={})",
                summary.image_path.display(),
                summary.total_image_bytes,
                opts.volume_id,
                String::from_utf8_lossy(IT02_FIRST_BOOT_MARKER),
                IT02_EXPECTED_EXIT_STATUS,
            );
            debug_assert_eq!(IT02_FIXTURE_VOLUME_ID, 1);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}
