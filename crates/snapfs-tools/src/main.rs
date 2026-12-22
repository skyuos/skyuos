//! CLI binary for `snapfs-tools` (`mkfs`, `build-image`, `verify`).

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use snapfs_core::DEFAULT_LOG_BLOCKS;
use snapfs_tools::{
    build_image_from_dir, compare_image_to_dir, format_digest_hex, mkfs_image, parse_size_bytes,
    verify_image, BuildImageOptions, MkfsOptions, ToolsError, VerifyOptions,
};

const USAGE: &str = "\
Usage:
  snapfs-tools mkfs <image> --size <bytes|KiB|MiB|GiB> [--log-blocks <N>] [--force]
  snapfs-tools build-image <src-dir> <image> --size <bytes|KiB|MiB|GiB> [--log-blocks <N>] [--force]
  snapfs-tools verify <image> [--compare <dir>] [--log-blocks <N>]
  snapfs-tools --help

Options:
  --size <spec>      Image size (e.g. 16MiB, 512KiB, 1048576; must be a multiple of 4096)
  --log-blocks <N>   Intent-log ring size in 4 KiB blocks (default: 2048)
  --force            Overwrite an existing image file
  --compare <dir>    Verify exact equivalence against a host directory tree
  -h, --help         Show this help text and exit
";

enum Command {
    Help,
    Mkfs {
        image: PathBuf,
        size_bytes: u64,
        log_blocks: u64,
        force: bool,
    },
    BuildImage {
        src_dir: PathBuf,
        image: PathBuf,
        size_bytes: u64,
        log_blocks: u64,
        force: bool,
    },
    Verify {
        image: PathBuf,
        compare_dir: Option<PathBuf>,
        expected_log_blocks: Option<u64>,
    },
}

fn require_value(args: &[OsString], idx: &mut usize, flag: &str) -> Result<OsString, ToolsError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| ToolsError::Cli(format!("missing value for {flag}")))
}

fn parse_u64_flag(val: &OsString, flag: &str) -> Result<u64, ToolsError> {
    let s = val
        .to_str()
        .ok_or_else(|| ToolsError::Cli(format!("non-UTF-8 value for {flag}")))?;
    s.parse::<u64>()
        .map_err(|_| ToolsError::Cli(format!("invalid integer for {flag}: '{s}'")))
}

fn parse_size_flag(val: &OsString) -> Result<u64, ToolsError> {
    let s = val
        .to_str()
        .ok_or_else(|| ToolsError::Cli("non-UTF-8 value for --size".to_string()))?;
    parse_size_bytes(s)
}

fn parse_args(args: &[OsString]) -> Result<Command, ToolsError> {
    let Some(first) = args.first() else {
        return Err(ToolsError::Cli(
            "missing subcommand (expected mkfs, build-image, or verify)".to_string(),
        ));
    };
    let sub = first.to_string_lossy();
    match sub.as_ref() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "mkfs" => {
            let mut positionals: Vec<OsString> = Vec::new();
            let mut size_bytes: Option<u64> = None;
            let mut log_blocks: u64 = DEFAULT_LOG_BLOCKS;
            let mut force = false;
            let mut i = 1;
            while i < args.len() {
                let arg = &args[i];
                match arg.to_str() {
                    Some("-h") | Some("--help") => return Ok(Command::Help),
                    Some("--size") => {
                        let v = require_value(args, &mut i, "--size")?;
                        size_bytes = Some(parse_size_flag(&v)?);
                    }
                    Some("--log-blocks") => {
                        let v = require_value(args, &mut i, "--log-blocks")?;
                        log_blocks = parse_u64_flag(&v, "--log-blocks")?;
                    }
                    Some("--force") => force = true,
                    Some(flag) if flag.starts_with('-') => {
                        return Err(ToolsError::Cli(format!("unknown option for mkfs: {flag}")));
                    }
                    _ => positionals.push(arg.clone()),
                }
                i += 1;
            }
            if positionals.len() != 1 {
                return Err(ToolsError::Cli(format!(
                    "mkfs expects exactly 1 positional argument (<image>), got {}",
                    positionals.len()
                )));
            }
            let size_bytes =
                size_bytes.ok_or_else(|| ToolsError::Cli("mkfs requires --size".to_string()))?;
            Ok(Command::Mkfs {
                image: PathBuf::from(&positionals[0]),
                size_bytes,
                log_blocks,
                force,
            })
        }
        "build-image" => {
            let mut positionals: Vec<OsString> = Vec::new();
            let mut size_bytes: Option<u64> = None;
            let mut log_blocks: u64 = DEFAULT_LOG_BLOCKS;
            let mut force = false;
            let mut i = 1;
            while i < args.len() {
                let arg = &args[i];
                match arg.to_str() {
                    Some("-h") | Some("--help") => return Ok(Command::Help),
                    Some("--size") => {
                        let v = require_value(args, &mut i, "--size")?;
                        size_bytes = Some(parse_size_flag(&v)?);
                    }
                    Some("--log-blocks") => {
                        let v = require_value(args, &mut i, "--log-blocks")?;
                        log_blocks = parse_u64_flag(&v, "--log-blocks")?;
                    }
                    Some("--force") => force = true,
                    Some(flag) if flag.starts_with('-') => {
                        return Err(ToolsError::Cli(format!(
                            "unknown option for build-image: {flag}"
                        )));
                    }
                    _ => positionals.push(arg.clone()),
                }
                i += 1;
            }
            if positionals.len() != 2 {
                return Err(ToolsError::Cli(format!(
                    "build-image expects exactly 2 positional arguments (<src-dir> <image>), got {}",
                    positionals.len()
                )));
            }
            let size_bytes = size_bytes
                .ok_or_else(|| ToolsError::Cli("build-image requires --size".to_string()))?;
            Ok(Command::BuildImage {
                src_dir: PathBuf::from(&positionals[0]),
                image: PathBuf::from(&positionals[1]),
                size_bytes,
                log_blocks,
                force,
            })
        }
        "verify" => {
            let mut positionals: Vec<OsString> = Vec::new();
            let mut compare_dir: Option<PathBuf> = None;
            let mut expected_log_blocks: Option<u64> = None;
            let mut i = 1;
            while i < args.len() {
                let arg = &args[i];
                match arg.to_str() {
                    Some("-h") | Some("--help") => return Ok(Command::Help),
                    Some("--compare") => {
                        let v = require_value(args, &mut i, "--compare")?;
                        compare_dir = Some(PathBuf::from(v));
                    }
                    Some("--log-blocks") => {
                        let v = require_value(args, &mut i, "--log-blocks")?;
                        expected_log_blocks = Some(parse_u64_flag(&v, "--log-blocks")?);
                    }
                    Some(flag) if flag.starts_with('-') => {
                        return Err(ToolsError::Cli(format!(
                            "unknown option for verify: {flag}"
                        )));
                    }
                    _ => positionals.push(arg.clone()),
                }
                i += 1;
            }
            if positionals.len() != 1 {
                return Err(ToolsError::Cli(format!(
                    "verify expects exactly 1 positional argument (<image>), got {}",
                    positionals.len()
                )));
            }
            Ok(Command::Verify {
                image: PathBuf::from(&positionals[0]),
                compare_dir,
                expected_log_blocks,
            })
        }
        other => Err(ToolsError::Cli(format!(
            "unknown subcommand '{other}' (expected mkfs, build-image, or verify)"
        ))),
    }
}

fn run(cmd: Command) -> Result<(), ToolsError> {
    match cmd {
        Command::Help => {
            print!("{USAGE}");
            Ok(())
        }
        Command::Mkfs {
            image,
            size_bytes,
            log_blocks,
            force,
        } => {
            let mut opts = MkfsOptions::new(size_bytes);
            opts.log_blocks = log_blocks;
            opts.force = force;
            let summary = mkfs_image(&image, &opts)?;
            println!(
                "mkfs ok image={} total_blocks={} log_blocks={} data_blocks={} txg={} used_blocks={} free_blocks={}",
                summary.image_path.display(),
                summary.total_blocks,
                summary.log_blocks,
                summary.data_blocks,
                summary.committed_txg.get(),
                summary.used_blocks,
                summary.free_blocks,
            );
            Ok(())
        }
        Command::BuildImage {
            src_dir,
            image,
            size_bytes,
            log_blocks,
            force,
        } => {
            let mut opts = BuildImageOptions::new(size_bytes);
            opts.log_blocks = log_blocks;
            opts.force = force;
            let summary = build_image_from_dir(&src_dir, &image, &opts)?;
            println!(
                "build-image ok image={} files={} dirs={} symlinks={} total_bytes={} txg={} used_blocks={} free_blocks={} logical_digest={} objset_digest={}",
                summary.image_path.display(),
                summary.files,
                summary.dirs,
                summary.symlinks,
                summary.total_bytes,
                summary.committed_txg.get(),
                summary.used_blocks,
                summary.free_blocks,
                format_digest_hex(&summary.logical_digest),
                format_digest_hex(&summary.objset_logical_digest),
            );
            Ok(())
        }
        Command::Verify {
            image,
            compare_dir,
            expected_log_blocks,
        } => {
            let opts = VerifyOptions {
                expected_log_blocks,
                ..VerifyOptions::default()
            };
            let report = match compare_dir {
                Some(dir) => compare_image_to_dir(&image, &dir, &opts)?,
                None => verify_image(&image, &opts)?,
            };
            println!(
                "verify ok image={} files={} dirs={} symlinks={} total_bytes={} txg={} used_blocks={} free_blocks={} alloc_tree_blocks={} snapshots={} logical_digest={} objset_digest={} primary_ub={} mirror_ub={}",
                report.image_path.display(),
                report.files,
                report.dirs,
                report.symlinks,
                report.total_bytes,
                report.committed_txg.get(),
                report.used_blocks,
                report.free_blocks,
                report.alloc_tree_blocks,
                report.snapshot_count,
                report.logical_digest_hex(),
                report.objset_logical_digest_hex(),
                report.primary_ub_valid,
                report.mirror_ub_valid,
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
