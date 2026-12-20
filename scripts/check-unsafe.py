#!/usr/bin/env python3
"""Verify that unsafe Rust is confined to the allowlisted TCB crates.

Per docs/skyuos-design.md §4.3, only these workspace crates may contain
`unsafe` code:
  - cvm-hv
  - ostd-hv
  - p0-frame
  - p0-vaes

Every other workspace crate (discovered dynamically via `cargo metadata`) must:
  1. Have a crate-level `#![forbid(unsafe_code)]` inner attribute in every
     library and binary target root (`target["src_path"]`).
  2. Contain no `unsafe` keyword token in any `.rs` file in the crate
     (`src/`, `tests/`, `benches/`, `examples/`, `build.rs`, etc., skipping
     the workspace's resolved Cargo `target_directory` and `.git/`).
  3. Contain no `allow(unsafe_code)`, `warn(unsafe_code)`, or
     `expect(unsafe_code)` attribute (including inside `cfg_attr(...)`).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

ALLOWLIST: frozenset[str] = frozenset({"cvm-hv", "ostd-hv", "p0-frame", "p0-vaes"})
TARGET_ROOT_KINDS: frozenset[str] = frozenset(
    {"lib", "rlib", "cdylib", "dylib", "staticlib", "proc-macro", "bin"}
)
FORBIDDEN_LINT_ATTRS: frozenset[str] = frozenset({"allow", "warn", "expect"})
SKIP_DIRS: frozenset[str] = frozenset({".git"})


@dataclass(frozen=True)
class Token:
    kind: str  # "ident" or "punct"
    value: str
    line: int


def _is_ident_start(ch: str) -> bool:
    return ch == "_" or ch.isalpha()


def _is_ident_continue(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def tokenize_rust(source: str) -> list[Token]:
    """Lex Rust source into identifier and punctuation tokens.

    Strips:
      - `//` line comments and `#!...` shebangs at file start (when not `#![`)
      - nested `/* ... */` block comments
      - normal string literals `"..."` with escapes
      - byte strings `b"..."` and C strings `c"..."` with escapes
      - raw strings `r#"..."#`, `br#"..."#`, `cr#"..."#` (arbitrary `#` count)
      - char literals `'x'` and byte char literals `b'x'` without confusing
        lifetimes or loop labels like `'a`
    """
    tokens: list[Token] = []
    n = len(source)
    i = 0
    line = 1

    # Handle optional Unix shebang on line 1 (matching rustc_lexer: never when followed by `[`).
    if _is_shebang(source):
        while i < n and source[i] != "\n":
            i += 1

    while i < n:
        ch = source[i]

        # Whitespace
        if ch.isspace():
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Line comment: //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        line += 1
                    i += 1
            if depth != 0:
                raise ValueError(f"unterminated block comment at EOF (started before line {line})")
            continue

        # Normal string literal: "..."
        if ch == '"':
            i, line = _skip_quoted_string(source, i, line)
            continue

        # Prefixed literals (raw strings, byte strings, C strings, byte chars)
        # and raw identifiers (r#ident).
        if _is_ident_start(ch):
            start_i = i
            # Raw strings: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
            raw_prefix_len = _match_raw_string_prefix(source, i)
            if raw_prefix_len is not None:
                prefix_len, hashes = raw_prefix_len
                i, line = _skip_raw_string(source, i + prefix_len + hashes, hashes, line)
                continue

            # Byte string / C string: b"..." or c"..."
            if ch in ("b", "c") and i + 1 < n and source[i + 1] == '"':
                i, line = _skip_quoted_string(source, i + 1, line)
                continue

            # Byte char literal: b'...'
            if ch == "b" and i + 1 < n and source[i + 1] == "'":
                i, line = _skip_char_literal(source, i + 1, line)
                continue

            # Raw identifier: r#<ident> (not a raw string since handled above).
            if ch == "r" and i + 1 < n and source[i + 1] == "#" and i + 2 < n and _is_ident_start(source[i + 2]):
                tok_line = line
                i += 2
                while i < n and _is_ident_continue(source[i]):
                    i += 1
                tokens.append(Token("ident", source[start_i:i], tok_line))
                continue

            # Regular identifier or keyword.
            tok_line = line
            i += 1
            while i < n and _is_ident_continue(source[i]):
                i += 1
            tokens.append(Token("ident", source[start_i:i], tok_line))
            continue

        # Char literal vs lifetime/label tick
        if ch == "'":
            if _starts_char_literal(source, i):
                i, line = _skip_char_literal(source, i, line)
                continue
            tokens.append(Token("punct", "'", line))
            i += 1
            continue

        # Numeric literals (stop at `.` so range syntax like `0..unsafe` cannot swallow tokens)
        if ch.isdigit():
            while i < n and _is_ident_continue(source[i]):
                i += 1
            continue

        # Single punctuation character
        tokens.append(Token("punct", ch, line))
        i += 1

    return tokens


def _is_shebang(source: str) -> bool:
    """Return True if `source` starts with a Unix shebang rather than `#![...]`."""
    if not source.startswith("#!"):
        return False
    n = len(source)
    j = 2
    while j < n:
        ch = source[j]
        if ch.isspace():
            j += 1
            continue
        if ch == "/" and j + 1 < n and source[j + 1] == "/":
            j += 2
            while j < n and source[j] != "\n":
                j += 1
            continue
        if ch == "/" and j + 1 < n and source[j + 1] == "*":
            depth = 1
            j += 2
            while j < n and depth > 0:
                if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                    depth += 1
                    j += 2
                elif source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth != 0:
                return False
            continue
        return ch != "["
    return True


def _match_raw_string_prefix(source: str, i: int) -> tuple[int, int] | None:
    n = len(source)
    if source[i] == "r":
        prefix_len = 1
    elif source[i : i + 2] in ("br", "cr"):
        prefix_len = 2
    else:
        return None
    j = i + prefix_len
    hashes = 0
    while j < n and source[j] == "#":
        hashes += 1
        j += 1
    if j < n and source[j] == '"':
        return (prefix_len, hashes)
    return None


def _skip_quoted_string(source: str, start: int, line: int) -> tuple[int, int]:
    """Skip a `"..."` literal starting at the opening quote."""
    n = len(source)
    i = start + 1
    while i < n:
        ch = source[i]
        if ch == "\\":
            if i + 1 < n:
                if source[i + 1] == "\n":
                    line += 1
                i += 2
            else:
                i += 1
            continue
        if ch == '"':
            return (i + 1, line)
        if ch == "\n":
            line += 1
        i += 1
    raise ValueError(f"unterminated string literal starting at line {line}")


def _skip_raw_string(source: str, open_quote_idx: int, hashes: int, line: int) -> tuple[int, int]:
    """Skip a raw string starting at the opening `"`."""
    n = len(source)
    closing = '"' + ("#" * hashes)
    end = source.find(closing, open_quote_idx + 1)
    if end == -1:
        raise ValueError(f"unterminated raw string literal starting at line {line}")
    line += source.count("\n", open_quote_idx + 1, end)
    return (end + len(closing), line)


def _starts_char_literal(source: str, i: int) -> bool:
    """Return True if `source[i]` (`'`) begins a char literal rather than a lifetime."""
    n = len(source)
    if i + 1 >= n:
        return False
    nxt = source[i + 1]
    if nxt == "\\":
        return True
    if i + 2 < n and source[i + 2] == "'":
        return True
    return False


def _skip_char_literal(source: str, start: int, line: int) -> tuple[int, int]:
    """Skip a char literal starting at the opening `'`."""
    n = len(source)
    i = start + 1
    while i < n:
        ch = source[i]
        if ch == "\\":
            if i + 1 < n:
                if source[i + 1] == "\n":
                    line += 1
                i += 2
            else:
                i += 1
            continue
        if ch == "'":
            return (i + 1, line)
        if ch == "\n":
            line += 1
        i += 1
    raise ValueError(f"unterminated char literal starting at line {line}")


def _find_matching(tokens: Sequence[Token], open_idx: int, open_ch: str, close_ch: str) -> int | None:
    depth = 0
    for idx in range(open_idx, len(tokens)):
        tok = tokens[idx]
        if tok.kind == "punct":
            if tok.value == open_ch:
                depth += 1
            elif tok.value == close_ch:
                depth -= 1
                if depth == 0:
                    return idx
    return None


def _is_double_colon(tokens: Sequence[Token], start: int, end: int, idx: int) -> bool:
    return (
        start <= idx
        and idx + 1 < end
        and tokens[idx].kind == "punct"
        and tokens[idx].value == ":"
        and tokens[idx + 1].kind == "punct"
        and tokens[idx + 1].value == ":"
    )


def _contains_top_level_lint_name(tokens: Sequence[Token], start: int, end: int, lint: str) -> bool:
    """Check whether bare `lint` appears at paren/bracket depth 0 inside tokens[start:end]."""
    depth = 0
    for idx in range(start, end):
        tok = tokens[idx]
        if tok.kind == "punct":
            if tok.value in ("(", "[", "{"):
                depth += 1
            elif tok.value in (")", "]", "}"):
                depth = max(0, depth - 1)
        elif (
            depth == 0
            and tok.kind == "ident"
            and tok.value == lint
            and not _is_double_colon(tokens, start, end, idx - 2)
            and not _is_double_colon(tokens, start, end, idx + 1)
        ):
            return True
    return False


def has_crate_forbid_unsafe_code(tokens: Sequence[Token]) -> bool:
    """Return True if a leading crate inner attribute `#![forbid(...unsafe_code...)]` is present.

    Stops at the first token that is not part of a leading `#![...]` attribute
    (comments and optional shebangs are already stripped by `tokenize_rust`).
    """
    i = 0
    n = len(tokens)
    while (
        i + 2 < n
        and tokens[i].kind == "punct"
        and tokens[i].value == "#"
        and tokens[i + 1].kind == "punct"
        and tokens[i + 1].value == "!"
        and tokens[i + 2].kind == "punct"
        and tokens[i + 2].value == "["
    ):
        end_bracket = _find_matching(tokens, i + 2, "[", "]")
        if end_bracket is None:
            return False
        inner = tokens[i + 3 : end_bracket]
        if (
            len(inner) >= 3
            and inner[0].kind == "ident"
            and inner[0].value == "forbid"
            and inner[1].kind == "punct"
            and inner[1].value == "("
        ):
            end_paren = _find_matching(inner, 1, "(", ")")
            if end_paren == len(inner) - 1 and _contains_top_level_lint_name(
                inner, 2, end_paren, "unsafe_code"
            ):
                return True
        i = end_bracket + 1
    return False


def find_forbidden_unsafe_attrs(tokens: Sequence[Token]) -> list[tuple[int, str]]:
    """Find any `allow|warn|expect(unsafe_code)` inside attributes (including nested `cfg_attr`)."""
    findings: list[tuple[int, str]] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.kind == "punct" and tok.value == "#":
            bracket_idx = None
            if i + 1 < n and tokens[i + 1].kind == "punct" and tokens[i + 1].value == "[":
                bracket_idx = i + 1
            elif (
                i + 2 < n
                and tokens[i + 1].kind == "punct"
                and tokens[i + 1].value == "!"
                and tokens[i + 2].kind == "punct"
                and tokens[i + 2].value == "["
            ):
                bracket_idx = i + 2
            if bracket_idx is not None:
                end_bracket = _find_matching(tokens, bracket_idx, "[", "]")
                if end_bracket is not None:
                    _scan_attr_body_for_unsafe_code(tokens[bracket_idx + 1 : end_bracket], findings)
                    i = end_bracket + 1
                    continue
        i += 1
    return findings


def _scan_attr_body_for_unsafe_code(inner: Sequence[Token], findings: list[tuple[int, str]]) -> None:
    """Recursively inspect an attribute body for `allow|warn|expect(... unsafe_code ...)`."""
    i = 0
    n = len(inner)
    while i < n:
        tok = inner[i]
        if (
            tok.kind == "ident"
            and tok.value in FORBIDDEN_LINT_ATTRS
            and i + 1 < n
            and inner[i + 1].kind == "punct"
            and inner[i + 1].value == "("
        ):
            end_paren = _find_matching(inner, i + 1, "(", ")")
            if end_paren is not None:
                if any(t.kind == "ident" and t.value == "unsafe_code" for t in inner[i + 2 : end_paren]):
                    findings.append((tok.line, f"{tok.value}(unsafe_code)"))
                i = end_paren + 1
                continue
        if (
            tok.kind == "ident"
            and tok.value == "cfg_attr"
            and i + 1 < n
            and inner[i + 1].kind == "punct"
            and inner[i + 1].value == "("
        ):
            end_paren = _find_matching(inner, i + 1, "(", ")")
            if end_paren is not None:
                _scan_attr_body_for_unsafe_code(inner[i + 2 : end_paren], findings)
                i = end_paren + 1
                continue
        i += 1


def find_unsafe_tokens(tokens: Sequence[Token]) -> list[int]:
    """Return line numbers for every `unsafe` keyword token (excluding `r#unsafe`? No, strict)."""
    return [tok.line for tok in tokens if tok.kind == "ident" and tok.value in ("unsafe", "r#unsafe")]


def collect_crate_rs_files(
    crate_dir: Path,
    other_crate_dirs: set[Path],
    target_dir: Path,
    extra_target_files: Sequence[Path] = (),
) -> list[Path]:
    """Collect all `.rs` files in `crate_dir` plus any out-of-tree target `src_path` files.

    Skips `target_dir`, `.git/`, and other workspace crate roots during directory traversal.
    """
    resolved_other = {p.resolve() for p in other_crate_dirs}
    resolved_target = target_dir.resolve()
    files: set[Path] = set()

    def _walk(directory: Path) -> None:
        for entry in sorted(directory.iterdir()):
            if entry.is_dir():
                if entry.name in SKIP_DIRS:
                    continue
                resolved = entry.resolve()
                if resolved == resolved_target or resolved in resolved_other:
                    continue
                _walk(entry)
            elif entry.is_file() and entry.suffix == ".rs":
                files.add(entry.resolve())

    _walk(crate_dir)
    for target_file in extra_target_files:
        resolved = target_file.resolve()
        if resolved.is_file() and resolved.suffix == ".rs":
            files.add(resolved)
    return sorted(files)


def check_workspace(manifest_path: Path | None = None) -> tuple[list[str], dict[str, int]]:
    """Run unsafe-boundary checks across all workspace members discovered by `cargo metadata`."""
    cmd = ["cargo", "metadata", "--no-deps", "--format-version", "1"]
    cwd = None
    if manifest_path is not None:
        resolved_manifest = manifest_path.resolve()
        cmd.extend(["--manifest-path", str(resolved_manifest)])
        cwd = resolved_manifest.parent
    result = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"`{' '.join(cmd)}` failed:\n{result.stderr.strip()}")

    metadata = json.loads(result.stdout)
    workspace_ids = set(metadata["workspace_members"])
    packages = [pkg for pkg in metadata["packages"] if pkg["id"] in workspace_ids]
    all_crate_dirs = {Path(pkg["manifest_path"]).resolve().parent for pkg in packages}
    target_dir = Path(metadata["target_directory"]).resolve()

    errors: list[str] = []
    safe_crates = 0
    allowlisted_crates = 0
    scanned_files = 0
    token_cache: dict[Path, list[Token]] = {}

    for pkg in sorted(packages, key=lambda p: p["name"]):
        name = pkg["name"]
        if name in ALLOWLIST:
            allowlisted_crates += 1
            continue

        safe_crates += 1
        crate_dir = Path(pkg["manifest_path"]).resolve().parent
        other_dirs = all_crate_dirs - {crate_dir}

        def _get_tokens(rs_path: Path) -> list[Token]:
            resolved = rs_path.resolve()
            if resolved not in token_cache:
                text = resolved.read_text(encoding="utf-8")
                token_cache[resolved] = tokenize_rust(text)
            return token_cache[resolved]

        # 1. Verify every lib/bin target root has `#![forbid(unsafe_code)]`.
        checked_roots: set[Path] = set()
        target_src_files: list[Path] = []
        for target in pkg.get("targets", []):
            raw_src_path = target.get("src_path")
            if not raw_src_path:
                continue
            src_path = Path(raw_src_path).resolve()
            target_src_files.append(src_path)
            kinds = set(target.get("kind", []))
            if not (kinds & TARGET_ROOT_KINDS):
                continue
            if src_path in checked_roots:
                continue
            checked_roots.add(src_path)
            if not src_path.is_file():
                errors.append(f"{name}: target root missing: {src_path}")
                continue
            try:
                toks = _get_tokens(src_path)
            except ValueError as exc:
                errors.append(f"{name}: failed to lex {src_path}: {exc}")
                continue
            if not has_crate_forbid_unsafe_code(toks):
                errors.append(
                    f"{name}: {src_path} is missing top-level `#![forbid(unsafe_code)]`"
                )

        # 2. Scan all `.rs` files in the crate (plus out-of-tree target src_paths)
        #    for `unsafe` tokens and bypass attributes.
        for rs_file in collect_crate_rs_files(crate_dir, other_dirs, target_dir, target_src_files):
            scanned_files += 1
            try:
                toks = _get_tokens(rs_file)
            except ValueError as exc:
                errors.append(f"{name}: failed to lex {rs_file}: {exc}")
                continue
            for line_no in find_unsafe_tokens(toks):
                errors.append(f"{name}: {rs_file}:{line_no}: forbidden `unsafe` token")
            for line_no, attr in find_forbidden_unsafe_attrs(toks):
                errors.append(f"{name}: {rs_file}:{line_no}: forbidden attribute `{attr}`")

    stats = {
        "safe_crates": safe_crates,
        "allowlisted_crates": allowlisted_crates,
        "scanned_files": scanned_files,
    }
    return errors, stats


def _write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_temp_workspace(root: Path, members: dict[str, dict[str, str]]) -> Path:
    """Create a minimal Cargo workspace in `root` with the given member file maps."""
    member_list = ", ".join(f'"crates/{name}"' for name in members)
    _write_file(
        root / "Cargo.toml",
        f'[workspace]\nresolver = "2"\nmembers = [{member_list}]\n',
    )
    for name, files in members.items():
        crate_dir = root / "crates" / name
        if "Cargo.toml" not in files:
            _write_file(
                crate_dir / "Cargo.toml",
                f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n',
            )
        for rel_path, content in files.items():
            _write_file(crate_dir / rel_path, content)
    return root / "Cargo.toml"


def run_self_test() -> int:
    """Exercise lexer edge cases and end-to-end workspace checks in temp directories."""
    failures: list[str] = []

    def expect_pass(label: str, members: dict[str, dict[str, str]]) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = _make_temp_workspace(Path(tmp), members)
            errors, _ = check_workspace(manifest)
            if errors:
                failures.append(f"[{label}] expected pass, got errors: {errors}")

    def expect_fail(label: str, members: dict[str, dict[str, str]], substr: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = _make_temp_workspace(Path(tmp), members)
            errors, _ = check_workspace(manifest)
            if not any(substr in err for err in errors):
                failures.append(
                    f"[{label}] expected error containing {substr!r}, got: {errors}"
                )

    # 1. Clean safe crate with comments, nested block comments, strings, raw strings,
    #    byte strings, C strings, char literals, lifetimes, and unsafe-prefixed idents.
    clean_src = """#![forbid(unsafe_code)]
// unsafe { }
/// unsafe fn foo() {}
/* outer /* unsafe trait Bar {} */ unsafe impl Baz for () {} */
pub fn lifetimes<'a>(x: &'a str) -> &'a str {
    let _s1 = "unsafe {} \\" still unsafe";
    let _s2 = r"unsafe {}";
    let _s3 = r#"unsafe {} "unsafe""#;
    let _s4 = r##"unsafe {} "# still raw"##;
    let _b1 = b"unsafe {}";
    let _b2 = br#"unsafe {}"#;
    let _c1 = c"unsafe {}";
    let _c2 = cr#"unsafe {}"#;
    let _ch1 = '"';
    let _ch2 = '\\'';
    let _ch3 = '/';
    let _bch1 = b'\\'';
    let _bch2 = b'"';
    let unsafe_helper = x;
    unsafe_helper
}
#[doc = "unsafe {}"]
#[doc = r#"unsafe {}"#]
pub fn after_lifetime<'a, 'b>(a: &'a u8, b: &'b u8) -> u8 { *a + *b }
"""
    expect_pass("clean-safe-crate", {"safe-a": {"src/lib.rs": clean_src}})

    # 2. All 4 allowlisted crates may omit forbid and use unsafe freely.
    allowlisted_members = {
        crate: {
            "src/lib.rs": "pub unsafe fn f() { unsafe {} }\n",
        }
        for crate in sorted(ALLOWLIST)
    }
    expect_pass("allowlisted-crates", allowlisted_members)

    # 3. `unsafe` variants in src/, tests/, build.rs must fail.
    for label, rel, body in [
        ("unsafe-block-src", "src/lib.rs", "#![forbid(unsafe_code)]\npub fn f() { unsafe {} }\n"),
        ("unsafe-fn-src", "src/lib.rs", "#![forbid(unsafe_code)]\npub unsafe fn f() {}\n"),
        ("unsafe-impl-src", "src/lib.rs", "#![forbid(unsafe_code)]\nunsafe impl Send for S {}\n"),
        ("unsafe-trait-src", "src/lib.rs", "#![forbid(unsafe_code)]\nunsafe trait T {}\n"),
        ("unsafe-in-tests", "tests/t.rs", "fn t() { unsafe {} }\n"),
        ("unsafe-in-build-rs", "build.rs", "fn main() { unsafe {} }\n"),
        (
            "unsafe-after-lifetime",
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn f<'a>(_: &'a u8) { unsafe {} }\n",
        ),
        (
            "unsafe-after-escaped-char",
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn f() { let _ = '\\''; unsafe {} }\n",
        ),
        (
            "unsafe-in-cfg-test",
            "src/lib.rs",
            "#![forbid(unsafe_code)]\n#[cfg(test)]\nmod t { fn x() { unsafe {} } }\n",
        ),
        (
            "unsafe-after-range-operator",
            "src/lib.rs",
            "#![forbid(unsafe_code)]\npub fn f() { for _ in 0..unsafe { 1 } {} }\n",
        ),
    ]:
        files = {"src/lib.rs": "#![forbid(unsafe_code)]\n"}
        files[rel] = body
        expect_fail(label, {"safe-b": files}, "forbidden `unsafe` token")

    # 4. Similar name to an allowlisted crate is NOT allowlisted.
    expect_fail(
        "non-allowlisted-similar-name",
        {"cvm-hv-extra": {"src/lib.rs": "pub unsafe fn f() {}\n"}},
        "missing top-level `#![forbid(unsafe_code)]`",
    )

    # 5. Missing `#![forbid(unsafe_code)]` cases.
    for label, src in [
        ("missing-forbid", "pub fn f() {}\n"),
        ("commented-forbid", "// #![forbid(unsafe_code)]\npub fn f() {}\n"),
        ("string-forbid", 'const S: &str = "#![forbid(unsafe_code)]";\n'),
        ("stringify-forbid", "const POLICY: &str = stringify!(#![forbid(unsafe_code)]);\n"),
        ("nested-mod-forbid", "mod inner { #![forbid(unsafe_code)] }\n"),
        ("item-before-forbid", "pub fn f() {}\n#![forbid(unsafe_code)]\n"),
        ("outer-attr-before-forbid", "#[allow(dead_code)]\n#![forbid(unsafe_code)]\n"),
        ("cfg-attr-forbid", "#![cfg_attr(all(), forbid(unsafe_code))]\n"),
        ("outer-forbid", "#[forbid(unsafe_code)]\npub fn f() {}\n"),
        ("scoped-forbid-foo", "#![forbid(foo::unsafe_code)]\n"),
        ("scoped-forbid-clippy", "#![forbid(clippy::unsafe_code)]\n"),
        ("scoped-forbid-root", "#![forbid(::unsafe_code)]\n"),
        ("scoped-forbid-prefix", "#![forbid(unsafe_code::bar)]\n"),
    ]:
        expect_fail(
            label,
            {"safe-c": {"src/lib.rs": src}},
            "missing top-level `#![forbid(unsafe_code)]`",
        )

    # 5b. Leading inner attributes before `#![forbid(unsafe_code)]` pass.
    expect_pass(
        "leading-inner-attrs-before-forbid",
        {
            "safe-leading": {
                "src/lib.rs": (
                    "//! crate doc\n"
                    "#![cfg_attr(not(test), no_std)]\n"
                    "#![no_std]\n"
                    "#![forbid(unsafe_code)]\n"
                )
            }
        },
    )

    # 5c. Non-Cargo subdirectory named `target` MUST still be scanned, while
    #     the workspace's resolved Cargo `target_directory` MUST be ignored.
    expect_fail(
        "src-target-dir-scanned",
        {
            "safe-target-mod": {
                "src/lib.rs": "#![forbid(unsafe_code)]\npub mod target;\n",
                "src/target/mod.rs": "pub fn f() { unsafe {} }\n",
            }
        },
        "src/target/mod.rs:1: forbidden `unsafe` token",
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _write_file(
            root / "Cargo.toml",
            '[package]\nname = "root-safe"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        _write_file(root / ".cargo" / "config.toml", '[build]\ntarget-dir = "custom-target"\n')
        _write_file(root / "src" / "lib.rs", "#![forbid(unsafe_code)]\npub fn ok() {}\n")
        _write_file(root / "custom-target" / "generated.rs", "pub fn g() { unsafe {} }\n")
        saved_target_dir = os.environ.pop("CARGO_TARGET_DIR", None)
        try:
            errors, stats = check_workspace(root / "Cargo.toml")
        finally:
            if saved_target_dir is not None:
                os.environ["CARGO_TARGET_DIR"] = saved_target_dir
        if errors:
            failures.append(f"[resolved-target-dir-ignored] expected pass, got errors: {errors}")
        elif stats["scanned_files"] != 1:
            failures.append(
                f"[resolved-target-dir-ignored] expected 1 scanned file, got {stats['scanned_files']}"
            )

    # 5d. `#!` followed by whitespace/comment and `[` is an inner attribute, NOT a shebang.
    for label, test_src in [
        ("shebang-space-inner-attr", "#! [allow(unused)] #[test] fn pwn() { unsafe {} }\n"),
        ("shebang-comment-inner-attr", "#! /* c */ [allow(unused)] fn pwn() { unsafe {} }\n"),
        ("shebang-line-comment-inner-attr", "#! // c\n[allow(unused)] fn pwn() { unsafe {} }\n"),
    ]:
        expect_fail(
            label,
            {
                "safe-shebang": {
                    "src/lib.rs": "#![forbid(unsafe_code)]\n",
                    "tests/t.rs": test_src,
                }
            },
            "forbidden `unsafe` token",
        )

    # 5e. Out-of-tree target `src_path` (e.g. `[[test]] path = "../../shared/ext.rs"`) is scanned.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _write_file(
            root / "Cargo.toml",
            '[workspace]\nresolver = "2"\nmembers = ["crates/safe-ext"]\n',
        )
        _write_file(
            root / "crates" / "safe-ext" / "Cargo.toml",
            '[package]\nname = "safe-ext"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[[test]]\nname = "ext"\npath = "../../shared/ext.rs"\n',
        )
        _write_file(
            root / "crates" / "safe-ext" / "src" / "lib.rs",
            "#![forbid(unsafe_code)]\n",
        )
        _write_file(root / "shared" / "ext.rs", "fn ext() { unsafe {} }\n")
        errors, _ = check_workspace(root / "Cargo.toml")
        if not any("shared/ext.rs:1: forbidden `unsafe` token" in err for err in errors):
            failures.append(f"[external-target-src-path] expected unsafe error, got: {errors}")

    # 6. Binary target root also requires `#![forbid(unsafe_code)]`.
    expect_fail(
        "bin-missing-forbid",
        {
            "safe-bin": {
                "src/lib.rs": "#![forbid(unsafe_code)]\n",
                "src/main.rs": "fn main() {}\n",
            }
        },
        "src/main.rs is missing top-level `#![forbid(unsafe_code)]`",
    )
    expect_fail(
        "extra-bin-missing-forbid",
        {
            "safe-bin2": {
                "src/lib.rs": "#![forbid(unsafe_code)]\n",
                "src/bin/tool.rs": "fn main() {}\n",
            }
        },
        "src/bin/tool.rs is missing top-level `#![forbid(unsafe_code)]`",
    )

    # 7. `allow(unsafe_code)`, `warn(unsafe_code)`, `expect(unsafe_code)` variants.
    for label, attr, expected in [
        ("allow-attr", "#[allow(unsafe_code)]\n", "allow(unsafe_code)"),
        ("allow-inner-attr", "#![allow(unsafe_code)]\n", "allow(unsafe_code)"),
        ("warn-attr", "#[warn(unsafe_code)]\n", "warn(unsafe_code)"),
        ("expect-attr", "#[expect(unsafe_code)]\n", "expect(unsafe_code)"),
        (
            "allow-whitespace-comment",
            "#[allow /* hi */ ( unused , unsafe_code )]\n",
            "allow(unsafe_code)",
        ),
        (
            "cfg-attr-allow",
            "#[cfg_attr(feature = \"foo\", allow(unsafe_code))]\n",
            "allow(unsafe_code)",
        ),
    ]:
        expect_fail(
            label,
            {"safe-d": {"src/lib.rs": f"#![forbid(unsafe_code)]\n{attr}pub fn f() {{}}\n"}},
            expected,
        )

    # 8. Grouped `#![forbid(...)]` and `#![forbid(unsafe_code, reason = "...")]` pass.
    expect_pass(
        "grouped-forbid",
        {
            "safe-e": {
                "src/lib.rs": '#![forbid(missing_docs, unsafe_code, reason = "policy")]\n//! doc\n'
            }
        },
    )

    # 9. `#![forbid(unsafe_code)]` with comment inside and shebang on bin passes.
    expect_pass(
        "shebang-and-commented-forbid",
        {
            "safe-f": {
                "src/main.rs": "#!/usr/bin/env -S cargo +nightly -Zscript\n#![/* ok */ forbid(unsafe_code)]\nfn main() {}\n"
            }
        },
    )

    # 10. Real `unsafe` immediately after a block comment / raw string still detected.
    expect_fail(
        "unsafe-after-nested-comment",
        {
            "safe-g": {
                "src/lib.rs": "#![forbid(unsafe_code)]\n/* /* */ */ pub fn f() { unsafe {} }\n"
            }
        },
        "forbidden `unsafe` token",
    )
    expect_fail(
        "unsafe-after-raw-string",
        {
            "safe-h": {
                "src/lib.rs": '#![forbid(unsafe_code)]\npub fn f() { let _ = r#"a"#; unsafe {} }\n'
            }
        },
        "forbidden `unsafe` token",
    )

    if failures:
        print("check-unsafe self-test FAILED:", file=sys.stderr)
        for msg in failures:
            print(f"  - {msg}", file=sys.stderr)
        return 1

    print("check-unsafe self-test: OK")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SkyuOS unsafe-code crate boundaries.")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in positive and negative test cases in temporary workspaces.",
    )
    parser.add_argument(
        "--manifest-path",
        type=Path,
        default=None,
        help="Optional path to workspace Cargo.toml.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    errors, stats = check_workspace(args.manifest_path)
    if errors:
        print("check-unsafe FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        "check-unsafe: OK "
        f"({stats['safe_crates']} safe crates checked, "
        f"{stats['allowlisted_crates']} allowlisted, "
        f"{stats['scanned_files']} .rs files scanned)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
