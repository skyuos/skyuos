#!/usr/bin/env python3
"""Reproducible, SHA-256-pinned Alpine Linux v3.21 (musl x86_64) staging tool.

Downloads official Alpine APKs into a cache directory, verifies every archive's
SHA-256 digest against tests/lx31c-musl/alpine-v3.21-x86_64.sha256, and
extracts the unmodified musl python3 + nodejs rootfs tree without requiring
root or a running Docker daemon.
"""

import argparse
import hashlib
import io
import os
import sys
import tarfile
import urllib.request

DEFAULT_MIRROR = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64"


def parse_lockfile(path):
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            sha, filename = line.split(None, 1)
            if len(sha) != 64:
                raise ValueError(f"invalid sha256 in lockfile: {line}")
            entries.append((filename, sha.lower()))
    return entries


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def download_verified(mirror, cache_dir, filename, expected_sha):
    os.makedirs(cache_dir, exist_ok=True)
    dst = os.path.join(cache_dir, filename)
    if os.path.exists(dst) and sha256_file(dst) == expected_sha:
        return dst
    url = f"{mirror.rstrip('/')}/{filename}"
    data = urllib.request.urlopen(url, timeout=60).read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha:
        raise RuntimeError(
            f"SHA-256 mismatch for {filename}: expected {expected_sha}, got {actual}"
        )
    tmp = dst + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, dst)
    return dst


def extract_apk_payload(apk_path, out_root):
    """Extracts the data tar stream from an APK v2 concatenated gzip archive."""
    import gzip
    import zlib

    with open(apk_path, "rb") as f:
        raw = f.read()
    # APK v2 archives concatenate signature, control, and data gzip members.
    # Extract every member skipping `.PKGINFO`/`.SIGN.*`/`.pre-*`/`.post-*` metadata.
    pos = 0
    gzip_magic = b"\x1f\x8b\x08"
    while pos < len(raw):
        idx = raw.find(gzip_magic, pos)
        if idx < 0:
            break
        try:
            tf = tarfile.open(fileobj=io.BytesIO(raw[idx:]), mode="r:gz")
            try:
                members = tf.getmembers()
            except BaseException:
                tf.close()
                raise
        except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile):
            pos = idx + 3
            continue

        with tf:
            if any(m.name == ".PKGINFO" or m.name.startswith(".SIGN.") for m in members):
                pos = idx + 3
                continue
            # Extract strictly OUTSIDE the header-recovery try/except so any destination
            # OSError / path-traversal error fails fast with a nonzero exit code.
            abs_root = os.path.abspath(out_root)
            for m in members:
                if m.name.startswith("."):
                    continue
                target = os.path.normpath(os.path.join(out_root, m.name))
                if target != abs_root and not target.startswith(abs_root + os.sep):
                    raise RuntimeError(f"path traversal in {apk_path}: {m.name}")
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                elif m.issym():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    if os.path.lexists(target):
                        os.unlink(target)
                    os.symlink(m.linkname, target)
                elif m.isreg():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    src = tf.extractfile(m)
                    if src is not None:
                        with open(target, "wb") as out:
                            out.write(src.read())
                        os.chmod(target, m.mode & 0o777)
            return

    raise RuntimeError(f"no data payload found in {apk_path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lockfile", required=True)
    ap.add_argument("--cache-dir", required=True)
    ap.add_argument("--out-root", required=True)
    ap.add_argument("--mirror", default=DEFAULT_MIRROR)
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args()

    entries = parse_lockfile(args.lockfile)
    os.makedirs(args.out_root, exist_ok=True)
    for filename, expected_sha in entries:
        apk_path = download_verified(args.mirror, args.cache_dir, filename, expected_sha)
        if not args.verify_only:
            extract_apk_payload(apk_path, args.out_root)
    print(f"staged {len(entries)} verified Alpine v3.21 musl APKs into {args.out_root}")


if __name__ == "__main__":
    main()
