#!/usr/bin/env python3
"""
fetch_safe.py - Hardened, zero-dependency fetcher for Git repos, npm tarballs, and PyPI wheels/sdists.

Security guarantees:
- Never executes npm install, pip install, git hooks, smudge filters, or build scripts.
- Uses `git init --bare` + `git fetch --depth 1` + `git archive` extracted via hardened tar extractor,
  eliminating symlink checkout escapes, submodule traversal, and git filter execution.
- Rejects symlinks, hardlinks, device nodes, absolute paths, and `..` path traversal (Zip Slip / Tar Slip).
- Enforces per-file and total uncompressed size limits to prevent archive bombs.
- Anchors every fetched artifact with exact Git Commit SHA or Package Version + SHA-256 digest.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import posixpath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

DEFAULT_MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024  # 50 MB
DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024      # 10 MB per extracted file
DEFAULT_MAX_TOTAL_BYTES = 300 * 1024 * 1024    # 300 MB total uncompressed
DEFAULT_MAX_FILES = 60000
HTTP_TIMEOUT_SECONDS = 30
USER_AGENT = "code-glass/0.1 (read-only behavior auditor)"

SKIP_EXTRACT_BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".psd", ".icns",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".webm", ".mkv", ".flac", ".ogg",
    ".pdf", ".dmg", ".pkg", ".AppImage", ".msi", ".deb", ".rpm",
    ".map", ".sqlite", ".db", ".parquet", ".onnx", ".safetensors", ".gguf", ".pt", ".bin",
    ".a", ".o", ".obj", ".lib", ".so", ".dylib", ".dll", ".exe", ".wasm",
    ".glb", ".gltf", ".fbx", ".blend", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z",
}


class SafeFetchError(RuntimeError):
    """Raised when fetching or safely extracting an artifact fails."""


def is_within_directory(root: Path, target: Path) -> bool:
    """Verify target resolves strictly inside root (prevents path traversal)."""
    try:
        root_resolved = root.resolve()
        target_resolved = target.resolve()
        target_resolved.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def _sanitize_archive_member_path(raw_name: str, strip_top_dir: bool = False) -> str | None:
    """Validate and normalize an archive member path, returning None if it should be skipped."""
    # Normalize slashes and reject null bytes
    if "\x00" in raw_name:
        raise SafeFetchError(f"Blocked archive entry containing null byte: {raw_name!r}")
    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise SafeFetchError(f"Blocked absolute path in archive: {raw_name!r}")

    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise SafeFetchError(f"Blocked path traversal ('..') in archive: {raw_name!r}")

    if strip_top_dir and len(parts) > 0:
        parts = parts[1:]

    if not parts:
        return None
    return posixpath.join(*parts)


def safe_extract_tar(
    tar_obj: tarfile.TarFile,
    dest_dir: Path,
    *,
    strip_top_dir: bool = False,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> dict[str, Any]:
    """Safely extract regular files from a tar archive, rejecting symlinks/hardlinks/escapes."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()

    stats: dict[str, Any] = {
        "extracted_files": 0,
        "extracted_bytes": 0,
        "blocked_symlinks": [],
        "skipped_oversized": [],
        "skipped_binary_assets": 0,
        "skipped_special": [],
    }

    for member in tar_obj.getmembers():
        if member.issym() or member.islnk():
            stats["blocked_symlinks"].append(
                {"path": member.name, "linkname": member.linkname}
            )
            continue

        if member.isdir():
            rel = _sanitize_archive_member_path(member.name, strip_top_dir=strip_top_dir)
            if rel:
                out_dir = dest_root / rel
                if not is_within_directory(dest_root, out_dir):
                    raise SafeFetchError(f"Blocked directory escape: {member.name!r}")
                out_dir.mkdir(parents=True, exist_ok=True)
            continue

        if not member.isreg():
            stats["skipped_special"].append(member.name)
            continue

        rel = _sanitize_archive_member_path(member.name, strip_top_dir=strip_top_dir)
        if not rel:
            continue

        if Path(rel).suffix.lower() in SKIP_EXTRACT_BINARY_EXTENSIONS:
            stats["skipped_binary_assets"] += 1
            continue

        if member.size > max_file_bytes:
            stats["skipped_oversized"].append({"path": rel, "size": member.size})
            continue

        if stats["extracted_files"] >= max_files:
            stats["truncated_max_files"] = True
            break

        out_path = dest_root / rel
        if not is_within_directory(dest_root, out_path):
            raise SafeFetchError(f"Blocked file escape: {member.name!r}")

        out_path.parent.mkdir(parents=True, exist_ok=True)
        src = tar_obj.extractfile(member)
        if src is None:
            continue

        written = 0
        with src, open(out_path, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_file_bytes:
                    raise SafeFetchError(f"Decompressed file exceeds limit: {rel}")
                if stats["extracted_bytes"] + written > max_total_bytes:
                    raise SafeFetchError(
                        f"Total decompressed size exceeds limit ({max_total_bytes} bytes)."
                    )
                dst.write(chunk)

        stats["extracted_files"] += 1
        stats["extracted_bytes"] += written

    return stats


def safe_extract_zip(
    zip_obj: zipfile.ZipFile,
    dest_dir: Path,
    *,
    strip_top_dir: bool = False,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> dict[str, Any]:
    """Safely extract regular files from a zip/wheel archive, blocking symlinks & Zip Slip."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()

    stats: dict[str, Any] = {
        "extracted_files": 0,
        "extracted_bytes": 0,
        "blocked_symlinks": [],
        "skipped_oversized": [],
        "skipped_special": [],
    }

    for info in zip_obj.infolist():
        # Detect Unix symlink stored in zip external_attr
        unix_mode = (info.external_attr >> 16) & 0o170000
        if unix_mode == stat.S_IFLNK:
            stats["blocked_symlinks"].append({"path": info.filename, "linkname": "<zip-symlink>"})
            continue

        if info.is_dir():
            rel = _sanitize_archive_member_path(info.filename, strip_top_dir=strip_top_dir)
            if rel:
                out_dir = dest_root / rel
                if not is_within_directory(dest_root, out_dir):
                    raise SafeFetchError(f"Blocked zip directory escape: {info.filename!r}")
                out_dir.mkdir(parents=True, exist_ok=True)
            continue

        rel = _sanitize_archive_member_path(info.filename, strip_top_dir=strip_top_dir)
        if not rel:
            continue

        if info.file_size > max_file_bytes:
            stats["skipped_oversized"].append({"path": rel, "size": info.file_size})
            continue

        if stats["extracted_files"] >= max_files:
            raise SafeFetchError(f"Zip exceeds maximum allowed file count ({max_files}).")

        out_path = dest_root / rel
        if not is_within_directory(dest_root, out_path):
            raise SafeFetchError(f"Blocked Zip Slip attempt: {info.filename!r}")

        out_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with zip_obj.open(info, "r") as src, open(out_path, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_file_bytes:
                    raise SafeFetchError(f"Decompressed zip entry exceeds limit: {rel}")
                if stats["extracted_bytes"] + written > max_total_bytes:
                    raise SafeFetchError(
                        f"Total decompressed zip size exceeds limit ({max_total_bytes} bytes)."
                    )
                dst.write(chunk)

        stats["extracted_files"] += 1
        stats["extracted_bytes"] += written

    return stats


def _http_get_bytes_via_curl(url: str, max_bytes: int) -> bytes:
    """Fallback HTTP(S) fetch using OS-native curl with strict TLS verification (never -k)."""
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if not curl_bin:
        raise SafeFetchError("Python TLS verification failed and curl is not available.")
    cmd = [
        curl_bin,
        "-fsSL",
        "--proto", "=https,http",
        "--max-time", str(HTTP_TIMEOUT_SECONDS),
        "--max-filesize", str(max_bytes),
        "-A", USER_AGENT,
        url,
    ]
    proc = subprocess.run(cmd, capture_output=True)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SafeFetchError(f"curl failed for {url}: {stderr}")
    if len(proc.stdout) > max_bytes:
        raise SafeFetchError(f"Download exceeds limit ({max_bytes} bytes): {url}")
    return proc.stdout


def _http_get_bytes(url: str, max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http"):
        raise SafeFetchError(f"Unsupported URL scheme: {parsed.scheme!r}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SafeFetchError(f"Download exceeds limit ({max_bytes} bytes): {url}")
                chunks.append(chunk)
            return b"".join(chunks)
    except urllib.error.URLError as exc:
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            return _http_get_bytes_via_curl(url, max_bytes=max_bytes)
        raise SafeFetchError(f"Failed to fetch {url}: {exc}") from exc


def _run_git(args: list[str], cwd: Path, empty_hooks_dir: Path) -> bytes:
    env = os.environ.copy()
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = [
        "git",
        "-c", "core.symlinks=false",
        "-c", "submodule.recurse=false",
        "-c", f"core.hooksPath={empty_hooks_dir}",
        "-c", "protocol.file.allow=always",
    ] + args
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True)
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SafeFetchError(f"Git command failed ({' '.join(args)}): {stderr}")
    return proc.stdout


def _export_git_ref(
    bare_dir: Path,
    ref_expr: str,
    dest_dir: Path,
    empty_hooks_dir: Path,
) -> tuple[str, dict[str, Any]]:
    """Resolve ref_expr in bare_dir, export via `git archive`, and safely extract."""
    sha = _run_git(["rev-parse", ref_expr], cwd=bare_dir, empty_hooks_dir=empty_hooks_dir).decode().strip()
    archive_bytes = _run_git(
        ["archive", "--format=tar", sha], cwd=bare_dir, empty_hooks_dir=empty_hooks_dir
    )
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as tf:
        stats = safe_extract_tar(
            tf,
            dest_dir,
            strip_top_dir=False,
            max_file_bytes=2 * 1024 * 1024,
            max_total_bytes=500 * 1024 * 1024,
        )
    return sha, stats


def fetch_git(
    repo_url: str,
    dest_dir: Path,
    *,
    ref: str | None = None,
    diff_base: str | None = None,
    diff_head: str | None = None,
) -> dict[str, Any]:
    """Safely fetch a Git repository (single ref or dual ref for diff) without checkout hooks/symlinks."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="code_glass_git_") as tmp:
        tmp_path = Path(tmp)
        bare_dir = tmp_path / "repo.git"
        bare_dir.mkdir()
        empty_hooks = tmp_path / "empty_hooks"
        empty_hooks.mkdir()

        _run_git(["init", "--bare"], cwd=bare_dir, empty_hooks_dir=empty_hooks)
        _run_git(["remote", "add", "origin", repo_url], cwd=bare_dir, empty_hooks_dir=empty_hooks)

        if diff_base and diff_head:
            _run_git(
                ["fetch", "--depth", "1", "--no-tags", "origin", diff_base],
                cwd=bare_dir,
                empty_hooks_dir=empty_hooks,
            )
            base_sha, base_stats = _export_git_ref(
                bare_dir, "FETCH_HEAD", dest_dir / "base", empty_hooks
            )
            _run_git(
                ["fetch", "--depth", "1", "--no-tags", "origin", diff_head],
                cwd=bare_dir,
                empty_hooks_dir=empty_hooks,
            )
            head_sha, head_stats = _export_git_ref(
                bare_dir, "FETCH_HEAD", dest_dir / "head", empty_hooks
            )
            metadata = {
                "source_type": "git_diff",
                "repo_url": repo_url,
                "base_ref": diff_base,
                "base_commit_sha": base_sha,
                "head_ref": diff_head,
                "head_commit_sha": head_sha,
                "base_dir": str((dest_dir / "base").resolve()),
                "head_dir": str((dest_dir / "head").resolve()),
                "extract_stats": {"base": base_stats, "head": head_stats},
            }
        else:
            fetch_args = ["fetch", "--depth", "1", "--no-tags", "origin"]
            if ref:
                fetch_args.append(ref)
            else:
                fetch_args.append("HEAD")
            _run_git(fetch_args, cwd=bare_dir, empty_hooks_dir=empty_hooks)
            src_dir = dest_dir / "source"
            sha, stats = _export_git_ref(bare_dir, "FETCH_HEAD", src_dir, empty_hooks)
            metadata = {
                "source_type": "git",
                "repo_url": repo_url,
                "ref": ref or "HEAD",
                "commit_sha": sha,
                "source_dir": str(src_dir.resolve()),
                "extract_stats": stats,
            }

    (dest_dir / "fetch_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return metadata


def _parse_npm_spec(spec: str) -> tuple[str, str | None]:
    """Parse 'pkg', 'pkg@1.2.3', '@scope/pkg', '@scope/pkg@1.2.3'."""
    spec = spec.strip()
    if spec.startswith("@"):
        idx = spec.find("@", 1)
        if idx != -1:
            return spec[:idx], spec[idx + 1 :]
        return spec, None
    if "@" in spec:
        name, ver = spec.split("@", 1)
        return name, ver
    return spec, None


def fetch_npm(package_spec: str, dest_dir: Path) -> dict[str, Any]:
    """Download and safely unpack an npm package tarball without running install scripts."""
    name, version = _parse_npm_spec(package_spec)
    encoded_name = urllib.parse.quote(name, safe="")
    meta_url = f"https://registry.npmjs.org/{encoded_name}"
    meta_json = json.loads(_http_get_bytes(meta_url).decode("utf-8"))

    if not version or version == "latest":
        version = meta_json.get("dist-tags", {}).get("latest")
    if not version or version not in meta_json.get("versions", {}):
        raise SafeFetchError(f"Version {version!r} not found for npm package {name!r}.")

    ver_meta = meta_json["versions"][version]
    tarball_url = ver_meta.get("dist", {}).get("tarball")
    if not tarball_url:
        raise SafeFetchError(f"No tarball URL found for {name}@{version}.")

    tarball_bytes = _http_get_bytes(tarball_url)
    sha256_hex = hashlib.sha256(tarball_bytes).hexdigest()

    dest_dir.mkdir(parents=True, exist_ok=True)
    src_dir = dest_dir / "source"
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        stats = safe_extract_tar(tf, src_dir, strip_top_dir=True)

    metadata = {
        "source_type": "npm_tarball",
        "package_name": name,
        "version": version,
        "tarball_url": tarball_url,
        "tarball_sha256": sha256_hex,
        "npm_integrity": ver_meta.get("dist", {}).get("integrity"),
        "source_dir": str(src_dir.resolve()),
        "extract_stats": stats,
    }
    (dest_dir / "fetch_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return metadata


def _parse_pypi_spec(spec: str) -> tuple[str, str | None]:
    spec = spec.strip()
    if "==" in spec:
        name, ver = spec.split("==", 1)
        return name.strip(), ver.strip()
    return spec, None


def fetch_pypi(package_spec: str, dest_dir: Path, prefer_sdist: bool = False) -> dict[str, Any]:
    """Download and safely unpack a PyPI wheel or sdist without running setup.py/pip install."""
    name, version = _parse_pypi_spec(package_spec)
    if version:
        meta_url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json"
    else:
        meta_url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json"

    meta_json = json.loads(_http_get_bytes(meta_url).decode("utf-8"))
    resolved_version = meta_json["info"]["version"]
    urls = meta_json.get("urls", [])
    if not urls:
        raise SafeFetchError(f"No downloadable files found for PyPI package {name}=={resolved_version}.")

    wheel_files = [u for u in urls if u.get("packagetype") == "bdist_wheel"]
    sdist_files = [u for u in urls if u.get("packagetype") == "sdist"]

    if prefer_sdist and sdist_files:
        chosen = sdist_files[0]
    elif wheel_files:
        # Prefer pure-python universal wheels if present
        pure = [w for w in wheel_files if "none-any.whl" in w.get("filename", "")]
        chosen = pure[0] if pure else wheel_files[0]
    elif sdist_files:
        chosen = sdist_files[0]
    else:
        chosen = urls[0]

    artifact_url = chosen["url"]
    filename = chosen["filename"]
    expected_sha256 = chosen.get("digests", {}).get("sha256")
    raw_bytes = _http_get_bytes(artifact_url)
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    if expected_sha256 and actual_sha256.lower() != expected_sha256.lower():
        raise SafeFetchError(
            f"SHA-256 mismatch for {filename}: expected {expected_sha256}, got {actual_sha256}"
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    src_dir = dest_dir / "source"
    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            stats = safe_extract_zip(zf, src_dir, strip_top_dir=False)
    elif filename.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            stats = safe_extract_tar(tf, src_dir, strip_top_dir=True)
    else:
        raise SafeFetchError(f"Unsupported PyPI artifact format: {filename}")

    metadata = {
        "source_type": "pypi_artifact",
        "package_name": name,
        "version": resolved_version,
        "filename": filename,
        "packagetype": chosen.get("packagetype"),
        "artifact_url": artifact_url,
        "artifact_sha256": actual_sha256,
        "source_dir": str(src_dir.resolve()),
        "extract_stats": stats,
    }
    (dest_dir / "fetch_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safely fetch a Git repository, npm tarball, or PyPI package without executing code."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_git = sub.add_parser("git", help="Fetch Git repo via bare clone + git archive (no hooks/symlinks)")
    p_git.add_argument("url", help="Git repository URL or local repo path")
    p_git.add_argument("--ref", help="Single ref/tag/commit SHA to fetch (default: HEAD)")
    p_git.add_argument("--diff-base", help="Base ref/tag/commit SHA for diff mode")
    p_git.add_argument("--diff-head", help="Head ref/tag/commit SHA for diff mode")
    p_git.add_argument("--dest", help="Output directory (default: auto temp dir)")

    p_npm = sub.add_parser("npm", help="Download and safely unpack npm package tarball")
    p_npm.add_argument("spec", help="npm package spec, e.g. posthog-node or @scope/pkg@1.2.3")
    p_npm.add_argument("--dest", help="Output directory (default: auto temp dir)")

    p_pypi = sub.add_parser("pypi", help="Download and safely unpack PyPI wheel/sdist")
    p_pypi.add_argument("spec", help="PyPI package spec, e.g. requests or requests==2.32.3")
    p_pypi.add_argument("--sdist", action="store_true", help="Prefer source distribution over wheel")
    p_pypi.add_argument("--dest", help="Output directory (default: auto temp dir)")

    args = parser.parse_args(argv)
    dest = Path(args.dest) if args.dest else Path(tempfile.mkdtemp(prefix="code_glass_audit_"))

    try:
        if args.command == "git":
            if bool(args.diff_base) != bool(args.diff_head):
                raise SafeFetchError("Both --diff-base and --diff-head must be provided together.")
            meta = fetch_git(
                args.url,
                dest,
                ref=args.ref,
                diff_base=args.diff_base,
                diff_head=args.diff_head,
            )
        elif args.command == "npm":
            meta = fetch_npm(args.spec, dest)
        elif args.command == "pypi":
            meta = fetch_pypi(args.spec, dest, prefer_sdist=args.sdist)
        else:
            raise SafeFetchError(f"Unknown command: {args.command}")
    except SafeFetchError as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2

    print(json.dumps(meta, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
