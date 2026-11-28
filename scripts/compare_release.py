#!/usr/bin/env python3
"""
compare_release.py - Supply-chain parity auditor comparing Git source vs. published npm tarball / PyPI wheel.

Detects release-only tampering (xz-utils / build-pipeline injection pattern):
- Extra outbound domains, telemetry SDKs, execution hooks, or obfuscated payloads present ONLY in the
  published package artifact and absent from Git source.
- Unexpected release-only scripts or executables that do not correspond to normal transpiled build output.
- Removed opt-out env var checks in the published package.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diff_prescan  # noqa: E402
import fetch_safe    # noqa: E402
import prescan       # noqa: E402

EXPECTED_BUILD_DIR_PREFIXES = (
    "dist/",
    "build/",
    "lib/",
    "esm/",
    "cjs/",
    "umd/",
    "out/",
    "types/",
)
EXPECTED_PKG_META_PATTERNS = (
    ".dist-info/",
    ".egg-info/",
    "PKG-INFO",
    "METADATA",
    "RECORD",
    "WHEEL",
)


def _list_relative_files(root: Path) -> set[str]:
    root_res = root.resolve()
    files: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in prescan.SKIP_DIRS and not (Path(dirpath) / d).is_symlink()]
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            files.add(fp.relative_to(root_res).as_posix())
    return files


def _is_expected_build_artifact(rel_path: str, git_files: set[str]) -> bool:
    low = rel_path.lower()
    if any(p.lower() in low for p in EXPECTED_PKG_META_PATTERNS):
        return True
    if low.endswith((".d.ts", ".d.mts", ".d.cts", ".map")):
        return True
    if any(low.startswith(pref) for pref in EXPECTED_BUILD_DIR_PREFIXES):
        return True
    # Compiled JS matching a TS source file in Git (e.g., foo.js <-> src/foo.ts or foo.ts)
    stem = Path(rel_path).stem
    if low.endswith((".js", ".mjs", ".cjs")):
        for gf in git_files:
            if Path(gf).stem == stem and gf.lower().endswith((".ts", ".tsx", ".mts", ".cts")):
                return True
    return False


def compare_git_and_package_dirs(
    git_dir: Path,
    pkg_dir: Path,
    *,
    git_meta: dict[str, Any] | None = None,
    pkg_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare Git source directory against unpacked npm/PyPI package directory."""
    git_scan = prescan.scan_directory(git_dir)
    pkg_scan = prescan.scan_directory(pkg_dir)

    if git_meta:
        git_scan["provenance"].update({k: v for k, v in git_meta.items() if k != "extract_stats"})
    if pkg_meta:
        pkg_scan["provenance"].update({k: v for k, v in pkg_meta.items() if k != "extract_stats"})

    behavior_delta = diff_prescan.compute_behavior_diff(git_scan, pkg_scan)

    git_files = _list_relative_files(git_dir)
    pkg_files = _list_relative_files(pkg_dir)
    pkg_only = sorted(pkg_files - git_files)

    expected_build_only = [f for f in pkg_only if _is_expected_build_artifact(f, git_files)]
    unexpected_pkg_only = [f for f in pkg_only if not _is_expected_build_artifact(f, git_files)]
    unexpected_code_files = [
        f for f in unexpected_pkg_only
        if Path(f).suffix.lower() in prescan.CODE_EXTENSIONS
    ]

    parity_floor = behavior_delta["floor_transition"]["delta_floor"]
    parity_reasons = list(behavior_delta["delta_reasons"])
    if unexpected_code_files:
        parity_floor = prescan._bump_floor(parity_floor, "WARNING")
        parity_reasons.append(
            f"Published package contains {len(unexpected_code_files)} unexpected code file(s) absent from Git source."
        )

    return {
        "schema_version": prescan.SCHEMA_VERSION,
        "git_provenance": git_scan["provenance"],
        "package_provenance": pkg_scan["provenance"],
        "parity_floor": {
            "rating": parity_floor,
            "git_floor": git_scan["deterministic_floor"]["rating"],
            "package_floor": pkg_scan["deterministic_floor"]["rating"],
            "reasons": parity_reasons,
        },
        "file_parity": {
            "git_file_count": len(git_files),
            "package_file_count": len(pkg_files),
            "expected_build_only_count": len(expected_build_only),
            "unexpected_pkg_only_files": unexpected_pkg_only[:40],
            "unexpected_code_files": unexpected_code_files[:30],
        },
        "behavioral_delta": behavior_delta["delta"],
    }


def render_parity_markdown(parity: dict[str, Any], lang: str = "en") -> str:
    zh = (lang or "en").lower().startswith("zh")
    pf = parity["parity_floor"]
    fp = parity["file_parity"]
    d = parity["behavioral_delta"]
    gp = parity["git_provenance"]
    pp = parity["package_provenance"]

    git_ref = gp.get("commit_sha") or gp.get("content_tree_sha256", "")[:12]
    pkg_name = pp.get("package_name") or Path(pp.get("source_dir", "package")).name
    pkg_ver = pp.get("version") or pp.get("content_tree_sha256", "")[:12]
    pkg_sha = pp.get("tarball_sha256") or pp.get("artifact_sha256") or ""

    lines = [
        "# Code Glass 发布包一致性审计报告（Git 源码 vs 发布产物）" if zh else "# Code Glass Release Parity Report (Git Source vs. Published Package)",
        "",
        "<!-- CODE_GLASS_DETERMINISTIC_START (DO NOT EDIT OR DELETE THIS SECTION) -->",
        "## 0. 一致性锚点与 3 秒速览 `[STATIC_HIT]`" if zh else "## 0. Parity Provenance & At-a-Glance Summary `[STATIC_HIT]`",
        f"- **Git**: `{gp.get('repo_url', gp.get('source_dir', ''))}` @ `{git_ref}` ({'下限' if zh else 'Floor'}: `{pf['git_floor']}`)",
        f"- **{'发布包' if zh else 'Package'}**: `{pkg_name}@{pkg_ver}` ({'下限' if zh else 'Floor'}: `{pf['package_floor']}`)",
    ]
    if pkg_sha:
        lines.append(f"- **{'发布包 SHA-256' if zh else 'Artifact SHA-256'}**: `{pkg_sha}`")
    lines.append(
        f"- **{'发布一致性风险下限' if zh else 'Parity Floor Rating'}**: **{prescan._rating_badge(pf['rating'])}**"
    )
    lines.extend([
        "",
        "| 差异检查维度 | 发布包独有数量 |" if zh else "| Parity Dimension | Package-Only Count |",
        "| :--- | :--- |",
        f"| **{'仅存在于发布包的外联域名' if zh else 'Package-Only Outbound Domains'}** | {len(d['added_domains'])} |",
        f"| **{'仅存在于发布包的遥测 SDK' if zh else 'Package-Only Telemetry SDKs'}** | {len(d['added_telemetry_sdks'])} |",
        f"| **{'仅存在于发布包的执行钩子' if zh else 'Package-Only Execution Hooks'}** | {len(d['added_execution_hooks'])} |",
        f"| **{'仅存在于发布包的敏感污点热点' if zh else 'Package-Only Taint Hotspots'}** | {len(d['added_taint_hotspots'])} |",
        f"| **{'发布包中缺失的关闭环境变量' if zh else 'Removed Opt-Out Env Vars'}** | {len(d['removed_opt_out_env_vars'])} |",
        f"| **{'意外多出的非编译代码文件' if zh else 'Unexpected Extra Code Files'}** | {len(fp['unexpected_code_files'])} |",
        "",
    ])

    if pf["reasons"]:
        lines.append("### 触发一致性告警的原因" if zh else "### Parity Alert Triggers")
        for r in pf["reasons"]:
            lines.append(f"- {r} `[STATIC_HIT]`")
        lines.append("")

    lines.append("## 1. 发布包独有行为与文件清单 `[STATIC_HIT]`" if zh else "## 1. Release-Only Behaviors & Unexpected Files `[STATIC_HIT]`")
    lines.append("")

    lines.append(f"### 1.1 {'仅存在于发布包的外联域名' if zh else 'Release-Only Outbound Domains'} ({len(d['added_domains'])})")
    if d["added_domains"]:
        for item in d["added_domains"]:
            locs = ", ".join(f"`{loc}`" for loc in item["sample_locations"][:3])
            lines.append(f"- `{item['domain']}` (`{item['group']}`) @ {locs} `[STATIC_HIT]`")
    else:
        lines.append("- 无。" if zh else "- None.")
    lines.append("")

    lines.append(f"### 1.2 {'仅存在于发布包的执行钩子 / 遥测 SDK' if zh else 'Release-Only Hooks & Telemetry SDKs'}")
    if d["added_execution_hooks"]:
        for h in d["added_execution_hooks"]:
            detail = h.get("command") or h.get("detail") or ""
            lines.append(f"- **[{h['severity']}]** `{h['kind']}` @ `{h['file']}:{h['line']}`: `{detail}` `[STATIC_HIT]`")
    if d["added_telemetry_sdks"]:
        for s in d["added_telemetry_sdks"]:
            lines.append(f"- SDK `{s['package']}` ({s['vendor']}) @ `{s['file']}:{s['line']}` `[STATIC_HIT]`")
    if not d["added_execution_hooks"] and not d["added_telemetry_sdks"]:
        lines.append("- 无。" if zh else "- None.")
    lines.append("")

    lines.append(f"### 1.3 {'意外多出的发布包代码文件（非标准 dist/build 编译产物）' if zh else 'Unexpected Release-Only Code Files'} ({len(fp['unexpected_code_files'])})")
    if fp["unexpected_code_files"]:
        for f in fp["unexpected_code_files"]:
            lines.append(f"- `{f}` `[STATIC_HIT]`")
    else:
        lines.append("- 无。" if zh else "- None.")
    lines.append("")

    lines.extend([
        "<!-- CODE_GLASS_DETERMINISTIC_END -->",
        "",
        "<!-- AI_ANALYSIS_START -->",
        "## 2. AI 发布一致性复核（在下方追加）" if zh else "## 2. AI Release Parity Review (Append Below)",
        "",
        (
            "_请重点审查仅存在于发布包中的文件、钩子和外联，排除正常构建编译产物，每条结论须标注 `[AI_INFERRED]`。_"
            if zh else
            "_Inspect release-only files, hooks, and outbound endpoints to separate normal build output from supply-chain tampering. Tag conclusions with `[AI_INFERRED]`._"
        ),
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare Git source code against a published npm tarball or PyPI wheel to detect release-only tampering."
    )
    parser.add_argument("--git", help="Git repository URL")
    parser.add_argument("--ref", help="Git tag/ref/SHA matching the release (default: HEAD)")
    parser.add_argument("--npm", help="Published npm package spec, e.g. pkg@1.2.3")
    parser.add_argument("--pypi", help="Published PyPI package spec, e.g. pkg==1.2.3")
    parser.add_argument("--sdist", action="store_true", help="For --pypi, prefer sdist over wheel")
    parser.add_argument("--git-dir", help="Offline mode: existing local Git source directory")
    parser.add_argument("--pkg-dir", help="Offline mode: existing local unpacked package directory")
    parser.add_argument("--lang", default="en", choices=["en", "zh"], help="Report language (en or zh)")
    parser.add_argument("--json-out", help="Write parity JSON to path")
    parser.add_argument("--report-out", help="Write parity Markdown report to path")
    args = parser.parse_args(argv)

    tmp_work: Path | None = None
    try:
        if args.git_dir and args.pkg_dir:
            git_dir = Path(args.git_dir)
            pkg_dir = Path(args.pkg_dir)
            git_meta, pkg_meta = None, None
        elif args.git and (args.npm or args.pypi):
            tmp_work = Path(tempfile.mkdtemp(prefix="code_glass_parity_"))
            git_meta = fetch_safe.fetch_git(args.git, tmp_work / "git", ref=args.ref)
            if args.npm:
                pkg_meta = fetch_safe.fetch_npm(args.npm, tmp_work / "pkg")
            else:
                pkg_meta = fetch_safe.fetch_pypi(args.pypi, tmp_work / "pkg", prefer_sdist=args.sdist)
            git_dir = Path(git_meta["source_dir"])
            pkg_dir = Path(pkg_meta["source_dir"])
        else:
            parser.error("Provide (--git-dir & --pkg-dir) OR (--git & (--npm | --pypi)).")

        parity = compare_git_and_package_dirs(git_dir, pkg_dir, git_meta=git_meta, pkg_meta=pkg_meta)

        if args.json_out:
            Path(args.json_out).write_text(json.dumps(parity, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.report_out:
            Path(args.report_out).write_text(render_parity_markdown(parity, lang=args.lang), encoding="utf-8")

        if not args.json_out and not args.report_out:
            print(json.dumps(parity, indent=2, ensure_ascii=False))
        else:
            print(json.dumps(parity["parity_floor"], indent=2, ensure_ascii=False))
        return 0
    finally:
        if tmp_work:
            shutil.rmtree(tmp_work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
