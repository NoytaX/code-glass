#!/usr/bin/env python3
"""
diff_prescan.py - Behavioral delta scanner comparing two commits, tags, or package versions.

Highlights newly introduced outbound domains, telemetry SDKs, auto-execution hooks,
sensitive data sources, taint hotspots, and removed opt-out environment variable checks.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Allow importing sibling prescan.py when run directly
sys.path.insert(0, str(Path(__file__).resolve().parent))
import prescan  # noqa: E402


def _extract_domain_map(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for group, items in scan["nutrition_label"]["outbound_domains"].items():
        for item in items:
            out[item["domain"]] = {"group": group, **item}
    return out


def _extract_sdk_set(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        f"{s['ecosystem']}:{s['package']}": s
        for s in scan["nutrition_label"]["telemetry_sdks"]
    }


def _extract_hook_keys(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for h in scan["nutrition_label"]["execution_hooks"]:
        key = f"{h['kind']}|{h.get('name', '')}|{h['file']}|{h.get('command', h.get('detail', ''))}"
        out[key] = h
    return out


def _extract_hotspot_keys(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for th in scan["nutrition_label"]["taint_hotspots"]:
        key = (
            f"{th['file']}|{','.join(th['sensitive_paths'])}|"
            f"{','.join(th['credential_env_vars'])}|{','.join(th['non_standard_domains'])}"
        )
        out[key] = th
    return out


def compute_behavior_diff(base_scan: dict[str, Any], head_scan: dict[str, Any]) -> dict[str, Any]:
    """Compare two prescan results and return newly introduced behavioral risks."""
    base_domains = _extract_domain_map(base_scan)
    head_domains = _extract_domain_map(head_scan)
    added_domains = [head_domains[d] for d in sorted(set(head_domains) - set(base_domains))]
    removed_domains = [base_domains[d] for d in sorted(set(base_domains) - set(head_domains))]

    base_sdks = _extract_sdk_set(base_scan)
    head_sdks = _extract_sdk_set(head_scan)
    added_sdks = [head_sdks[k] for k in sorted(set(head_sdks) - set(base_sdks))]
    removed_sdks = [base_sdks[k] for k in sorted(set(base_sdks) - set(head_sdks))]

    base_hooks = _extract_hook_keys(base_scan)
    head_hooks = _extract_hook_keys(head_scan)
    added_hooks = [head_hooks[k] for k in sorted(set(head_hooks) - set(base_hooks))]

    base_hotspots = _extract_hotspot_keys(base_scan)
    head_hotspots = _extract_hotspot_keys(head_scan)
    added_hotspots = [head_hotspots[k] for k in sorted(set(head_hotspots) - set(base_hotspots))]

    base_opt_outs = set(base_scan["nutrition_label"]["opt_out_env_vars_referenced"].keys())
    head_opt_outs = set(head_scan["nutrition_label"]["opt_out_env_vars_referenced"].keys())
    removed_opt_outs = sorted(base_opt_outs - head_opt_outs)
    added_opt_outs = sorted(head_opt_outs - base_opt_outs)

    base_unicode = len(base_scan["nutrition_label"]["hidden_unicode"])
    head_unicode = len(head_scan["nutrition_label"]["hidden_unicode"])
    new_unicode = head_scan["nutrition_label"]["hidden_unicode"] if head_unicode > base_unicode else []

    base_obf = len(base_scan["nutrition_label"]["obfuscation_signals"])
    head_obf = len(head_scan["nutrition_label"]["obfuscation_signals"])
    new_obf = head_scan["nutrition_label"]["obfuscation_signals"] if head_obf > base_obf else []

    base_floor = base_scan["deterministic_floor"]["rating"]
    head_floor = head_scan["deterministic_floor"]["rating"]

    delta_floor = "PASS"
    delta_reasons: list[str] = []

    if any(h["severity"] == "P0" for h in added_hooks):
        delta_floor = prescan._bump_floor(delta_floor, "HIGH_RISK")
        delta_reasons.append("New P0 execution hook introduced in head version.")
    if any(h["severity"] == "P0" for h in added_hotspots):
        delta_floor = prescan._bump_floor(delta_floor, "HIGH_RISK")
        delta_reasons.append("New P0 credential-to-network hotspot introduced in head version.")
    if any(u["severity"] == "P0" for u in new_unicode):
        delta_floor = prescan._bump_floor(delta_floor, "HIGH_RISK")
        delta_reasons.append("New P0 Bidi/Unicode Tag smuggling introduced in head version.")
    if any(o["severity"] == "P0" for o in new_obf):
        delta_floor = prescan._bump_floor(delta_floor, "HIGH_RISK")
        delta_reasons.append("New P0 obfuscated dynamic execution introduced in head version.")

    if added_sdks:
        delta_floor = prescan._bump_floor(delta_floor, "WARNING")
        delta_reasons.append(f"Added {len(added_sdks)} telemetry/analytics SDK(s).")
    if any(d["group"] == "telemetry_and_analytics" for d in added_domains):
        delta_floor = prescan._bump_floor(delta_floor, "WARNING")
        delta_reasons.append("Added new telemetry/analytics outbound domain(s).")
    if removed_opt_outs:
        delta_floor = prescan._bump_floor(delta_floor, "WARNING")
        delta_reasons.append(f"Removed opt-out env var support: {', '.join(removed_opt_outs)}.")
    if any(h["severity"] == "P1" for h in added_hooks):
        delta_floor = prescan._bump_floor(delta_floor, "WARNING")
        delta_reasons.append("Added new P1 install/build lifecycle hook.")
    if any(h["severity"] == "P1" for h in added_hotspots):
        delta_floor = prescan._bump_floor(delta_floor, "WARNING")
        delta_reasons.append("Added new P1 sensitive-source + network hotspot.")
    if any(d["group"] == "undocumented" for d in added_domains):
        delta_floor = prescan._bump_floor(delta_floor, "INFO")
        delta_reasons.append("Added new undocumented outbound domain(s).")

    return {
        "schema_version": prescan.SCHEMA_VERSION,
        "base_provenance": base_scan["provenance"],
        "head_provenance": head_scan["provenance"],
        "floor_transition": {"base": base_floor, "head": head_floor, "delta_floor": delta_floor},
        "delta_reasons": delta_reasons,
        "delta": {
            "added_domains": added_domains,
            "removed_domains": removed_domains,
            "added_telemetry_sdks": added_sdks,
            "removed_telemetry_sdks": removed_sdks,
            "added_execution_hooks": added_hooks,
            "added_taint_hotspots": added_hotspots,
            "added_opt_out_env_vars": added_opt_outs,
            "removed_opt_out_env_vars": removed_opt_outs,
            "new_hidden_unicode": new_unicode,
            "new_obfuscation_signals": new_obf,
        },
    }


def render_diff_markdown(diff: dict[str, Any], lang: str = "en") -> str:
    zh = (lang or "en").lower().startswith("zh")
    ft = diff["floor_transition"]
    d = diff["delta"]
    bp = diff["base_provenance"]
    hp = diff["head_provenance"]

    base_label = bp.get("commit_sha") or bp.get("version") or bp.get("content_tree_sha256", "")[:12]
    head_label = hp.get("commit_sha") or hp.get("version") or hp.get("content_tree_sha256", "")[:12]

    lines = [
        "# Code Glass 版本行为差异（Diff）报告" if zh else "# Code Glass Behavioral Diff Report",
        "",
        "<!-- CODE_GLASS_DETERMINISTIC_START (DO NOT EDIT OR DELETE THIS SECTION) -->",
        "## 0. 变更速览 `[STATIC_HIT]`" if zh else "## 0. Diff Summary `[STATIC_HIT]`",
        f"- **Base**: `{base_label}` ({'下限' if zh else 'Floor'}: `{ft['base']}`)",
        f"- **Head**: `{head_label}` ({'下限' if zh else 'Floor'}: `{ft['head']}`)",
        f"- **{'增量风险下限' if zh else 'Delta Floor Rating'}**: **{prescan._rating_badge(ft['delta_floor'])}**",
        "",
        "| 变更维度 | 数量 |" if zh else "| Delta Dimension | Count |",
        "| :--- | :--- |",
        f"| **{'新增外联域名' if zh else 'Newly Added Domains'}** | {len(d['added_domains'])} |",
        f"| **{'新增遥测 SDK' if zh else 'Newly Added Telemetry SDKs'}** | {len(d['added_telemetry_sdks'])} |",
        f"| **{'新增自动执行钩子' if zh else 'Newly Added Execution Hooks'}** | {len(d['added_execution_hooks'])} |",
        f"| **{'新增敏感源→网络热点' if zh else 'Newly Added Taint Hotspots'}** | {len(d['added_taint_hotspots'])} |",
        f"| **{'被移除的关闭开关' if zh else 'Removed Opt-Out Env Vars'}** | {len(d['removed_opt_out_env_vars'])} |",
        "",
    ]

    if diff["delta_reasons"]:
        lines.append("### 触发增量告警的原因" if zh else "### Delta Triggers")
        for r in diff["delta_reasons"]:
            lines.append(f"- {r} `[STATIC_HIT]`")
        lines.append("")

    lines.append("## 1. 本次版本新增的行为信号 `[STATIC_HIT]`" if zh else "## 1. Newly Introduced Behavioral Signals `[STATIC_HIT]`")
    lines.append("")

    lines.append(f"### 1.1 {'新增外联域名' if zh else 'Newly Added Outbound Domains'} ({len(d['added_domains'])})")
    if d["added_domains"]:
        for item in d["added_domains"]:
            locs = ", ".join(f"`{loc}`" for loc in item["sample_locations"][:3])
            lines.append(f"- `{item['domain']}` (`{item['group']}`) @ {locs} `[STATIC_HIT]`")
    else:
        lines.append("- 无。" if zh else "- None.")
    lines.append("")

    lines.append(f"### 1.2 {'新增遥测 SDK' if zh else 'Newly Added Telemetry SDKs'} ({len(d['added_telemetry_sdks'])})")
    if d["added_telemetry_sdks"]:
        for s in d["added_telemetry_sdks"]:
            lines.append(f"- `{s['package']}` ({s['vendor']}) @ `{s['file']}:{s['line']}` `[STATIC_HIT]`")
    else:
        lines.append("- 无。" if zh else "- None.")
    lines.append("")

    lines.append(f"### 1.3 {'新增自动执行钩子' if zh else 'Newly Added Execution Hooks'} ({len(d['added_execution_hooks'])})")
    if d["added_execution_hooks"]:
        for h in d["added_execution_hooks"]:
            detail = h.get("command") or h.get("detail") or ""
            lines.append(f"- **[{h['severity']}]** `{h['kind']}` @ `{h['file']}:{h['line']}`: `{detail}` `[STATIC_HIT]`")
    else:
        lines.append("- 无。" if zh else "- None.")
    lines.append("")

    lines.append(f"### 1.4 {'新增敏感源→网络热点' if zh else 'Newly Added Sensitive-Source + Network Hotspots'} ({len(d['added_taint_hotspots'])})")
    if d["added_taint_hotspots"]:
        for th in d["added_taint_hotspots"]:
            lines.append(
                f"- **[{th['severity']}]** `{th['file']}` (paths={th['sensitive_paths']}, "
                f"envs={th['credential_env_vars']}, non_standard_domains={th['non_standard_domains']}) `[STATIC_HIT]`"
            )
    else:
        lines.append("- 无。" if zh else "- None.")
    lines.append("")

    if d["removed_opt_out_env_vars"]:
        lines.append("### 1.5 被移除的关闭环境变量" if zh else "### 1.5 Removed Opt-Out Environment Variable Checks")
        lines.append(f"- {'已移除' if zh else 'Removed'}: {', '.join(f'`{e}`' for e in d['removed_opt_out_env_vars'])} `[STATIC_HIT]`")
        lines.append("")

    lines.extend([
        "<!-- CODE_GLASS_DETERMINISTIC_END -->",
        "",
        "<!-- AI_ANALYSIS_START -->",
        "## 2. AI 增量复核与验证（在下方追加）" if zh else "## 2. AI Diff Review & Verification (Append Below)",
        "",
        (
            "_请聚焦上方新增行为，每条结论须标注 `[AI_INFERRED]`。_"
            if zh else
            "_Focus exclusively on the newly introduced behaviors listed above. Tag every conclusion with `[AI_INFERRED]`._"
        ),
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare behavioral prescans across two commits, directories, or package versions."
    )
    parser.add_argument("--base-dir", help="Base version directory")
    parser.add_argument("--head-dir", help="Head version directory")
    parser.add_argument("--base-json", help="Precomputed base prescan JSON")
    parser.add_argument("--head-json", help="Precomputed head prescan JSON")
    parser.add_argument("--fetch-meta", help="Path to fetch_metadata.json from `fetch_safe.py git --diff-base ...`")
    parser.add_argument("--json-out", help="Write diff JSON output to path")
    parser.add_argument("--report-out", help="Write deterministic Markdown diff report to path")
    parser.add_argument("--lang", default="en", choices=["en", "zh"], help="Report language (en or zh, default: en)")
    args = parser.parse_args(argv)

    if args.fetch_meta:
        meta = json.loads(Path(args.fetch_meta).read_text(encoding="utf-8"))
        base_scan = prescan.scan_directory(Path(meta["base_dir"]))
        head_scan = prescan.scan_directory(Path(meta["head_dir"]))
        base_scan["provenance"]["commit_sha"] = meta.get("base_commit_sha")
        base_scan["provenance"]["repo_url"] = meta.get("repo_url")
        head_scan["provenance"]["commit_sha"] = meta.get("head_commit_sha")
        head_scan["provenance"]["repo_url"] = meta.get("repo_url")
    elif args.base_json and args.head_json:
        base_scan = json.loads(Path(args.base_json).read_text(encoding="utf-8"))
        head_scan = json.loads(Path(args.head_json).read_text(encoding="utf-8"))
    elif args.base_dir and args.head_dir:
        base_scan = prescan.scan_directory(Path(args.base_dir))
        head_scan = prescan.scan_directory(Path(args.head_dir))
    else:
        parser.error("Provide --fetch-meta, or (--base-dir & --head-dir), or (--base-json & --head-json).")

    diff = compute_behavior_diff(base_scan, head_scan)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(diff, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.report_out:
        Path(args.report_out).write_text(render_diff_markdown(diff, lang=args.lang), encoding="utf-8")

    if not args.json_out and not args.report_out:
        print(json.dumps(diff, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(diff["floor_transition"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
