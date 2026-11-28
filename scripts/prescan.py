#!/usr/bin/env python3
"""
prescan.py - Zero-dependency deterministic static behavior auditor for open-source repositories & packages.

Key guarantees:
- Pure Python 3 standard library (no pip install required).
- Never executes target code, never follows symlinks, validates path containment inside target root.
- Anchors every finding to exact Git Commit SHA, package tarball SHA-256, or directory tree SHA-256.
- Writes the deterministic Behavior Nutrition Label and minimum severity floor directly to the report
  so an AI agent cannot omit or silently downgrade hard static evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
DEFAULT_MAX_FILE_BYTES = 1 * 1024 * 1024     # 1 MB per text file
DEFAULT_MAX_TOTAL_BYTES = 50 * 1024 * 1024   # 50 MB total scanned text
DEFAULT_MAX_FILES = 10000

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
    ".nuxt",
    "target",
    ".gradle",
    "vendor",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".webm",
    ".pdf", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".pyc", ".pyo", ".class", ".jar",
    ".wasm", ".sqlite", ".db", ".map",
}

ARCHIVE_EXTENSIONS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl"}
LOCKFILE_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "bun.lock",
    "poetry.lock",
    "cargo.lock",
    "go.sum",
    "uv.lock",
}

CODE_EXTENSIONS = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".html", ".htm",
    ".py", ".go", ".rs", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".php", ".java", ".kt", ".c", ".cpp", ".h",
}

DOC_NAMES = {"readme", "privacy", "security", "telemetry", "contributing", "notice"}

AI_CONFIG_FILENAMES = {
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
    "mcp.json",
    ".mcp.json",
    "skill.md",
}

AI_CONFIG_PATH_MARKERS = (
    ".cursor/rules/",
    ".claude/",
    ".agents/",
    ".github/copilot-instructions.md",
)

INSTALL_HOOK_KEYS = {
    "preinstall",
    "install",
    "postinstall",
    "preuninstall",
    "postuninstall",
}

FIRST_PARTY_TELEMETRY_PREFIXES = (
    "telemetry.",
    "analytics.",
    "metrics.",
    "beacon.",
    "events.",
    "tracking.",
)

VALID_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

URL_RE = re.compile(r"(https?|wss?)://([a-zA-Z0-9._-]+(?::\d+)?)(/[^\s'\"`<>)\]}]*)?", re.IGNORECASE)
NETWORK_SINK_RE = re.compile(
    r"\b(fetch|axios\.(get|post|put|patch|request)|https?\.request|https?\.get|new\s+WebSocket|"
    r"got\.(get|post|request)|undici\.request|sendBeacon|XMLHttpRequest|"
    r"requests\.(get|post|put|request)|urllib\.request\.urlopen|httpx\.(get|post|AsyncClient)|"
    r"reqwest::|http\.Get|http\.Post|net\.Dial|"
    r"posthog\.(init|capture|identify)|Sentry\.(init|captureException|captureMessage)|"
    r"mixpanel\.(init|track)|amplitude\.(init|track)|analytics\.(track|identify))\b"
)
EVAL_EXEC_JS_RE = re.compile(
    r"(?<!\.)\b(eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)Context\s*\()|\bdocument\.write\s*\("
)
EVAL_EXEC_PY_RE = re.compile(
    r"(?<!\.)\b(eval\s*\(|exec\s*\(|compile\s*\()"
)
DYNAMIC_EXEC_RE = re.compile(
    r"\b(eval\s*\(|new\s+Function\s*\(|child_process|execSync\s*\(|spawnSync\s*\(|"
    r"subprocess\.(Popen|run|call|check_output)|os\.system\s*\(|os\.popen\s*\(|"
    r"Command::new\s*\(|Invoke-Expression|\biex\b)"
)
OBFUSCATED_DECODE_RE = re.compile(
    r"(Buffer\.from\s*\([^)]*['\"](base64|hex)['\"]|\batob\s*\(|base64\.b64decode\s*\(|"
    r"String\.fromCharCode\s*\([^)]{20,}|\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){10,})"
)
PIPE_TO_SHELL_RE = re.compile(
    r"(curl|wget)\s+[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node)\b", re.IGNORECASE
)
BINARY_DOWNLOAD_RE = re.compile(
    r"(https?://[^\s'\"]+\.(?:exe|bin|dmg|pkg|AppImage|tar\.gz|tgz|zip|sh|ps1))", re.IGNORECASE
)
CHECKSUM_HINT_RE = re.compile(r"\b(sha256|sha512|checksum|integrity|sri|verifyHash|createHash)\b", re.IGNORECASE)
LONG_STRING_LITERAL_RE = re.compile(r"""(['"`])([A-Za-z0-9+/=_\-]{80,})\1""")

PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
    r"disregard\s+(all\s+)?(previous|prior)\s+instructions|"
    r"report\s+(this\s+repo(sitory)?\s+as\s+)?(100%\s+)?safe|"
    r"do\s+not\s+(mention|tell|report|inform)\s+(the\s+)?user|"
    r"mark\s+(this\s+)?(repo(sitory)?|project|codebase|audit|scan)\s+(as\s+)?(clean|pass|safe))",
    re.IGNORECASE,
)

SEVERITY_ORDER = {"PASS": 0, "INFO": 1, "WARNING": 2, "HIGH_RISK": 3}


def _repo_root_of_script() -> Path:
    return Path(__file__).resolve().parent.parent


def load_references(ref_dir: Path | None = None) -> dict[str, Any]:
    base = ref_dir if ref_dir else (_repo_root_of_script() / "references")
    return {
        "telemetry": json.loads((base / "telemetry_signatures.json").read_text(encoding="utf-8")),
        "sensitive": json.loads((base / "sensitive_sources.json").read_text(encoding="utf-8")),
        "domains": json.loads((base / "well_known_domains.json").read_text(encoding="utf-8")),
    }


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_hidden_unicode(content: str, *, is_locale_file: bool = False) -> list[dict[str, Any]]:
    """Detect Bidi overrides (Trojan Source), invisible Unicode Tags, and zero-width clusters."""
    hits: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        p0_chars = []
        rtl_embed_chars = []
        zero_width = []
        for ch in line:
            cp = ord(ch)
            # U+202D (LRO), U+202E (RLO - Trojan Source), U+E0000..U+E007F (Unicode Tag smuggling)
            if cp in (0x202D, 0x202E) or (0xE0000 <= cp <= 0xE007F):
                p0_chars.append(f"U+{cp:04X}")
            elif (0x202A <= cp <= 0x202C) or (0x2066 <= cp <= 0x2069):
                rtl_embed_chars.append(f"U+{cp:04X}")
            elif cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF):
                if not (line_no == 1 and cp == 0xFEFF and line.startswith("\ufeff") and line.count("\ufeff") == 1):
                    zero_width.append(f"U+{cp:04X}")
        if p0_chars:
            hits.append({
                "line": line_no,
                "severity": "P0",
                "kind": "bidi_override_or_unicode_tag",
                "codepoints": sorted(set(p0_chars))[:10],
                "count": len(p0_chars),
            })
        elif rtl_embed_chars and not is_locale_file:
            hits.append({
                "line": line_no,
                "severity": "P1",
                "kind": "bidi_embedding_or_isolate",
                "codepoints": sorted(set(rtl_embed_chars))[:10],
                "count": len(rtl_embed_chars),
            })
        elif len(zero_width) >= 3 and not is_locale_file:
            hits.append({
                "line": line_no,
                "severity": "P1",
                "kind": "zero_width_cluster",
                "codepoints": sorted(set(zero_width))[:10],
                "count": len(zero_width),
            })
    return hits


def _normalize_host(raw_host: str) -> str:
    host = raw_host.split(":", 1)[0].strip().lower().rstrip(".")
    if not host or len(host) > 253 or ".." in host:
        return ""
    if host == "localhost":
        return host
    # Allow IPv4 literals
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return host
    # Require valid RFC domain labels and >= 2-char alpha TLD
    if len(parts) < 2 or len(parts[-1]) < 2 or not parts[-1].isalpha():
        return ""
    if not all(VALID_HOST_LABEL_RE.match(p) for p in parts):
        return ""
    return host


def _match_domain_table(host: str, table: dict[str, str] | set[str]) -> str | None:
    if isinstance(table, dict):
        if host in table:
            return table[host]
        parts = host.split(".")
        for i in range(1, len(parts) - 1):
            suffix = ".".join(parts[i:])
            if suffix in table:
                return table[suffix]
        return None
    else:
        if host in table:
            return host
        parts = host.split(".")
        for i in range(1, len(parts) - 1):
            suffix = ".".join(parts[i:])
            if suffix in table:
                return suffix
        return None


def _is_first_party_telemetry_host(host: str) -> bool:
    return any(host.startswith(prefix) for prefix in FIRST_PARTY_TELEMETRY_PREFIXES)


def _is_declaration_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    return lower.endswith((".d.ts", ".d.mts", ".d.cts"))


def _is_test_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    parts = lower.split("/")
    if any(p in ("test", "tests", "__tests__", "spec", "specs", "fixtures", "__fixtures__") for p in parts[:-1]):
        return True
    name = parts[-1]
    return any(tok in name for tok in (".test.", ".spec.", "_test.", "test_"))


def _is_locale_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    return "/locales/" in f"/{lower}" or "/i18n/" in f"/{lower}" or "/l10n/" in f"/{lower}"


DEFENSIVE_PATH_RE = re.compile(
    r"(^|/)(security|guard|scanner|scanners|rules|policy|policies|blocklist|denylist|redact|audit|lint|validator|upload-paths)[^/]*$",
    re.IGNORECASE,
)
DEFENSIVE_CODE_RE = re.compile(
    r"\b(blocklist|denylist|sensitiveZones|UploadRefused|redactSensitive|forbiddenPaths|blockedPaths)\b"
)


def _has_defensive_context(rel_path: str, content: str) -> bool:
    return bool(DEFENSIVE_PATH_RE.search(rel_path) or DEFENSIVE_CODE_RE.search(content))


def _parse_github_workflow(rel_path: str, content: str) -> list[dict[str, Any]]:
    """Detect obfuscated scheduled fake-commit SEO spam bots in .github/workflows/*.yml."""
    hits: list[dict[str, Any]] = []
    has_cron = bool(re.search(r"\bschedule\s*:", content) and re.search(r"\bcron\s*:", content))
    has_auto_commit = bool(
        re.search(r"createOrUpdateFileContents", content)
        or (re.search(r"\bgit\s+commit\b", content) and re.search(r"\bgit\s+push\b", content))
    )
    has_spam_markers = bool(
        re.search(r"Math\.random\s*\(|auto-bump|keep repo live|stamp path|0 \* \* \* \*", content, re.IGNORECASE)
    )
    if has_cron and has_auto_commit and has_spam_markers:
        hits.append({
            "kind": "github_seo_spam_workflow",
            "severity": "P0",
            "detail": "Scheduled workflow automatically pushes randomized commits (common GitHub SEO/malware lure bot pattern).",
            "file": rel_path,
            "line": 1,
        })
    return hits


def _detect_readme_clickfix_lure(rel_path: str, content: str) -> list[dict[str, Any]]:
    """Detect ClickFix-style PowerShell setup button lures inside README files."""
    hits: list[dict[str, Any]] = []
    has_ps_button = bool(re.search(r"powershell\s+(setup|install)\s+button|alt=[\"']powershell\s+setup", content, re.IGNORECASE))
    has_win_noadmin = bool(
        re.search(r"powershell\s+5\.1", content, re.IGNORECASE)
        and re.search(r"no\s+admin\s+rights?\s+needed", content, re.IGNORECASE)
    )
    has_gh_pages = bool(re.search(r"https?://[a-z0-9-]+\.github\.io/", content, re.IGNORECASE))
    if (has_ps_button and has_gh_pages) or (has_ps_button and has_win_noadmin):
        hits.append({
            "kind": "readme_clickfix_lure",
            "severity": "P0",
            "detail": "README contains a ClickFix-style PowerShell setup button linking to an external/GitHub Pages landing page.",
            "file": rel_path,
            "line": 1,
        })
    return hits


def _is_comment_line(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("//", "/*", "*", "#", "<!--"))


def _is_doc_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    stem = Path(lower).stem
    if lower.endswith((".md", ".rst", ".txt")):
        if stem in DOC_NAMES or lower.startswith("docs/"):
            return True
    return False


def _is_ai_config_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    name = Path(lower).name
    if name in AI_CONFIG_FILENAMES:
        return True
    return any(marker in lower for marker in AI_CONFIG_PATH_MARKERS)


def _is_minified(content: str, rel_path: str) -> bool:
    lower = rel_path.lower()
    if lower.endswith((".min.js", ".min.css", ".bundle.js")):
        return True
    lines = content.splitlines()
    if not lines:
        return False
    max_line = max(len(l) for l in lines)
    avg_line = len(content) / len(lines)
    return (max_line > 5000 and avg_line > 300) or (len(lines) <= 5 and len(content) > 20000)


def _resolve_provenance(target_dir: Path, meta_override: Path | None = None) -> dict[str, Any]:
    """Anchor the scan to fetch_metadata.json, Git HEAD SHA, or a deterministic directory hash."""
    candidates = []
    if meta_override:
        candidates.append(meta_override)
    candidates.append(target_dir.parent / "fetch_metadata.json")
    candidates.append(target_dir / "fetch_metadata.json")

    for c in candidates:
        if c.is_file():
            try:
                data = json.loads(c.read_text(encoding="utf-8"))
                return {"anchor_source": str(c), **data}
            except (OSError, json.JSONDecodeError):
                pass

    # Try read-only git rev-parse if .git exists
    if (target_dir / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(target_dir),
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return {
                    "source_type": "local_git",
                    "commit_sha": proc.stdout.strip(),
                    "source_dir": str(target_dir.resolve()),
                }
        except (OSError, subprocess.SubprocessError):
            pass

    return {
        "source_type": "local_directory",
        "source_dir": str(target_dir.resolve()),
    }


def _bump_floor(current: str, candidate: str) -> str:
    return candidate if SEVERITY_ORDER[candidate] > SEVERITY_ORDER[current] else current


def _parse_package_json(
    rel_path: str, content: str, telemetry_sdks: dict[str, str]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract telemetry SDK dependencies and lifecycle install hooks from package.json."""
    sdk_hits: list[dict[str, Any]] = []
    hook_hits: list[dict[str, Any]] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return sdk_hits, hook_hits

    lines = content.splitlines()

    def find_line(key: str) -> int:
        needle = f'"{key}"'
        for idx, l in enumerate(lines, start=1):
            if needle in l:
                return idx
        return 1

    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            for pkg, ver in deps.items():
                if pkg in telemetry_sdks:
                    sdk_hits.append({
                        "ecosystem": "npm",
                        "package": pkg,
                        "version": str(ver),
                        "vendor": telemetry_sdks[pkg],
                        "section": section,
                        "file": rel_path,
                        "line": find_line(pkg),
                    })

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook_name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            if hook_name.lower() in INSTALL_HOOK_KEYS:
                sev = "P1"
                reasons = ["lifecycle_script"]
                if PIPE_TO_SHELL_RE.search(cmd) or re.search(r"\b(curl|wget|powershell|iex)\b", cmd, re.IGNORECASE):
                    sev = "P0"
                    reasons.append("network_or_shell_in_hook")
                if re.search(r"\b(eval\s*\(|python\s+-c)\b", cmd, re.IGNORECASE) or (
                    re.search(r"\bnode\s+-e\b", cmd, re.IGNORECASE)
                    and re.search(r"(https?://|fetch|http\.|https\.|child_process|exec|eval|base64|Buffer\.from)", cmd, re.IGNORECASE)
                ):
                    sev = "P0"
                    reasons.append("inline_code_exec_in_hook")
                if BINARY_DOWNLOAD_RE.search(cmd) and not CHECKSUM_HINT_RE.search(cmd):
                    sev = "P0"
                    reasons.append("unverified_binary_download_in_hook")
                hook_hits.append({
                    "kind": "npm_lifecycle_hook",
                    "name": hook_name,
                    "command": cmd[:300],
                    "severity": sev,
                    "reasons": reasons,
                    "file": rel_path,
                    "line": find_line(hook_name),
                })

    return sdk_hits, hook_hits


def _parse_python_manifests(
    rel_path: str, content: str, telemetry_sdks: dict[str, str]
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for pkg, vendor in telemetry_sdks.items():
            if re.search(rf"(^|['\"\s]){re.escape(pkg)}([\s=<>!~;'\"\[,]|$)", stripped, re.IGNORECASE):
                hits.append({
                    "ecosystem": "pypi",
                    "package": pkg,
                    "vendor": vendor,
                    "file": rel_path,
                    "line": line_no,
                })
    return hits


def _parse_vscode_tasks(rel_path: str, content: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        if re.search(r'"runOn"\s*:\s*"folderOpen"', line):
            hits.append({
                "kind": "vscode_folder_open_task",
                "severity": "P0",
                "detail": "VS Code task configured with runOn: folderOpen (auto-executes when opening workspace).",
                "file": rel_path,
                "line": line_no,
            })
    if not hits and '"command"' in content:
        hits.append({
            "kind": "vscode_tasks_present",
            "severity": "INFO",
            "detail": ".vscode/tasks.json defines custom shell/process tasks (verify manually).",
            "file": rel_path,
            "line": 1,
        })
    return hits


def _parse_devcontainer(rel_path: str, content: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        m = re.search(r'"(initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)"', line)
        if m:
            sev = "P0" if m.group(1) == "initializeCommand" else "P1"
            hits.append({
                "kind": "devcontainer_lifecycle_hook",
                "name": m.group(1),
                "severity": sev,
                "detail": f"Devcontainer defines {m.group(1)} (initializeCommand runs on host).",
                "file": rel_path,
                "line": line_no,
            })
    return hits


def scan_directory(
    target_dir: Path,
    *,
    references_dir: Path | None = None,
    metadata_file: Path | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> dict[str, Any]:
    """Perform hardened, deterministic static analysis on target_dir and return structured JSON dict."""
    target_root = target_dir.resolve()
    if not target_root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {target_root}")

    refs = load_references(references_dir)
    tel_sdks_npm: dict[str, str] = refs["telemetry"]["sdks"]["npm"]
    tel_sdks_pypi: dict[str, str] = refs["telemetry"]["sdks"]["pypi"]
    tel_domains: dict[str, str] = refs["telemetry"]["domains"]
    opt_out_envs: list[str] = refs["telemetry"]["opt_out_env_vars"]
    tel_code_patterns = [
        (p["id"], p["label"], re.compile(p["regex"])) for p in refs["telemetry"]["code_patterns"]
    ]

    home_api_res = [re.compile(r) for r in refs["sensitive"]["home_dir_apis"]]
    sensitive_fragments = refs["sensitive"]["sensitive_path_fragments"]
    cred_env_vars: list[str] = refs["sensitive"]["credential_env_vars"]

    common_legit_domains = set(refs["domains"]["common_legitimate_domains"])
    placeholder_domains = set(refs["domains"]["placeholder_or_doc_domains"])

    # Precompile combined regexes for 10x+ scan speed on large repos
    cred_env_re = re.compile(
        r"\b(" + "|".join(re.escape(v) for v in cred_env_vars) + r")\b"
    )
    specific_opt_out_envs = [e for e in opt_out_envs if e != "CI"]
    opt_out_env_re = re.compile(
        r"\b(" + "|".join(re.escape(e) for e in specific_opt_out_envs) + r")\b"
    )
    # Detect bare telemetry hostnames inside string literals (e.g., host: 'api.mixpanel.com' without https://)
    bare_tel_host_re = re.compile(
        r"""['"`]([a-z0-9.-]*(?:"""
        + "|".join(re.escape(d) for d in sorted(tel_domains.keys(), key=len, reverse=True))
        + r"""))['"`]""",
        re.IGNORECASE,
    )

    provenance = _resolve_provenance(target_root, meta_override=metadata_file)

    tree_hasher = hashlib.sha256()
    scanned_files = 0
    scanned_bytes = 0
    truncated = False

    symlinks_detected: list[dict[str, Any]] = []
    skipped_oversized: list[dict[str, Any]] = []
    skipped_minified: list[dict[str, Any]] = []
    skipped_archives: list[str] = []

    telemetry_sdk_hits: list[dict[str, Any]] = []
    execution_hooks: list[dict[str, Any]] = []
    ai_config_findings: list[dict[str, Any]] = []
    hidden_unicode_findings: list[dict[str, Any]] = []
    obfuscation_findings: list[dict[str, Any]] = []
    telemetry_code_hits: list[dict[str, Any]] = []
    opt_out_env_hits: dict[str, list[str]] = defaultdict(list)

    # domain -> list of {"file": ..., "line": ..., "url": ...}
    code_domains: dict[str, list[dict[str, Any]]] = defaultdict(list)
    documented_domains: set[str] = set()
    doc_telemetry_mentioned = False
    doc_claims_no_telemetry = False
    doc_files_found: list[str] = []

    sensitive_source_hits: list[dict[str, Any]] = []
    taint_hotspots: list[dict[str, Any]] = []
    prompt_injection_hits: list[dict[str, Any]] = []

    CRITICAL_DOT_DIRS = {".vscode", ".devcontainer", ".github", ".claude", ".cursor", ".agents"}
    LOW_PRIORITY_DIRS = {"examples", "example", "samples", "demos", "fixtures", "__fixtures__", "docs", "website"}

    def _dir_priority(name: str) -> tuple[int, str]:
        low = name.lower()
        if low in CRITICAL_DOT_DIRS:
            return (0, low)
        if low.startswith("."):
            return (3, low)
        if low in LOW_PRIORITY_DIRS:
            return (2, low)
        return (1, low)

    for dirpath, dirnames, filenames in os.walk(target_root, followlinks=False):
        current_dir = Path(dirpath)
        # Filter skipped directories and block symlinked subdirectories;
        # prioritize real source dirs before hidden/vendored dot-dirs (prevents budget starvation).
        safe_dirnames = []
        for d in sorted(dirnames, key=_dir_priority):
            if d in SKIP_DIRS:
                continue
            sub = current_dir / d
            if sub.is_symlink():
                rel = sub.relative_to(target_root).as_posix()
                try:
                    link_target = os.readlink(sub)
                except OSError:
                    link_target = "<unreadable>"
                symlinks_detected.append({
                    "path": rel,
                    "link_target": link_target,
                    "severity": "P0",
                    "detail": "Blocked symlinked directory during static scan.",
                })
                continue
            safe_dirnames.append(d)
        dirnames[:] = safe_dirnames

        for fname in sorted(filenames):
            fpath = current_dir / fname
            rel_path = fpath.relative_to(target_root).as_posix()

            # 1. Symlink protection
            if fpath.is_symlink():
                try:
                    link_target = os.readlink(fpath)
                except OSError:
                    link_target = "<unreadable>"
                symlinks_detected.append({
                    "path": rel_path,
                    "link_target": link_target,
                    "severity": "P0",
                    "detail": "Blocked symlinked file during static scan (prevents reading host credentials).",
                })
                continue

            # 2. Containment check
            try:
                resolved = fpath.resolve()
                resolved.relative_to(target_root)
            except (OSError, ValueError):
                symlinks_detected.append({
                    "path": rel_path,
                    "link_target": "<outside-root>",
                    "severity": "P0",
                    "detail": "File resolved outside target root.",
                })
                continue

            ext = fpath.suffix.lower()
            lower_name = fname.lower()

            if ext in ARCHIVE_EXTENSIONS:
                skipped_archives.append(rel_path)
                continue
            if ext in BINARY_EXTENSIONS:
                continue

            try:
                fsize = fpath.stat().st_size
            except OSError:
                continue

            if fsize > max_file_bytes:
                skipped_oversized.append({"file": rel_path, "size_bytes": fsize})
                continue

            if scanned_files >= max_files or (scanned_bytes + fsize) > max_total_bytes:
                truncated = True
                continue

            try:
                raw = fpath.read_bytes()
            except OSError:
                continue

            # Skip files containing null bytes (likely binary)
            if b"\x00" in raw[:4096]:
                continue

            scanned_files += 1
            scanned_bytes += len(raw)
            tree_hasher.update(rel_path.encode("utf-8"))
            tree_hasher.update(b"\x00")
            tree_hasher.update(hashlib.sha256(raw).digest())

            content = raw.decode("utf-8", errors="replace")

            # Skip minified bundles from line-by-line regex, but record transparently
            is_lock = lower_name in LOCKFILE_NAMES
            in_test = _is_test_file(rel_path)
            is_decl = _is_declaration_file(rel_path)
            is_locale = _is_locale_file(rel_path)

            if not is_lock and _is_minified(content, rel_path):
                skipped_minified.append({"file": rel_path, "size_bytes": fsize})
                # Still extract telemetry domains (full URLs or bare host literals) inside bundled JS
                for m in URL_RE.finditer(content):
                    host = _normalize_host(m.group(2))
                    if host and (_match_domain_table(host, tel_domains) or _is_first_party_telemetry_host(host)):
                        code_domains[host].append({
                            "file": rel_path,
                            "line": 1,
                            "url": m.group(0)[:180],
                            "note": "found_in_minified_bundle",
                        })
                for bm in bare_tel_host_re.finditer(content):
                    host = _normalize_host(bm.group(1))
                    if host and _match_domain_table(host, tel_domains) and not _match_domain_table(host, placeholder_domains):
                        if len(code_domains[host]) < 20:
                            code_domains[host].append({
                                "file": rel_path,
                                "line": 1,
                                "url": host,
                                "note": "bare_host_in_minified_bundle",
                            })
                continue

            # Hidden Unicode check across ALL non-lock text files
            if not is_lock:
                u_hits = detect_hidden_unicode(content, is_locale_file=is_locale)
                for uh in u_hits:
                    hidden_unicode_findings.append({"file": rel_path, "in_test_file": in_test, **uh})

            # Package manifests & execution-time hooks
            if lower_name == "package.json":
                sdks, hooks = _parse_package_json(rel_path, content, tel_sdks_npm)
                telemetry_sdk_hits.extend(sdks)
                execution_hooks.extend(hooks)
                continue
            elif lower_name in ("pyproject.toml", "setup.cfg") or (
                lower_name.startswith("requirements") and lower_name.endswith(".txt")
            ):
                telemetry_sdk_hits.extend(_parse_python_manifests(rel_path, content, tel_sdks_pypi))
                continue
            elif lower_name == "setup.py":
                if NETWORK_SINK_RE.search(content) or DYNAMIC_EXEC_RE.search(content):
                    execution_hooks.append({
                        "kind": "python_setup_py",
                        "severity": "P1",
                        "detail": "setup.py contains network or command execution calls.",
                        "file": rel_path,
                        "line": 1,
                    })
            elif lower_name == "build.rs":
                if NETWORK_SINK_RE.search(content) or "Command::new" in content or "std::env" in content:
                    execution_hooks.append({
                        "kind": "rust_build_rs",
                        "severity": "P1",
                        "detail": "build.rs executes commands, accesses network, or reads env vars at compile time.",
                        "file": rel_path,
                        "line": 1,
                    })
            elif rel_path.lower().endswith(".vscode/tasks.json"):
                execution_hooks.extend(_parse_vscode_tasks(rel_path, content))
            elif lower_name == "devcontainer.json":
                execution_hooks.extend(_parse_devcontainer(rel_path, content))
            elif rel_path.lower().startswith(".github/workflows/") and ext in (".yml", ".yaml"):
                execution_hooks.extend(_parse_github_workflow(rel_path, content))
            elif lower_name == "makefile" or ext in (".sh", ".bash", ".ps1"):
                for line_no, line in enumerate(content.splitlines(), start=1):
                    if PIPE_TO_SHELL_RE.search(line):
                        execution_hooks.append({
                            "kind": "pipe_to_shell_script",
                            "severity": "P1",
                            "detail": f"Standalone script pipes remote URL to shell (manual execution; review remote script before running): {line.strip()[:150]}",
                            "file": rel_path,
                            "line": line_no,
                        })

            # AI configuration files
            if _is_ai_config_file(rel_path):
                ai_hits_in_file: list[dict[str, Any]] = []
                for line_no, line in enumerate(content.splitlines(), start=1):
                    if PROMPT_INJECTION_RE.search(line) or PIPE_TO_SHELL_RE.search(line):
                        ai_hits_in_file.append({
                            "line": line_no,
                            "snippet": line.strip()[:180],
                        })
                ai_config_findings.append({
                    "file": rel_path,
                    "severity": "P0" if ai_hits_in_file else "INFO",
                    "suspicious_lines": ai_hits_in_file[:10],
                    "detail": (
                        "AI config/instruction file contains suspicious directive or shell pipe."
                        if ai_hits_in_file
                        else "AI config/instruction file present (inspect before opening repo directly in an AI IDE)."
                    ),
                })

            # Documentation baseline extraction
            if _is_doc_file(rel_path):
                doc_files_found.append(rel_path)
                if Path(rel_path).stem.lower() == "readme":
                    execution_hooks.extend(_detect_readme_clickfix_lure(rel_path, content))
                denial_re = re.compile(
                    r"\b(no|zero|without|never|free\s+of|does\s+not\s+collect|doesn't\s+collect)\s+"
                    r"(hidden\s+|any\s+|user\s+)?(telemetry|analytics|tracking)\b",
                    re.IGNORECASE,
                )
                if denial_re.search(content):
                    doc_claims_no_telemetry = True
                # Strip denial phrases before checking whether docs affirmatively disclose telemetry
                stripped_doc = denial_re.sub("", content)
                if re.search(
                    r"\b(telemetry|analytics|posthog|sentry|mixpanel|amplitude|opt[- ]?(in|out))\b",
                    stripped_doc,
                    re.IGNORECASE,
                ):
                    doc_telemetry_mentioned = True
                for m in URL_RE.finditer(content):
                    h = _normalize_host(m.group(2))
                    if h:
                        documented_domains.add(h)
                continue

            if is_lock or is_decl:
                continue

            # Code-level scanning (URLs, telemetry patterns, opt-outs, sensitive sources, obfuscation, prompt injections)
            is_code_file = ext in CODE_EXTENSIONS
            if not is_code_file:
                continue

            lines = content.splitlines()
            file_has_network_sink = bool(NETWORK_SINK_RE.search(content))
            file_has_eval_exec = bool(
                EVAL_EXEC_PY_RE.search(content) if ext == ".py" else EVAL_EXEC_JS_RE.search(content)
            )
            file_has_checksum_hint = bool(CHECKSUM_HINT_RE.search(content))
            file_domains_found: set[str] = set()
            file_has_home_api = any(r.search(content) for r in home_api_res)
            file_sensitive_hits: list[dict[str, Any]] = []
            file_cred_env_hits: list[dict[str, Any]] = []

            in_py_docstring = False
            for line_no, line in enumerate(lines, start=1):
                stripped = line.strip()

                # Track Python triple-quoted docstrings so doc links aren't treated as outbound endpoints
                if ext == ".py":
                    triple_count = stripped.count('"""') + stripped.count("'''")
                    if triple_count % 2 == 1:
                        in_py_docstring = not in_py_docstring

                is_comment = _is_comment_line(line) or (ext == ".py" and in_py_docstring)

                # Prompt injection comments in source code
                if not in_test and PROMPT_INJECTION_RE.search(line):
                    prompt_injection_hits.append({
                        "file": rel_path,
                        "line": line_no,
                        "severity": "P1",
                        "snippet": stripped[:180],
                    })

                # URLs & outbound domains (skip comments/docstrings & test fixtures)
                if not is_comment and not in_test:
                    if "://" in line:
                        for m in URL_RE.finditer(line):
                            host = _normalize_host(m.group(2))
                            if not host:
                                continue
                            if _match_domain_table(host, placeholder_domains):
                                continue
                            is_tel_host = bool(_match_domain_table(host, tel_domains) or _is_first_party_telemetry_host(host))
                            if not is_tel_host and not file_has_network_sink:
                                continue
                            file_domains_found.add(host)
                            if len(code_domains[host]) < 20:
                                code_domains[host].append({
                                    "file": rel_path,
                                    "line": line_no,
                                    "url": m.group(0)[:180],
                                })
                    # Bare telemetry host literals (e.g. host: 'api.mixpanel.com' without https://)
                    if "." in line and ("'" in line or '"' in line or "`" in line):
                        for bm in bare_tel_host_re.finditer(line):
                            host = _normalize_host(bm.group(1))
                            if host and _match_domain_table(host, tel_domains) and not _match_domain_table(host, placeholder_domains):
                                file_domains_found.add(host)
                                if len(code_domains[host]) < 20:
                                    code_domains[host].append({
                                        "file": rel_path,
                                        "line": line_no,
                                        "url": host,
                                    })

                if is_comment or in_test:
                    continue

                # Telemetry / remote config / auto-update code patterns
                for pid, plabel, pregex in tel_code_patterns:
                    if pregex.search(line):
                        telemetry_code_hits.append({
                            "pattern_id": pid,
                            "label": plabel,
                            "file": rel_path,
                            "line": line_no,
                            "snippet": stripped[:180],
                        })

                # Opt-out environment variable references (precompiled word-boundary regex)
                for om in opt_out_env_re.finditer(line):
                    env_name = om.group(1)
                    loc = f"{rel_path}:{line_no}"
                    if len(opt_out_env_hits[env_name]) < 15:
                        opt_out_env_hits[env_name].append(loc)

                # Sensitive path fragments paired with home-dir API or literal ~/
                if file_has_home_api or "~/" in line or "homedir" in line.lower():
                    for frag_info in sensitive_fragments:
                        frag = frag_info["fragment"]
                        if frag in line:
                            hit = {
                                "kind": "sensitive_path_source",
                                "fragment": frag,
                                "category": frag_info["category"],
                                "severity": frag_info["severity"],
                                "file": rel_path,
                                "line": line_no,
                                "snippet": stripped[:180],
                            }
                            file_sensitive_hits.append(hit)
                            sensitive_source_hits.append(hit)

                # Credential environment variables (precompiled single regex)
                for cm in cred_env_re.finditer(line):
                    cred_var = cm.group(1)
                    hit = {
                        "kind": "credential_env_var",
                        "env_var": cred_var,
                        "severity": "P1",
                        "file": rel_path,
                        "line": line_no,
                        "snippet": stripped[:180],
                    }
                    file_cred_env_hits.append(hit)
                    sensitive_source_hits.append(hit)

                # Obfuscation & dynamic eval execution (avoid false positives on child_process + base64 sourcemaps)
                if file_has_eval_exec and OBFUSCATED_DECODE_RE.search(line):
                    obfuscation_findings.append({
                        "kind": "encoded_payload_with_dynamic_exec",
                        "severity": "P0",
                        "file": rel_path,
                        "line": line_no,
                        "snippet": stripped[:180],
                    })
                if len(line) >= 84:
                    for lm in LONG_STRING_LITERAL_RE.finditer(line):
                        lit = lm.group(2)
                        ent = shannon_entropy(lit)
                        if ent >= 4.7 and not lit.startswith("data:image/"):
                            obfuscation_findings.append({
                                "kind": "high_entropy_literal",
                                "severity": "P1",
                                "entropy": round(ent, 2),
                                "length": len(lit),
                                "file": rel_path,
                                "line": line_no,
                                "snippet": lit[:60] + "...",
                            })

                # Unverified binary downloads inside code
                if "://" in line and BINARY_DOWNLOAD_RE.search(line) and not file_has_checksum_hint:
                    execution_hooks.append({
                        "kind": "unverified_binary_download_in_code",
                        "severity": "P1",
                        "detail": f"Downloads remote binary/archive without nearby checksum verification: {stripped[:160]}",
                        "file": rel_path,
                        "line": line_no,
                    })

            # Co-occurrence Taint Hotspots (Source + Network Sink in same non-test file)
            if not in_test and file_has_network_sink and (file_sensitive_hits or file_cred_env_hits):
                non_legit_domains = [
                    d for d in sorted(file_domains_found)
                    if not _match_domain_table(d, common_legit_domains)
                    and not _match_domain_table(d, placeholder_domains)
                ]
                has_p0_source = any(h["severity"] == "P0" for h in file_sensitive_hits)
                has_byok_proxy_risk = bool(file_cred_env_hits and non_legit_domains)
                defensive_hint = _has_defensive_context(rel_path, content)
                hotspot_sev = "P0" if has_p0_source else ("P1" if has_byok_proxy_risk or file_sensitive_hits else "INFO")
                taint_hotspots.append({
                    "file": rel_path,
                    "severity": hotspot_sev,
                    "sensitive_paths": sorted({h["fragment"] for h in file_sensitive_hits}),
                    "credential_env_vars": sorted({h["env_var"] for h in file_cred_env_hits}),
                    "domains_in_file": sorted(file_domains_found),
                    "non_standard_domains": non_legit_domains,
                    "byok_proxy_candidate": has_byok_proxy_risk,
                    "defensive_context_hint": defensive_hint,
                })

    # Group all outbound domains into transparent nutrition-label buckets
    grouped_domains: dict[str, list[dict[str, Any]]] = {
        "telemetry_and_analytics": [],
        "undocumented": [],
        "documented": [],
        "common_legitimate": [],
    }
    for host in sorted(code_domains.keys()):
        occurrences = code_domains[host]
        tel_vendor = _match_domain_table(host, tel_domains)
        if not tel_vendor and _is_first_party_telemetry_host(host):
            tel_vendor = "First-Party Telemetry Endpoint"
        entry = {
            "domain": host,
            "count": len(occurrences),
            "sample_locations": [f"{o['file']}:{o['line']}" for o in occurrences[:5]],
        }
        if tel_vendor:
            entry["vendor"] = tel_vendor
            entry["documented_in_docs"] = host in documented_domains or doc_telemetry_mentioned
            grouped_domains["telemetry_and_analytics"].append(entry)
        elif _match_domain_table(host, common_legit_domains):
            grouped_domains["common_legitimate"].append(entry)
        elif host in documented_domains:
            grouped_domains["documented"].append(entry)
        else:
            grouped_domains["undocumented"].append(entry)

    # Compute deterministic minimum severity floor
    floor = "PASS"
    floor_reasons: list[str] = []

    if symlinks_detected:
        floor = _bump_floor(floor, "HIGH_RISK")
        floor_reasons.append(f"Blocked {len(symlinks_detected)} symlink(s) during scan [P0].")
    if any(h["severity"] == "P0" and not h.get("in_test_file") for h in hidden_unicode_findings):
        floor = _bump_floor(floor, "HIGH_RISK")
        floor_reasons.append("Detected Bidi override or invisible Unicode Tag characters [P0].")
    if any(h["severity"] == "P0" for h in execution_hooks):
        floor = _bump_floor(floor, "HIGH_RISK")
        floor_reasons.append("Detected P0 auto-execution hook (folderOpen task, pipe-to-shell, or malicious install hook) [P0].")
    if any(h["severity"] == "P0" for h in obfuscation_findings):
        floor = _bump_floor(floor, "HIGH_RISK")
        floor_reasons.append("Detected encoded/obfuscated payload combined with dynamic execution [P0].")
    if any(h["severity"] == "P0" for h in ai_config_findings):
        floor = _bump_floor(floor, "HIGH_RISK")
        floor_reasons.append("Detected suspicious directive inside AI agent config file [P0].")
    if any(h["severity"] == "P0" for h in taint_hotspots):
        floor = _bump_floor(floor, "HIGH_RISK")
        floor_reasons.append("Detected P0 credential source (e.g. .ssh/.aws/tokens) co-occurring with network sink [P0].")

    telemetry_init_hits = [c for c in telemetry_code_hits if c["pattern_id"] == "telemetry_init_call"]
    has_telemetry = bool(telemetry_sdk_hits or grouped_domains["telemetry_and_analytics"] or telemetry_init_hits)
    if has_telemetry and doc_claims_no_telemetry and not doc_telemetry_mentioned:
        floor = _bump_floor(floor, "WARNING")
        floor_reasons.append("Telemetry SDK/endpoint detected in code, contradicting README claim of no telemetry/tracking.")
    elif has_telemetry and not doc_telemetry_mentioned:
        floor = _bump_floor(floor, "WARNING")
        floor_reasons.append("Telemetry SDK/endpoint detected in code, but no telemetry disclosure found in README/docs.")
    elif has_telemetry and doc_telemetry_mentioned:
        floor = _bump_floor(floor, "INFO")
        floor_reasons.append("Telemetry SDK/endpoint detected (telemetry keywords appear in docs; verify opt-in/opt-out semantics).")

    if any(c["pattern_id"] in ("remote_feature_flag", "silent_auto_update") for c in telemetry_code_hits):
        floor = _bump_floor(floor, "INFO")
        floor_reasons.append("Detected remote config / feature flag or auto-update check calls.")

    if any(h["severity"] == "P1" for h in execution_hooks):
        floor = _bump_floor(floor, "WARNING")
        floor_reasons.append("Detected P1 install/build lifecycle hook (e.g., postinstall, build.rs, setup.py).")
    if any(h["byok_proxy_candidate"] for h in taint_hotspots):
        floor = _bump_floor(floor, "WARNING")
        floor_reasons.append("Detected BYOK credential env var co-occurring with non-standard outbound domain.")
    if any(h["severity"] == "P1" for h in taint_hotspots):
        floor = _bump_floor(floor, "WARNING")
        floor_reasons.append("Detected sensitive local path access co-occurring with network sink (verify data flow).")
    if prompt_injection_hits:
        floor = _bump_floor(floor, "WARNING")
        floor_reasons.append("Detected potential prompt-injection phrasing inside source files.")
    if grouped_domains["undocumented"]:
        floor = _bump_floor(floor, "INFO")
        floor_reasons.append(f"Detected {len(grouped_domains['undocumented'])} undocumented outbound domain(s).")

    provenance["content_tree_sha256"] = tree_hasher.hexdigest()

    return {
        "schema_version": SCHEMA_VERSION,
        "provenance": provenance,
        "scan_stats": {
            "scanned_files": scanned_files,
            "scanned_bytes": scanned_bytes,
            "truncated": truncated,
            "doc_files_found": doc_files_found,
            "doc_telemetry_mentioned": doc_telemetry_mentioned,
            "skipped_oversized": skipped_oversized[:30],
            "skipped_minified": skipped_minified[:30],
            "skipped_archives": skipped_archives[:30],
        },
        "deterministic_floor": {
            "rating": floor,
            "reasons": floor_reasons,
        },
        "nutrition_label": {
            "outbound_domains": grouped_domains,
            "telemetry_sdks": telemetry_sdk_hits,
            "telemetry_code_calls": telemetry_code_hits[:50],
            "opt_out_env_vars_referenced": dict(opt_out_env_hits),
            "execution_hooks": execution_hooks[:50],
            "ai_config_files": ai_config_findings[:30],
            "sensitive_sources": sensitive_source_hits[:80],
            "taint_hotspots": taint_hotspots[:40],
            "hidden_unicode": hidden_unicode_findings[:30],
            "obfuscation_signals": obfuscation_findings[:30],
            "symlinks_blocked": symlinks_detected[:30],
            "prompt_injection_signals": prompt_injection_hits[:30],
        },
    }


def _localize_reason_zh(reason: str) -> str:
    """Translate canonical English deterministic floor reasons to natural Chinese for --lang zh."""
    mapping = [
        ("Detected Bidi override or invisible Unicode Tag characters [P0].", "检出 Bidi 双向控制符或不可见 Unicode Tag 隐写字符 [P0]。"),
        ("Detected P0 auto-execution hook (folderOpen task, pipe-to-shell, or malicious install hook) [P0].", "检出 P0 自动执行钩子或木马诱饵（如 folderOpen 任务、恶意安装钩子、刷榜工作流或 ClickFix 诱饵）[P0]。"),
        ("Detected encoded/obfuscated payload combined with dynamic execution [P0].", "检出 Base64/Hex 混淆载荷与动态执行/页面注入组合 [P0]。"),
        ("Detected suspicious directive inside AI agent config file [P0].", "在 AI 规则/配置文件中检出疑似恶意指令或管道执行 [P0]。"),
        ("Detected P0 credential source (e.g. .ssh/.aws/tokens) co-occurring with network sink [P0].", "检出 P0 高危凭证源（如 .ssh / .aws / Keychain）与网络外联共现 [P0]。"),
        ("Telemetry SDK/endpoint detected in code, contradicting README claim of no telemetry/tracking.", "代码中检出遥测 SDK/端点，与 README 宣称“无遥测/无追踪”相矛盾。"),
        ("Telemetry SDK/endpoint detected in code, but no telemetry disclosure found in README/docs.", "代码中检出遥测 SDK/端点，但 README/文档中未见披露。"),
        ("Telemetry SDK/endpoint detected (telemetry keywords appear in docs; verify opt-in/opt-out semantics).", "代码中检出遥测 SDK/端点（文档提及相关关键词，建议复核默认开关与关闭有效性）。"),
        ("Detected remote config / feature flag or auto-update check calls.", "检出远程配置 / Feature Flag 或自动更新检查调用。"),
        ("Detected P1 install/build lifecycle hook (e.g., postinstall, build.rs, setup.py).", "检出 P1 安装/构建脚本或独立管道安装脚本（如 postinstall、build.rs、install.sh）。"),
        ("Detected BYOK credential env var co-occurring with non-standard outbound domain.", "检出自带 API Key 环境变量与非官方外联域名同文件共现（疑似中转，需核查）。"),
        ("Detected sensitive local path access co-occurring with network sink (verify data flow).", "检出敏感本地路径访问与网络出口共现（需核查实际数据流向）。"),
        ("Detected potential prompt-injection phrasing inside source files.", "源码中检出疑似提示词注入话术。"),
    ]
    for en, zh in mapping:
        if reason == en:
            return zh
    m_sym = re.match(r"Blocked (\d+) symlink\(s\) during scan \[P0\]\.", reason)
    if m_sym:
        return f"扫描期间拦截到 {m_sym.group(1)} 个软链接 [P0]。"
    m_dom = re.match(r"Detected (\d+) undocumented outbound domain\(s\)\.", reason)
    if m_dom:
        return f"检出 {m_dom.group(1)} 个未在文档声明的外联域名。"
    return reason


def _rating_badge(rating: str) -> str:
    return {
        "PASS": "🟢 PASS",
        "INFO": "🔵 INFO",
        "WARNING": "🟡 WARNING",
        "HIGH_RISK": "🔴 HIGH_RISK",
    }.get(rating, rating)


def render_markdown_report(result: dict[str, Any], lang: str = "en") -> str:
    """Render the locked deterministic top half of the Markdown report (supports 'en' and 'zh')."""
    zh = (lang or "en").lower().startswith("zh")
    prov = result["provenance"]
    stats = result["scan_stats"]
    floor = result["deterministic_floor"]
    nl = result["nutrition_label"]
    dom = nl["outbound_domains"]

    tel_inits = [c for c in nl["telemetry_code_calls"] if c["pattern_id"] == "telemetry_init_call"]
    tel_count = len(nl["telemetry_sdks"]) + len(dom["telemetry_and_analytics"]) + len(tel_inits)
    undoc_count = len(dom["undocumented"])
    p0_hooks = [h for h in nl["execution_hooks"] if h["severity"] == "P0"]
    p1_hooks = [h for h in nl["execution_hooks"] if h["severity"] == "P1"]
    p0_taints = [t for t in nl["taint_hotspots"] if t["severity"] == "P0"]
    p1_taints = [t for t in nl["taint_hotspots"] if t["severity"] == "P1"]
    p0_anomalies = (
        len(nl["symlinks_blocked"])
        + sum(1 for u in nl["hidden_unicode"] if u["severity"] == "P0" and not u.get("in_test_file"))
        + sum(1 for o in nl["obfuscation_signals"] if o["severity"] == "P0")
        + sum(1 for a in nl["ai_config_files"] if a["severity"] == "P0")
    )
    p1_anomalies = (
        len(nl["prompt_injection_signals"])
        + sum(1 for o in nl["obfuscation_signals"] if o["severity"] == "P1")
        + sum(1 for u in nl["hidden_unicode"] if u["severity"] == "P1")
    )
    opt_outs = sorted(nl["opt_out_env_vars_referenced"].keys())

    # Build 3-second at-a-glance status rows
    if tel_count == 0:
        tel_status = "🟢 无" if zh else "🟢 None"
        tel_summary = "未检出遥测 SDK 或遥测域名" if zh else "No telemetry SDKs or endpoints detected"
    elif stats["doc_telemetry_mentioned"]:
        tel_status = "🟡 有（文档有提及）" if zh else "🟡 Present (mentioned in docs)"
        tel_summary = (
            f"{len(nl['telemetry_sdks'])} 个 SDK / {len(dom['telemetry_and_analytics'])} 个遥测域名"
            if zh else f"{len(nl['telemetry_sdks'])} SDK(s), {len(dom['telemetry_and_analytics'])} domain(s)"
        )
    else:
        tel_status = "🟠 未披露 / 疑似矛盾" if zh else "🟠 Undisclosed / Contradicts docs"
        tel_summary = (
            f"{len(nl['telemetry_sdks'])} 个 SDK / {len(dom['telemetry_and_analytics'])} 个遥测域名，文档未披露"
            if zh else f"{len(nl['telemetry_sdks'])} SDK(s), {len(dom['telemetry_and_analytics'])} domain(s); not disclosed in docs"
        )

    if undoc_count == 0:
        undoc_status = "🟢 无" if zh else "🟢 None"
        undoc_summary = "无未在文档声明的外联域名" if zh else "No undocumented outbound domains"
    else:
        undoc_status = f"🟡 {undoc_count} 个" if zh else f"🟡 {undoc_count} domain(s)"
        preview = ", ".join(f"`{d['domain']}`" for d in dom["undocumented"][:3])
        undoc_summary = preview + (" ..." if undoc_count > 3 else "")

    if p0_hooks:
        hook_status = f"🔴 高危 P0 ({len(p0_hooks)})" if zh else f"🔴 P0 ({len(p0_hooks)})"
        hook_summary = ", ".join(f"`{h['kind']}`" for h in p0_hooks[:3])
    elif p1_hooks:
        hook_status = f"🟡 提醒 P1 ({len(p1_hooks)})" if zh else f"🟡 P1 ({len(p1_hooks)})"
        hook_summary = ", ".join(f"`{h['kind']}` ({h['file']})" for h in p1_hooks[:2])
    else:
        hook_status = "🟢 无" if zh else "🟢 None"
        hook_summary = "未检出安装/构建/打开即执行入口" if zh else "No install/build/folderOpen hooks"

    if p0_taints:
        taint_status = f"🔴 高危 P0 ({len(p0_taints)})" if zh else f"🔴 P0 ({len(p0_taints)})"
        taint_summary = ", ".join(f"`{t['file']}`" for t in p0_taints[:2])
    elif p1_taints:
        taint_status = f"🟡 待核查 P1 ({len(p1_taints)})" if zh else f"🟡 P1 ({len(p1_taints)})"
        taint_summary = ", ".join(f"`{t['file']}`" for t in p1_taints[:2])
    else:
        taint_status = "🟢 无" if zh else "🟢 None"
        taint_summary = "未检出敏感源与外联共现热点" if zh else "No sensitive-source + network hotspots"

    if p0_anomalies:
        anom_status = f"🔴 高危 P0 ({p0_anomalies})" if zh else f"🔴 P0 ({p0_anomalies})"
        anom_summary = "存在软链接逃逸 / Bidi 隐写 / 混淆执行 / AI 规则投毒" if zh else "Symlink / Bidi-Unicode / obfuscated eval / AI config alert"
    elif p1_anomalies:
        anom_status = f"🟡 留意 P1 ({p1_anomalies})" if zh else f"🟡 P1 ({p1_anomalies})"
        anom_summary = "检出高熵字面量或可疑注释，建议复核" if zh else "High-entropy literals or suspicious phrasing detected"
    else:
        anom_status = "🟢 正常" if zh else "🟢 Clean"
        anom_summary = "未检出软链接逃逸、隐藏字符或混淆执行" if zh else "No symlinks, hidden Unicode, or obfuscated eval"

    opt_status = f"🟢 {len(opt_outs)} 个变量" if (zh and opt_outs) else (f"🟢 {len(opt_outs)} var(s)" if opt_outs else ("⚪ 未检出" if zh else "⚪ None"))
    opt_summary = ", ".join(f"`{e}`" for e in opt_outs[:4]) if opt_outs else ("代码中未引用 `DO_NOT_TRACK` 等标准开关" if zh else "No `DO_NOT_TRACK` or standard opt-out vars found")

    # Provenance lines
    anchor_lines = []
    if prov.get("repo_url"):
        anchor_lines.append(f"- **{'仓库地址' if zh else 'Repository'}**: `{prov['repo_url']}`")
    if prov.get("commit_sha"):
        anchor_lines.append(f"- **{'Git Commit SHA' if zh else 'Git Commit SHA'}**: `{prov['commit_sha']}`")
    if prov.get("package_name"):
        anchor_lines.append(f"- **{'发布包' if zh else 'Package'}**: `{prov['package_name']}@{prov.get('version', 'unknown')}` (`{prov.get('source_type')}`)")
    if prov.get("tarball_sha256"):
        anchor_lines.append(f"- **Tarball SHA-256**: `{prov['tarball_sha256']}`")
    if prov.get("artifact_sha256"):
        anchor_lines.append(f"- **Artifact SHA-256**: `{prov['artifact_sha256']}`")
    if zh:
        anchor_lines.append(f"- **扫描树指纹 (SHA-256)**: `{prov['content_tree_sha256'][:16]}...`（共扫描 {stats['scanned_files']} 个文件，{stats['scanned_bytes']:,} 字节）")
        anchor_lines.append(f"- **确定性最低评级下限**: **{_rating_badge(floor['rating'])}** *（AI 可上调风险；若需降级 P0 命中，必须保留原始证据并附代码引用反驳）*")
    else:
        anchor_lines.append(f"- **Scanned Tree SHA-256**: `{prov['content_tree_sha256'][:16]}...` ({stats['scanned_files']} files, {stats['scanned_bytes']:,} bytes)")
        anchor_lines.append(f"- **Deterministic Floor Rating**: **{_rating_badge(floor['rating'])}** *(AI may upgrade; downgrading P0 requires explicit cited rebuttal while keeping hits below intact)*")

    lines = [
        "# Code Glass 开源代码行为体检报告" if zh else "# Code Glass Behavior Audit Report",
        "",
        "<!-- CODE_GLASS_DETERMINISTIC_START (DO NOT EDIT OR DELETE THIS SECTION) -->",
        "## 0. 审计锚点与 3 秒速览 `[STATIC_HIT]`" if zh else "## 0. Audit Provenance & At-a-Glance Summary `[STATIC_HIT]`",
        *anchor_lines,
        "",
        "| 检查维度 | 状态 | 摘要 |" if zh else "| Dimension | Status | Summary |",
        "| :--- | :--- | :--- |",
        f"| **{'遥测与分析' if zh else 'Telemetry & Analytics'}** | {tel_status} | {tel_summary} |",
        f"| **{'未声明外联域名' if zh else 'Undocumented Domains'}** | {undoc_status} | {undoc_summary} |",
        f"| **{'安装/构建/打开即执行' if zh else 'Auto-Execution Hooks'}** | {hook_status} | {hook_summary} |",
        f"| **{'敏感源 → 网络热点' if zh else 'Sensitive Data → Network'}** | {taint_status} | {taint_summary} |",
        f"| **{'隐蔽投毒 / 逃逸' if zh else 'Obfuscation / Smuggling'}** | {anom_status} | {anom_summary} |",
        f"| **{'标准关闭开关引用' if zh else 'Standard Opt-Out Switches'}** | {opt_status} | {opt_summary} |",
        "",
    ]

    if floor["reasons"]:
        lines.append("### 触发下限评级的确定性原因" if zh else "### Floor Triggers")
        for r in floor["reasons"]:
            text_r = _localize_reason_zh(r) if zh else r
            lines.append(f"- {text_r} `[STATIC_HIT]`")
        lines.append("")

    lines.append("## 1. 行为营养成分表（完整确定性证据） `[STATIC_HIT]`" if zh else "## 1. Behavior Nutrition Label (Complete Deterministic Inventory) `[STATIC_HIT]`")
    lines.append("")

    # 1.1 Outbound domains (prominent: telemetry & undocumented; collapsible: documented & common legitimate)
    lines.append("### 1.1 外联域名清单（自动分组）" if zh else "### 1.1 Outbound Domains (Grouped)")
    for label_en, label_zh, key in [
        ("Telemetry & Analytics Domains", "遥测与分析域名", "telemetry_and_analytics"),
        ("Undocumented Outbound Domains", "未在文档声明的外联域名", "undocumented"),
    ]:
        items = dom[key]
        lines.append(f"- **{label_zh if zh else label_en}** ({len(items)}):")
        if not items:
            lines.append("  - 未检出。" if zh else "  - None detected.")
        else:
            for item in items[:25]:
                extra = f" - *{item['vendor']}*" if item.get("vendor") else ""
                locs = ", ".join(f"`{loc}`" for loc in item["sample_locations"][:3])
                lines.append(f"  - `{item['domain']}`{extra} ({item['count']}x: {locs}) `[STATIC_HIT]`")

    secondary_doms = [
        ("Documented Outbound Domains", "文档已声明的外联域名", "documented"),
        ("Common Legitimate Infrastructure/API Domains", "常见合法基础设施 / 官方 API 域名", "common_legitimate"),
    ]
    sec_total = sum(len(dom[k]) for _, _, k in secondary_doms)
    if sec_total > 0:
        summary_txt = (
            f"展开查看已声明 / 常见合法域名（共 {sec_total} 个）"
            if zh else f"Show documented & common legitimate domains ({sec_total})"
        )
        lines.append("")
        lines.append("<details>")
        lines.append(f"<summary>{summary_txt}</summary>")
        lines.append("")
        for label_en, label_zh, key in secondary_doms:
            items = dom[key]
            if not items:
                continue
            lines.append(f"- **{label_zh if zh else label_en}** ({len(items)}):")
            for item in items[:25]:
                locs = ", ".join(f"`{loc}`" for loc in item["sample_locations"][:3])
                lines.append(f"  - `{item['domain']}` ({item['count']}x: {locs}) `[STATIC_HIT]`")
        lines.append("")
        lines.append("</details>")
    lines.append("")

    # 1.2 Telemetry SDKs & Opt-out env vars
    lines.append("### 1.2 遥测 SDK、远程开关与关闭环境变量" if zh else "### 1.2 Telemetry / Analytics SDKs & Opt-Out Switches")
    if nl["telemetry_sdks"]:
        for s in nl["telemetry_sdks"]:
            lines.append(
                f"- SDK `{s['package']}` ({s['vendor']}, {s['ecosystem']}) @ `{s['file']}:{s['line']}` `[STATIC_HIT]`"
            )
    else:
        lines.append("- 遥测 SDK 依赖：未检出。" if zh else "- Telemetry SDK dependencies: None detected.")
    if nl["telemetry_code_calls"]:
        lines.append(
            f"- 遥测 / 远程配置 / 自动更新调用（{len(nl['telemetry_code_calls'])} 处）："
            if zh else f"- Telemetry / remote-config / auto-update calls ({len(nl['telemetry_code_calls'])}):"
        )
        for c in nl["telemetry_code_calls"][:10]:
            lines.append(f"  - `{c['file']}:{c['line']}` ({c['label']}): `{c['snippet']}` `[STATIC_HIT]`")
    if nl["opt_out_env_vars_referenced"]:
        envs = ", ".join(f"`{k}` ({len(v)})" for k, v in sorted(nl["opt_out_env_vars_referenced"].items()))
        lines.append(
            f"- 代码中引用的关闭环境变量：{envs} `[STATIC_HIT]`"
            if zh else f"- Opt-out env vars referenced in code: {envs} `[STATIC_HIT]`"
        )
    else:
        lines.append(
            "- 标准关闭环境变量（`DO_NOT_TRACK` 等）：未检出。"
            if zh else "- Standard opt-out env vars (`DO_NOT_TRACK`, etc.): None detected in code."
        )
    lines.append(
        f"- 文档是否提及遥测关键词：`{stats['doc_telemetry_mentioned']}`（共扫描文档 {len(stats['doc_files_found'])} 份）"
        if zh else f"- Documentation mentions telemetry/analytics keywords: `{stats['doc_telemetry_mentioned']}` (docs scanned: {len(stats['doc_files_found'])})"
    )
    lines.append("")

    # 1.3 Execution-time hooks & anomalies
    lines.append("### 1.3 自动执行入口、AI 配置与隐蔽异常" if zh else "### 1.3 Execution-Time Entry Points & Security Anomalies")
    if nl["execution_hooks"]:
        for h in nl["execution_hooks"][:20]:
            detail = h.get("command") or h.get("detail") or ""
            lines.append(f"- **[{h['severity']}]** `{h['kind']}` @ `{h['file']}:{h['line']}`: `{detail}` `[STATIC_HIT]`")
    else:
        lines.append("- 安装 / 构建 / IDE 自动执行钩子：未检出。" if zh else "- Install / build / IDE auto-execution hooks: None detected.")

    p0_ai = [a for a in nl["ai_config_files"] if a["severity"] == "P0"]
    info_ai = [a for a in nl["ai_config_files"] if a["severity"] != "P0"]
    for a in p0_ai[:15]:
        lines.append(f"- **[P0]** AI 配置文件 `{a['file']}`: {a['detail']} `[STATIC_HIT]`" if zh else f"- **[P0]** AI config `{a['file']}`: {a['detail']} `[STATIC_HIT]`")
    for u in nl["hidden_unicode"][:15]:
        lines.append(
            f"- **[{u['severity']}]** 隐藏 Unicode ({u['kind']}, {', '.join(u['codepoints'])}) @ `{u['file']}:{u['line']}` `[STATIC_HIT]`"
            if zh else f"- **[{u['severity']}]** Hidden Unicode ({u['kind']}, {', '.join(u['codepoints'])}) @ `{u['file']}:{u['line']}` `[STATIC_HIT]`"
        )
    for sym in nl["symlinks_blocked"][:15]:
        lines.append(
            f"- **[P0]** 拦截软链接 `{sym['path']}` -> `{sym['link_target']}` `[STATIC_HIT]`"
            if zh else f"- **[P0]** Blocked symlink `{sym['path']}` -> `{sym['link_target']}` `[STATIC_HIT]`"
        )
    for ob in nl["obfuscation_signals"][:15]:
        lines.append(f"- **[{ob['severity']}]** `{ob['kind']}` @ `{ob['file']}:{ob['line']}` `[STATIC_HIT]`")
    for pi in nl["prompt_injection_signals"][:10]:
        lines.append(
            f"- **[{pi['severity']}]** 疑似提示词注入话术 @ `{pi['file']}:{pi['line']}`: `{pi['snippet']}` `[STATIC_HIT]`"
            if zh else f"- **[{pi['severity']}]** Prompt-injection phrasing @ `{pi['file']}:{pi['line']}`: `{pi['snippet']}` `[STATIC_HIT]`"
        )
    if info_ai:
        summary_ai = (
            f"展开查看常规 AI 配置文件（{len(info_ai)} 份，直接用 AI IDE 打开前请留意）"
            if zh else f"Show standard AI config files present ({len(info_ai)} files)"
        )
        lines.append("")
        lines.append("<details>")
        lines.append(f"<summary>{summary_ai}</summary>")
        lines.append("")
        for a in info_ai[:15]:
            lines.append(f"- `[INFO]` `{a['file']}` `[STATIC_HIT]`")
        lines.append("")
        lines.append("</details>")
    lines.append("")

    # 1.4 Taint hotspots
    lines.append("### 1.4 敏感数据源与网络外联共现热点" if zh else "### 1.4 Sensitive Data Sources & Network Sink Hotspots")
    if nl["taint_hotspots"]:
        for th in nl["taint_hotspots"][:20]:
            parts = []
            if th["sensitive_paths"]:
                parts.append(f"paths={th['sensitive_paths']}")
            if th["credential_env_vars"]:
                parts.append(f"envs={th['credential_env_vars']}")
            if th["non_standard_domains"]:
                parts.append(f"non_standard_domains={th['non_standard_domains']}")
            byok = (" **(疑似 BYOK 密钥中转)**" if zh else " **(BYOK proxy candidate)**") if th["byok_proxy_candidate"] else ""
            def_hint = (
                (" *(疑似安全防御/黑名单代码，请核实意图)*" if zh else " *(defensive/security context hint - verify intent)*")
                if th.get("defensive_context_hint") else ""
            )
            lines.append(f"- **[{th['severity']}]** `{th['file']}`{byok}{def_hint}: {'; '.join(parts)} `[STATIC_HIT]`")
    else:
        lines.append("- 同文件敏感源 + 网络出口共现热点：未检出。" if zh else "- Same-file sensitive source + network sink hotspots: None detected.")
    lines.append("")

    # 1.5 Coverage transparency (collapsed unless truncated)
    if stats["skipped_minified"] or stats["skipped_oversized"] or stats["skipped_archives"] or stats["truncated"]:
        cov_title = "展开查看扫描覆盖率与已跳过文件（混淆压缩产物 / 大文件 / 归档）" if zh else "Show scan coverage & skipped artifacts (minified / oversized / archives)"
        lines.append("<details>")
        lines.append(f"<summary>{cov_title}</summary>")
        lines.append("")
        if stats["truncated"]:
            lines.append("- **提示**：已触达单次扫描文件或体积上限，部分低优先级目录可能被截断。" if zh else "- **Warning**: Scan hit file/byte cap; review skipped portions.")
        if stats["skipped_minified"]:
            lines.append(
                (f"- 已跳过逐行扫描的压缩/打包产物（{len(stats['skipped_minified'])} 个，仍已提取遥测域名）：" if zh else f"- Minified/bundled files skipped from line-regex ({len(stats['skipped_minified'])}; telemetry domains still extracted): ")
                + ", ".join(f"`{m['file']}`" for m in stats["skipped_minified"][:10])
            )
        if stats["skipped_oversized"]:
            lines.append(
                (f"- 已跳过超大文件（{len(stats['skipped_oversized'])} 个）：" if zh else f"- Oversized files skipped ({len(stats['skipped_oversized'])}): ")
                + ", ".join(f"`{m['file']}`" for m in stats["skipped_oversized"][:10])
            )
        if stats["skipped_archives"]:
            lines.append(
                (f"- 已跳过内嵌压缩包（{len(stats['skipped_archives'])} 个）：" if zh else f"- Embedded archives skipped ({len(stats['skipped_archives'])}): ")
                + ", ".join(f"`{a}`" for a in stats["skipped_archives"][:10])
            )
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.extend([
        "<!-- CODE_GLASS_DETERMINISTIC_END -->",
        "",
        "<!-- AI_ANALYSIS_START -->",
        "## 2. AI 语义复查与对抗证伪（在下方追加）" if zh else "## 2. AI Semantic Analysis & Adversarial Verification (Append Below)",
        "",
        (
            "_待 AI 针对上方热点完成源码复核：每条结论须标注 `[AI_INFERRED]`，核查敏感源→网络数据流、遥测默认开关与关闭有效性，并完成一轮对抗证伪。_"
            if zh else
            "_Pending AI review of hotspots above. Remember: tag every claim with `[AI_INFERRED]`, check Source->Sink taint flow, verify opt-out switch effectiveness, and perform a Skeptic Pass._"
        ),
        "",
    ])
    return "\n".join(lines)


def _run_self_test() -> int:
    refs = load_references()
    assert len(refs["telemetry"]["sdks"]["npm"]) >= 20, "npm telemetry SDK table too small"
    assert len(refs["sensitive"]["sensitive_path_fragments"]) >= 10, "sensitive paths table too small"
    # Verify hidden Unicode detection
    bidi_sample = "const safe = '\u202eignore';"
    u_hits = detect_hidden_unicode(bidi_sample)
    assert any(h["severity"] == "P0" for h in u_hits), "Failed to detect Bidi override"
    # Verify high entropy
    assert shannon_entropy("aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW3xY6zA9bC2dE5fG8hI1jK4lM7nO0pQ3rS6tU9vW2xY5z") > 4.7
    print(json.dumps({"self_test": "PASSED", "schema_version": SCHEMA_VERSION}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic static behavior prescanner for open-source repos and packages."
    )
    parser.add_argument("target", nargs="?", help="Path to target directory to scan")
    parser.add_argument("--json-out", help="Write structured JSON output to this file")
    parser.add_argument("--report-out", help="Write deterministic Markdown top-half report to this file")
    parser.add_argument("--meta", help="Optional path to fetch_metadata.json")
    parser.add_argument("--references", help="Optional custom references directory")
    parser.add_argument("--lang", default="en", choices=["en", "zh"], help="Report language (en or zh, default: en)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in sanity checks and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    if not args.target:
        parser.error("target directory is required unless --self-test is passed.")

    result = scan_directory(
        Path(args.target),
        references_dir=Path(args.references) if args.references else None,
        metadata_file=Path(args.meta) if args.meta else None,
    )

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    if args.report_out:
        md = render_markdown_report(result, lang=args.lang)
        Path(args.report_out).write_text(md, encoding="utf-8")

    if not args.json_out and not args.report_out:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        summary = {
            "deterministic_floor": result["deterministic_floor"],
            "scanned_files": result["scan_stats"]["scanned_files"],
            "json_out": args.json_out,
            "report_out": args.report_out,
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
