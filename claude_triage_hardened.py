#!/usr/bin/env python3
from __future__ import annotations

import argparse
import configparser
import json
import os
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

try:
    import winreg  # type: ignore
except Exception:  # pragma: no cover
    winreg = None  # type: ignore

BAD_AXIOS_VERSIONS = {"1.14.1", "0.30.4"}
CLAUDE_FIXED_FOR_RCE = (1, 0, 105)
CLAUDE_FIXED_FOR_BASE_URL = (2, 0, 65)
LEAKED_PACKAGE_VERSION = (2, 1, 88)

TEXT_FILE_EXTS = {
    ".json", ".jsonc", ".txt", ".md", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".lock", ".ps1", ".sh", ".bash", ".zsh", ".fish", ".env", ".xml", ".desktop",
    ".service", ".timer", ".socket", ".target", ".mount", ".cron",
}

LOCKFILE_NAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "package.json",
}

SUSPICIOUS_LEAK_PATTERNS = [
    "claudecode_x64.exe",
    "claude code - leaked source code",
    "claude-code-leaked",
    "claude code leaked",
    "claude code source",
    "claude-code-source",
    "claw code",
]

KEY_PATTERNS = {
    "Anthropic": re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    "OpenAI": re.compile(r"sk-[A-Za-z0-9]{20,}"),
    "GitHub": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
}

DEFAULT_DANGEROUS_HISTORY_PATTERNS: List[Tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(r"--dangerously-skip-permissions"), "HIST001", "WARNING", "Dangerous Claude flag found in history/config"),
    (re.compile(r"\bbypassPermissions\b", re.I), "HIST002", "WARNING", "bypassPermissions reference found in history/config"),
    (re.compile(r"ANTHROPIC_BASE_URL", re.I), "HIST003", "INFO", "ANTHROPIC_BASE_URL reference found in history/config"),
    (re.compile(r"claude.*(?:curl|wget).*(?:leak|source)", re.I), "HIST004", "CRITICAL", "Suspicious Claude leak download command found in history"),
]

CONFIG_FILE_NAMES = {"settings.json", "settings.local.json", ".claude.json", ".mcp.json"}
SENSITIVE_FILE_NAMES = {
    ".env", ".env.local", ".env.production", ".env.development", ".npmrc", ".pypirc", ".git-credentials",
    "credentials", "config",
}

MAX_EVIDENCE_CHARS = 220


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    location: Optional[str] = None
    evidence: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanStats:
    files_seen: int = 0
    files_read: int = 0
    files_skipped_large: int = 0
    dirs_seen: int = 0
    findings: int = 0
    time_exceeded: bool = False
    file_limit_hit: bool = False


class Deadline:
    def __init__(self, seconds: int) -> None:
        self.started = time.time()
        self.seconds = max(1, seconds)

    def exceeded(self) -> bool:
        return (time.time() - self.started) >= self.seconds

    def elapsed(self) -> float:
        return time.time() - self.started


class Scanner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.findings: List[Finding] = []
        self.stats = ScanStats()
        self.deadline = Deadline(args.max_runtime)
        self.platform = detect_platform()
        self.repo_dirs: Set[Path] = set()
        self.stop_reason: Optional[str] = None
        self._seen_locations: Set[Tuple[str, str, str]] = set()

    def add(self, code: str, severity: str, title: str, detail: str,
            location: Optional[Path | str] = None, evidence: Optional[str] = None) -> None:
        loc_str = str(location) if location is not None else None
        key = (code, loc_str or "", detail)
        if key in self._seen_locations:
            return
        self._seen_locations.add(key)
        self.findings.append(Finding(
            code=code,
            severity=severity,
            title=title,
            detail=detail,
            location=loc_str,
            evidence=evidence,
        ))
        self.stats.findings += 1

    def should_stop(self) -> bool:
        if self.deadline.exceeded():
            self.stats.time_exceeded = True
            self.stop_reason = self.stop_reason or "max_runtime"
            return True
        if self.stats.files_seen >= self.args.max_files:
            self.stats.file_limit_hit = True
            self.stop_reason = self.stop_reason or "max_files"
            return True
        return False

    def safe_read_text(self, path: Path) -> Optional[str]:
        try:
            if not path.is_file():
                return None
            size = path.stat().st_size
            if size > self.args.max_file_bytes:
                self.stats.files_skipped_large += 1
                return None
            text = path.read_text(encoding="utf-8", errors="ignore")
            self.stats.files_read += 1
            return text
        except Exception:
            return None

    def safe_read_json(self, path: Path) -> Optional[Any]:
        text = self.safe_read_text(path)
        if text is None:
            return None
        try:
            return json.loads(text)
        except Exception:
            return None


def detect_platform() -> str:
    if os.name == "nt":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Cross-platform Claude/dev-environment triage scanner. Read-only; no external tools executed by default."
    )
    parser.add_argument("roots", nargs="*", help="Extra scan roots")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    parser.add_argument("--pretty-json", action="store_true", help="Pretty-print JSON")
    parser.add_argument("--max-files", type=int, default=25000, help="Maximum files to inspect")
    parser.add_argument("--max-file-bytes", type=int, default=2_000_000, help="Maximum size for an individual file read")
    parser.add_argument("--max-runtime", type=int, default=120, help="Maximum scan runtime in seconds")
    parser.add_argument("--recent-days", type=int, default=30, help="Window for recent download/artifact checks")
    parser.add_argument("--claude-bin", type=str, help="Absolute path to trusted claude binary for optional version check")
    parser.add_argument("--npm-bin", type=str, help="Absolute path to trusted npm binary for optional package check")
    parser.add_argument("--git-bin", type=str, help="Absolute path to trusted git binary for optional version check")
    parser.add_argument("--no-host-indicators", action="store_true", help="Skip host persistence/history checks")
    parser.add_argument("--no-repo-scan", action="store_true", help="Skip repo and package checks")
    return parser.parse_args(argv)


def iter_existing_roots(paths: Iterable[Path]) -> List[Path]:
    seen: Set[Path] = set()
    out: List[Path] = []
    for path in paths:
        try:
            resolved = path.expanduser().resolve()
        except Exception:
            continue
        if resolved.exists() and resolved not in seen:
            seen.add(resolved)
            out.append(resolved)
    return out


def default_search_roots(platform_name: str) -> List[Path]:
    home = Path.home()
    roots = [Path.cwd()]
    if platform_name == "windows":
        roots.extend([
            home / "source",
            home / "src",
            home / "code",
            home / "projects",
            home / "repos",
            home / "git",
            home / "Documents",
            home / "Desktop",
        ])
    else:
        roots.extend([
            home / "code",
            home / "src",
            home / "projects",
            home / "repos",
            home / "git",
            home / "work",
            home / "workspace",
            home / "Documents",
            home / "Desktop",
        ])
    return roots


def download_locations(platform_name: str) -> List[Path]:
    home = Path.home()
    if platform_name == "windows":
        return [home / "Downloads", home / "Desktop"]
    return [home / "Downloads", home / "Desktop", Path("/tmp"), Path("/var/tmp")]


def history_paths(platform_name: str) -> List[Path]:
    home = Path.home()
    common = [
        home / ".bash_history",
        home / ".zsh_history",
        home / ".local/share/fish/fish_history",
        home / ".local/share/powershell/PSReadLine/ConsoleHost_history.txt",
        home / ".config/powershell/Microsoft.PowerShell_profile.ps1",
    ]
    if platform_name == "windows":
        common.extend([
            home / "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
            home / "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
            home / "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
        ])
    return common


def shell_rc_paths(platform_name: str) -> List[Path]:
    home = Path.home()
    paths = [
        home / ".bashrc",
        home / ".bash_profile",
        home / ".profile",
        home / ".zshrc",
        home / ".zprofile",
        home / ".aliases",
        home / ".config/fish/config.fish",
    ]
    if platform_name == "windows":
        paths.extend([
            home / "Documents/PowerShell/profile.ps1",
            home / "Documents/WindowsPowerShell/profile.ps1",
        ])
    return paths


def claude_config_candidates(platform_name: str) -> List[Path]:
    home = Path.home()
    base = [
        home / ".claude/settings.json",
        home / ".claude/settings.local.json",
        home / ".claude.json",
    ]
    if platform_name == "windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            base.extend([
                Path(appdata) / "Claude" / "settings.json",
                Path(appdata) / "Claude" / "settings.local.json",
            ])
        base.append(Path(r"C:\Program Files\ClaudeCode\managed-settings.json"))
    else:
        base.extend([
            Path("/etc/claude-code/managed-settings.json"),
            Path("/etc/claude-code/managed-mcp.json"),
        ])
    return base


def linux_systemd_paths() -> List[Path]:
    home = Path.home()
    return [
        home / ".config/systemd/user",
        home / ".config/autostart",
        Path("/etc/systemd/user"),
        Path("/etc/systemd/system"),
    ]


def linux_cron_paths() -> List[Path]:
    return [
        Path("/etc/crontab"),
        Path("/etc/cron.d"),
        Path("/var/spool/cron"),
        Path("/var/spool/cron/crontabs"),
    ]


def windows_startup_paths() -> List[Path]:
    home = Path.home()
    paths = [home / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"]
    program_data = os.environ.get("PROGRAMDATA")
    if program_data:
        paths.append(Path(program_data) / "Microsoft/Windows/Start Menu/Programs/Startup")
    return paths


def windows_scheduled_task_paths() -> List[Path]:
    windir = os.environ.get("WINDIR", r"C:\Windows")
    return [Path(windir) / "System32/Tasks"]


def should_skip_dir(path: Path) -> bool:
    lowered = str(path).lower().replace("\\", "/")
    skip_parts = [
        "/.git/objects/",
        "/.git/lfs/",
        "/node_modules/.cache/",
        "/.cache/",
        "/venv/",
        "/.venv/",
        "/dist/",
        "/build/",
        "/target/",
        "/__pycache__/",
        "/.idea/",
        "/.vscode/extensions/",
    ]
    return any(part in lowered for part in skip_parts)


def path_depth(root: Path, current: Path) -> int:
    try:
        return len(current.relative_to(root).parts)
    except Exception:
        return 0


def iter_tree(scanner: Scanner, roots: Iterable[Path], max_depth: int) -> Iterator[Tuple[Path, List[str], List[str]]]:
    for root in roots:
        if scanner.should_stop():
            return
        try:
            for current_root, dirs, files in os.walk(root):
                current = Path(current_root)
                if path_depth(root, current) > max_depth:
                    dirs[:] = []
                    continue
                dirs[:] = [d for d in dirs if not should_skip_dir(current / d)]
                scanner.stats.dirs_seen += 1
                yield current, dirs, files
                if scanner.should_stop():
                    return
        except Exception:
            continue


def iter_files(scanner: Scanner, roots: Iterable[Path], max_depth: int) -> Iterator[Path]:
    for current, _dirs, files in iter_tree(scanner, roots, max_depth=max_depth):
        for name in files:
            path = current / name
            if should_skip_dir(path):
                continue
            scanner.stats.files_seen += 1
            yield path
            if scanner.should_stop():
                return


def redact_token(text: str) -> str:
    redacted = text
    redacted = re.sub(r"sk-ant-[A-Za-z0-9_\-]{8,}", "sk-ant-***REDACTED***", redacted)
    redacted = re.sub(r"\bgh[pousr]_[A-Za-z0-9]{8,}\b", "gh***REDACTED***", redacted)
    redacted = re.sub(r"\bsk-[A-Za-z0-9]{8,}\b", "sk-***REDACTED***", redacted)
    redacted = re.sub(r"(?i)(aws_secret_access_key\s*=\s*)(\S+)", r"\1***REDACTED***", redacted)
    redacted = re.sub(r"(?i)(password\s*[=:]\s*)(\S+)", r"\1***REDACTED***", redacted)
    return redacted


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        if not parts.scheme:
            return redact_token(url)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        path = parts.path or ""
        basename = path.rsplit("/", 1)[-1] if path else ""
        shown_path = f"/.../{basename}" if basename else ""
        return urlunsplit((parts.scheme, f"{host}{port}", shown_path, "", ""))
    except Exception:
        return redact_token(url)


def redact_line(text: str) -> str:
    out = redact_token(text)
    out = re.sub(r"https?://[^\s'\"]+", lambda m: redact_url(m.group(0)), out)
    if len(out) > MAX_EVIDENCE_CHARS:
        out = out[: MAX_EVIDENCE_CHARS - 3] + "..."
    return out


def parse_version(text: str) -> Optional[Tuple[int, int, int]]:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    if not match:
        return None
    return tuple(int(x) for x in match.groups())  # type: ignore[return-value]


def version_lt(a: Tuple[int, int, int], b: Tuple[int, int, int]) -> bool:
    return a < b


def safe_exec(scanner: Scanner, tool_path: Optional[str], args: List[str], label: str) -> Optional[Tuple[int, str, str]]:
    if not tool_path:
        return None
    path = Path(tool_path)
    if not path.is_absolute():
        scanner.add("EXEC000", "WARNING", f"Skipped {label} execution", "Binary path must be absolute", location=tool_path)
        return None
    if not path.exists() or not path.is_file():
        scanner.add("EXEC001", "WARNING", f"Skipped {label} execution", "Binary path does not exist", location=tool_path)
        return None
    try:
        proc = subprocess.run([str(path), *args], capture_output=True, text=True, timeout=15)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        scanner.add("EXEC002", "WARNING", f"{label} execution failed", str(exc), location=tool_path)
        return None


def check_optional_versions(scanner: Scanner) -> None:
    result = safe_exec(scanner, scanner.args.claude_bin, ["--version"], "claude")
    if result:
        _rc, out, err = result
        raw = out or err or "unknown"
        scanner.add("INFO001", "INFO", "Claude CLI version", raw, location=scanner.args.claude_bin)
        ver = parse_version(raw)
        if ver:
            if version_lt(ver, CLAUDE_FIXED_FOR_RCE):
                scanner.add(
                    "VER001",
                    "CRITICAL",
                    "Claude version below pre-trust code-execution fix",
                    f"Installed version {ver} is older than {CLAUDE_FIXED_FOR_RCE}",
                    location=scanner.args.claude_bin,
                )
            if version_lt(ver, CLAUDE_FIXED_FOR_BASE_URL):
                scanner.add(
                    "VER002",
                    "CRITICAL",
                    "Claude version below pre-trust ANTHROPIC_BASE_URL exfiltration fix",
                    f"Installed version {ver} is older than {CLAUDE_FIXED_FOR_BASE_URL}",
                    location=scanner.args.claude_bin,
                )
            if ver == LEAKED_PACKAGE_VERSION:
                scanner.add(
                    "VER003",
                    "WARNING",
                    "Claude 2.1.88 detected",
                    "Version associated with the source-map leak incident; not proof of compromise by itself.",
                    location=scanner.args.claude_bin,
                )

    result = safe_exec(scanner, scanner.args.npm_bin, ["list", "-g", "@anthropic-ai/claude-code", "--depth=0"], "npm")
    if result:
        _rc, out, err = result
        raw = out or err
        if raw:
            scanner.add("INFO002", "INFO", "Global npm package check", redact_line(raw.splitlines()[-1]), location=scanner.args.npm_bin)

    result = safe_exec(scanner, scanner.args.git_bin, ["--version"], "git")
    if result:
        _rc, out, err = result
        raw = out or err
        if raw:
            scanner.add("INFO003", "INFO", "Git version", raw, location=scanner.args.git_bin)


def check_environment(scanner: Scanner) -> None:
    value = os.environ.get("ANTHROPIC_BASE_URL")
    if value:
        scanner.add(
            "ENV001",
            "CRITICAL",
            "ANTHROPIC_BASE_URL set in current environment",
            redact_url(value) if value.startswith(("http://", "https://")) else redact_line(value),
            location="environment",
        )
    else:
        scanner.add("ENV002", "OK", "ANTHROPIC_BASE_URL in current environment", "Not set", location="environment")


def scan_history_and_shell(scanner: Scanner) -> None:
    for path in history_paths(scanner.platform) + shell_rc_paths(scanner.platform):
        text = scanner.safe_read_text(path)
        if not text:
            continue
        for rx, code, severity, title in DEFAULT_DANGEROUS_HISTORY_PATTERNS:
            match = rx.search(text)
            if match:
                start = max(0, match.start() - 80)
                end = min(len(text), match.end() + 120)
                scanner.add(code, severity, title, f"Reference found in {path.name}", location=path, evidence=redact_line(text[start:end]))
        for provider, key_rx in KEY_PATTERNS.items():
            match = key_rx.search(text)
            if match:
                scanner.add(
                    "HIST005",
                    "WARNING",
                    f"{provider}-style credential pattern found in history/profile",
                    f"Credential-like content found in {path.name}",
                    location=path,
                    evidence=redact_line(match.group(0)),
                )


def is_meaningful_scalar(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        return bool(value.strip())
    return False


def is_real_mcp_server_config(server_cfg: Any) -> bool:
    if not isinstance(server_cfg, dict) or not server_cfg:
        return False
    meaningful_keys = {"command", "args", "url", "env", "transport", "cwd", "headers", "timeout", "type"}
    for key, value in server_cfg.items():
        if key not in meaningful_keys:
            continue
        if isinstance(value, list) and value:
            return True
        if isinstance(value, dict) and value:
            return True
        if is_meaningful_scalar(value):
            return True
    return False


def extract_real_mcp_servers(obj: Any) -> List[str]:
    if not isinstance(obj, dict):
        return []
    mcp = obj.get("mcpServers")
    if not isinstance(mcp, dict):
        return []
    return [str(name) for name, cfg in mcp.items() if is_real_mcp_server_config(cfg)]


def walk_json(node: Any, current_path: str = "") -> Iterator[Tuple[str, Any]]:
    if isinstance(node, dict):
        for key, value in node.items():
            next_path = f"{current_path}.{key}" if current_path else str(key)
            yield next_path, value
            yield from walk_json(value, next_path)
    elif isinstance(node, list):
        for idx, value in enumerate(node):
            next_path = f"{current_path}[{idx}]"
            yield next_path, value
            yield from walk_json(value, next_path)


def inspect_json_like_config(scanner: Scanner, path: Path) -> None:
    obj = scanner.safe_read_json(path)
    text = scanner.safe_read_text(path) if obj is None else None
    if obj is None and text is None:
        return

    if isinstance(obj, dict):
        for key_path, value in walk_json(obj):
            key_name = key_path.split(".")[-1].lower()
            if key_name == "anthropic_base_url":
                scanner.add("CFG001", "CRITICAL", "ANTHROPIC_BASE_URL reference in config",
                            f"Config path {key_path}", location=path,
                            evidence=redact_url(str(value)) if isinstance(value, str) else None)
        if obj.get("defaultMode") == "bypassPermissions":
            scanner.add("CFG002", "WARNING", "defaultMode is bypassPermissions", "Dangerous default mode enabled", location=path)
        if obj.get("skipDangerousModePermissionPrompt") is True:
            scanner.add("CFG003", "WARNING", "Dangerous mode prompt disabled", "skipDangerousModePermissionPrompt=true", location=path)

        hook_names = {"PreToolUse", "PostToolUse", "Notification", "Stop", "SubagentStop"}
        hook_hits = [key_path for key_path, _ in walk_json(obj) if key_path.split(".")[-1] in hook_names]
        if hook_hits:
            scanner.add("CFG004", "WARNING", "Hook definitions found", ", ".join(hook_hits[:5]), location=path)

        servers = extract_real_mcp_servers(obj)
        if servers:
            scanner.add("CFG005", "WARNING", "Configured MCP servers found", ", ".join(servers[:10]), location=path)

    if text:
        if re.search(r"ANTHROPIC_BASE_URL", text, re.I):
            scanner.add("CFG001", "CRITICAL", "ANTHROPIC_BASE_URL reference in config", "Text reference found", location=path)
        if re.search(r'"defaultMode"\s*:\s*"bypassPermissions"', text):
            scanner.add("CFG002", "WARNING", "defaultMode is bypassPermissions", "Dangerous default mode enabled", location=path)
        if re.search(r'"skipDangerousModePermissionPrompt"\s*:\s*true', text):
            scanner.add("CFG003", "WARNING", "Dangerous mode prompt disabled", "skipDangerousModePermissionPrompt=true", location=path)
        if re.search(r'"(PreToolUse|PostToolUse|Notification|Stop|SubagentStop)"', text):
            scanner.add("CFG004", "WARNING", "Hook definitions found", "Hook-like key found in text config", location=path)


def scan_claude_configs(scanner: Scanner, roots: List[Path]) -> None:
    for path in claude_config_candidates(scanner.platform):
        if path.exists():
            inspect_json_like_config(scanner, path)
    for file_path in iter_files(scanner, roots, max_depth=5):
        if file_path.name in CONFIG_FILE_NAMES:
            lowered = str(file_path).replace("\\", "/").lower()
            if "/.claude/" in lowered or file_path.name in {".claude.json", ".mcp.json"}:
                inspect_json_like_config(scanner, file_path)


def parse_git_config(path: Path) -> List[str]:
    parser = configparser.ConfigParser()
    try:
        parser.read(path, encoding="utf-8")
    except Exception:
        return []
    remotes: List[str] = []
    for section in parser.sections():
        if section.startswith('remote '):
            try:
                remotes.append(parser.get(section, "url"))
            except Exception:
                continue
    return remotes


def find_repo_dirs(scanner: Scanner, roots: List[Path]) -> None:
    for current, dirs, _files in iter_tree(scanner, roots, max_depth=6):
        if ".git" in dirs:
            scanner.repo_dirs.add(current)
        git_file = current / ".git"
        if git_file.is_file():
            scanner.repo_dirs.add(current)


def scan_repo_indicators(scanner: Scanner) -> None:
    for repo_dir in sorted(scanner.repo_dirs):
        lowered = str(repo_dir).lower()
        if any(pattern in lowered for pattern in SUSPICIOUS_LEAK_PATTERNS):
            scanner.add("REP001", "CRITICAL", "Suspicious leak-themed repo path", "Repo path matches leak lure patterns", location=repo_dir)

        git_config = repo_dir / ".git" / "config"
        if git_config.exists():
            for remote in parse_git_config(git_config):
                l_remote = remote.lower()
                if ("claude" in l_remote and "leak" in l_remote) or ("claude" in l_remote and "source" in l_remote):
                    scanner.add("REP002", "CRITICAL", "Suspicious git remote", "Remote suggests leak/source lure", location=git_config, evidence=redact_url(remote))
                elif re.search(r"https?://[^/]+@", remote):
                    scanner.add("REP003", "WARNING", "Credential-bearing remote URL", "Remote URL appears to include embedded credentials", location=git_config, evidence=redact_url(remote))


def scan_keys_in_files(scanner: Scanner, roots: List[Path]) -> None:
    for path in iter_files(scanner, roots, max_depth=6):
        if path.suffix.lower() not in TEXT_FILE_EXTS and path.name not in LOCKFILE_NAMES and path.name not in SENSITIVE_FILE_NAMES:
            continue
        text = scanner.safe_read_text(path)
        if not text:
            continue
        for provider, rx in KEY_PATTERNS.items():
            match = rx.search(text)
            if match:
                scanner.add(
                    "KEY001",
                    "CRITICAL",
                    f"{provider}-style credential pattern found in file",
                    f"Credential-like content found in {path.name}",
                    location=path,
                    evidence=redact_line(match.group(0)),
                )


def scan_lockfiles_for_axios(scanner: Scanner, roots: List[Path]) -> None:
    for current, dirs, _files in iter_tree(scanner, roots, max_depth=6):
        if "plain-crypto-js" in dirs and current.name == "node_modules":
            scanner.add("PKG001", "CRITICAL", "plain-crypto-js path found", "Suspicious package path present", location=current / "plain-crypto-js")

    for path in iter_files(scanner, roots, max_depth=6):
        if path.name not in LOCKFILE_NAMES:
            continue

        if path.name == "bun.lockb":
            scanner.add("PKG003", "INFO", "bun.lockb present", "Manual review recommended", location=path)
            continue

        text = scanner.safe_read_text(path)
        if not text:
            continue
        lowered = text.lower()

        if "plain-crypto-js" in lowered:
            scanner.add("PKG001", "CRITICAL", "plain-crypto-js reference found", "Suspicious package reference present", location=path)

        if path.name == "package.json":
            try:
                obj = json.loads(text)
            except Exception:
                obj = None
            if isinstance(obj, dict):
                for section in ("dependencies", "devDependencies", "optionalDependencies", "overrides", "resolutions"):
                    deps = obj.get(section)
                    if isinstance(deps, dict) and "axios" in deps:
                        val = str(deps["axios"])
                        if any(bad in val for bad in BAD_AXIOS_VERSIONS):
                            scanner.add("PKG002", "CRITICAL", "Known-bad axios version referenced", f"{section}.axios={val}", location=path)

        if re.search(r'axios@.*\b(1\.14\.1|0\.30\.4)\b', text):
            scanner.add("PKG002", "CRITICAL", "Known-bad axios version referenced in lockfile", "Lockfile contains known-bad axios version", location=path)
        if re.search(r'"version"\s*:\s*"(1\.14\.1|0\.30\.4)"', text) and "axios" in lowered:
            scanner.add("PKG002", "CRITICAL", "Known-bad axios version in JSON lockfile", "JSON lockfile contains known-bad axios version", location=path)


def scan_suspicious_artifacts(scanner: Scanner) -> None:
    cutoff = time.time() - (scanner.args.recent_days * 86400)
    for root in download_locations(scanner.platform):
        if not root.exists():
            continue
        for path in iter_files(scanner, [root], max_depth=4):
            name_lower = path.name.lower()
            if path.suffix.lower() in {".exe", ".msi", ".zip", ".7z", ".rar", ".tar", ".gz"}:
                if any(pattern in name_lower for pattern in SUSPICIOUS_LEAK_PATTERNS) or ("claude" in name_lower and any(x in name_lower for x in ("leak", "source"))):
                    recent = False
                    try:
                        recent = path.stat().st_mtime >= cutoff
                    except Exception:
                        pass
                    scanner.add(
                        "HOST001",
                        "CRITICAL" if recent else "WARNING",
                        "Suspicious recent download/archive",
                        f"Artifact name matches lure pattern; recent={recent}",
                        location=path,
                    )


def scan_linux_persistence(scanner: Scanner) -> None:
    suspicious = re.compile(r"(curl|wget|base64\s+-d|/dev/tcp/|(?:bash|sh)\s+-c.*(?:curl|wget|base64|/dev/tcp/)|python\s+-c.*(?:urllib|socket|base64)|ncat?\s+.*-e\s+|socat\s+.*EXEC:)", re.I)
    exec_prefixes = ("ExecStart=", "ExecStartPre=", "ExecStartPost=", "ExecStop=", "ExecReload=")
    cron_like = re.compile(r"^(?:@\w+|(?:\S+\s+){4,5}\S+)")
    for root in linux_systemd_paths() + linux_cron_paths():
        if root.is_dir():
            paths = list(iter_files(scanner, [root], max_depth=3))
        else:
            paths = [root] if root.exists() else []
        for path in paths:
            text = scanner.safe_read_text(path)
            if not text:
                continue
            for line in text.splitlines():
                stripped = line.strip()
                candidate = stripped.startswith(exec_prefixes) or bool(cron_like.match(stripped))
                if candidate and suspicious.search(stripped):
                    scanner.add("HOST002", "WARNING", "Suspicious Linux persistence content", "Command pattern found in startup/service/cron content", location=path, evidence=redact_line(stripped))
                    break


def scan_windows_registry_run(scanner: Scanner) -> None:
    if winreg is None:
        return
    keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    suspicious = re.compile(r"(powershell|cmd\.exe|wscript|cscript|rundll32|mshta|curl|wget)", re.I)
    for hive, subkey in keys:
        try:
            key = winreg.OpenKey(hive, subkey)
        except Exception:
            continue
        try:
            count = winreg.QueryInfoKey(key)[1]
            for idx in range(count):
                name, value, _typ = winreg.EnumValue(key, idx)
                if suspicious.search(str(value)):
                    scanner.add("HOST003", "WARNING", "Suspicious Windows Run/RunOnce entry", f"{subkey} -> {name}", location=subkey, evidence=redact_line(str(value)))
        finally:
            try:
                winreg.CloseKey(key)
            except Exception:
                pass


def scan_windows_startup_and_tasks(scanner: Scanner) -> None:
    suspicious = re.compile(r"(powershell|cmd\.exe|wscript|cscript|rundll32|mshta|curl|wget|base64)", re.I)
    for root in windows_startup_paths() + windows_scheduled_task_paths():
        if not root.exists():
            continue
        for path in iter_files(scanner, [root], max_depth=6):
            text = scanner.safe_read_text(path)
            if text and suspicious.search(text):
                code = "HOST004" if "Tasks" in str(root) else "HOST005"
                title = "Suspicious scheduled task content" if code == "HOST004" else "Suspicious startup folder content"
                scanner.add(code, "WARNING", title, "Suspicious command pattern found", location=path, evidence=redact_line(text))


def scan_sensitive_files(scanner: Scanner, roots: List[Path]) -> None:
    direct_targets = [
        Path.home() / ".npmrc",
        Path.home() / ".git-credentials",
        Path.home() / ".aws/credentials",
        Path.home() / ".config/gh/hosts.yml",
        Path.home() / ".claude/settings.json",
        Path.home() / ".claude/settings.local.json",
    ]
    for path in direct_targets:
        text = scanner.safe_read_text(path)
        if not text:
            continue
        for provider, rx in KEY_PATTERNS.items():
            match = rx.search(text)
            if match:
                scanner.add("CRED001", "CRITICAL", f"{provider}-style credential pattern found in sensitive file", f"Sensitive credential material present in {path.name}", location=path, evidence=redact_line(match.group(0)))
        if path.name == ".npmrc" and re.search(r"_auth(Token)?\s*=", text, re.I):
            scanner.add("CRED002", "WARNING", "npm auth token material present", "Review .npmrc for exposed tokens", location=path)

    for path in iter_files(scanner, roots, max_depth=4):
        if path.name not in {".env", ".env.local", ".env.production", ".env.development", ".npmrc", ".git-credentials"}:
            continue
        text = scanner.safe_read_text(path)
        if not text:
            continue
        if re.search(r"ANTHROPIC_BASE_URL", text, re.I):
            scanner.add("CRED003", "WARNING", "ANTHROPIC_BASE_URL reference in env/config file", "Review for custom proxy or credential-bearing URL", location=path)
        for provider, rx in KEY_PATTERNS.items():
            match = rx.search(text)
            if match:
                scanner.add("CRED001", "CRITICAL", f"{provider}-style credential pattern found in repo/dev file", f"Credential-like content found in {path.name}", location=path, evidence=redact_line(match.group(0)))


def severity_rank(sev: str) -> int:
    return {"CRITICAL": 4, "WARNING": 3, "INFO": 2, "OK": 1}.get(sev, 0)


def summarize_text(scanner: Scanner, roots: List[Path]) -> str:
    findings = sorted(scanner.findings, key=lambda f: (-severity_rank(f.severity), f.code, f.location or ""))
    lines = []
    lines.append("=" * 80)
    lines.append("Claude / Dev Environment Triage Scan")
    lines.append("=" * 80)
    lines.append(f"Host: {platform.node()} | OS: {platform.platform()}")
    lines.append(f"Platform: {scanner.platform} | Roots: {len(roots)} | Repo roots: {len(scanner.repo_dirs)}")
    lines.append(f"Elapsed: {scanner.deadline.elapsed():.1f}s | Files seen: {scanner.stats.files_seen} | Files read: {scanner.stats.files_read}")
    if scanner.stop_reason:
        lines.append(f"Scan truncated: {scanner.stop_reason}")
    lines.append("")
    if not findings:
        lines.append("[OK] No findings.")
        return "\n".join(lines)

    for f in findings:
        loc = f" ({f.location})" if f.location else ""
        lines.append(f"[{f.severity}] {f.code} {f.title}{loc}: {f.detail}")
        if f.evidence:
            lines.append(f"    Evidence: {f.evidence}")
    lines.append("")
    crit = sum(1 for f in findings if f.severity == "CRITICAL")
    warn = sum(1 for f in findings if f.severity == "WARNING")
    info = sum(1 for f in findings if f.severity == "INFO")
    lines.append("-" * 80)
    lines.append(f"CRITICAL: {crit}")
    lines.append(f"WARNING : {warn}")
    lines.append(f"INFO    : {info}")
    lines.append("-" * 80)
    if crit:
        lines.append("Immediate actions:")
        lines.append("1. Isolate affected machines from secrets work and developer credential use.")
        lines.append("2. Rotate Anthropic and other developer credentials exposed on the host or in repos.")
        lines.append("3. Review suspicious startup/task/persistence findings before trusting the machine.")
        lines.append("4. Rebuild or reimage any machine that executed a fake leak binary/repo or shows strong persistence indicators.")
    elif warn:
        lines.append("Follow-up actions:")
        lines.append("1. Review flagged config, history, and startup items.")
        lines.append("2. Confirm Claude and dependencies are up to date on each machine.")
        lines.append("3. Investigate any known-bad axios or plain-crypto-js findings in repo trees.")
    else:
        lines.append("No obvious exposure indicators found by this local read-only scan.")
    return "\n".join(lines)


def summarize_json(scanner: Scanner, roots: List[Path]) -> Dict[str, Any]:
    return {
        "tool": "claude_dev_triage_hardened",
        "version": 1,
        "host": {
            "node": platform.node(),
            "os": platform.platform(),
            "platform": scanner.platform,
        },
        "limits": {
            "max_files": scanner.args.max_files,
            "max_file_bytes": scanner.args.max_file_bytes,
            "max_runtime": scanner.args.max_runtime,
            "recent_days": scanner.args.recent_days,
        },
        "scan": {
            "roots": [str(p) for p in roots],
            "repo_dirs": [str(p) for p in sorted(scanner.repo_dirs)],
            "elapsed_seconds": round(scanner.deadline.elapsed(), 3),
            "stop_reason": scanner.stop_reason,
            "stats": asdict(scanner.stats),
        },
        "findings": [f.to_dict() for f in sorted(scanner.findings, key=lambda f: (-severity_rank(f.severity), f.code, f.location or ""))],
        "summary": {
            "critical": sum(1 for f in scanner.findings if f.severity == "CRITICAL"),
            "warning": sum(1 for f in scanner.findings if f.severity == "WARNING"),
            "info": sum(1 for f in scanner.findings if f.severity == "INFO"),
            "ok": sum(1 for f in scanner.findings if f.severity == "OK"),
        },
    }


def run_scan(args: argparse.Namespace) -> int:
    scanner = Scanner(args)
    ordered_roots = [Path.cwd(), *[Path(p) for p in args.roots], *default_search_roots(scanner.platform)[1:]]
    roots = iter_existing_roots(ordered_roots)
    if not roots:
        roots = [Path.cwd(), Path.home()]

    check_optional_versions(scanner)
    check_environment(scanner)

    if not args.no_host_indicators:
        scan_history_and_shell(scanner)
        scan_sensitive_files(scanner, roots)
        scan_suspicious_artifacts(scanner)
        scan_claude_configs(scanner, roots)
        if scanner.platform == "windows":
            scan_windows_registry_run(scanner)
            scan_windows_startup_and_tasks(scanner)
        elif scanner.platform == "linux":
            scan_linux_persistence(scanner)

    if not args.no_repo_scan and not scanner.should_stop():
        find_repo_dirs(scanner, roots)
        scan_repo_indicators(scanner)
        scan_keys_in_files(scanner, roots)
        scan_lockfiles_for_axios(scanner, roots)

    if args.json or args.pretty_json:
        payload = summarize_json(scanner, roots)
        print(json.dumps(payload, indent=2 if args.pretty_json else None, sort_keys=False))
    else:
        print(summarize_text(scanner, roots))
    return 0


def main() -> int:
    args = parse_args()
    return run_scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
