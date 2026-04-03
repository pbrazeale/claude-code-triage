This file is a **defensive triage scanner**, not attacker code. It is built for the exact sort of moment you’re describing: after the Claude Code 2.1.88 source-map exposure, when organizations need to ask, “Did a developer machine touch anything suspicious, weaken Claude’s guardrails, or expose secrets?” Public reporting says version 2.1.88 accidentally exposed Claude Code source through a bundled source map, while Anthropic’s current changelog shows 2.1.91 on April 2, 2026. ThreatLabz also says attackers rapidly turned the incident into a lure, distributing fake “leaked Claude Code” repos and binaries that dropped Vidar and GhostSocks. ([The Hacker News][1])

I’m going to walk the file in order, with the mindset of a security researcher asking: **what hypothesis is each section testing, what evidence can it collect, and where are its blind spots?** The uploaded file I’m discussing is this one:

## What the script is trying to prove

At a high level, it is checking four things:

1. **Was Claude configured unsafely?**
   It looks for `bypassPermissions`, `--dangerously-skip-permissions`, hooks, MCP servers, and `ANTHROPIC_BASE_URL`. That maps directly to real control surfaces in Claude Code’s settings and MCP model. Anthropic’s docs confirm `defaultMode` can be set to `bypassPermissions`, `skipDangerousModePermissionPrompt` exists, and MCP clients are responsible for tool-call confirmation. ([Claude API Docs][2])

2. **Did a machine touch suspicious “leaked Claude Code” artifacts?**
   That is why it hunts for filenames like `ClaudeCode_x64.exe`, “claude code leaked,” and similar lure strings. That lines up with ThreatLabz’s report of a malicious archive named along those lines that dropped Vidar and GhostSocks. ([Zscaler][3])

3. **Did a repo or dependency tree pick up known bad indicators?**
   It checks for suspicious git remotes, `plain-crypto-js`, and specific Axios versions. The logic is clearly trying to catch supply-chain fallout around the public leak window. Public reporting also warned about typosquatting and a trojanized Axios incident around March 31, 2026. ([The Hacker News][1])

4. **Are there host-level persistence or credential exposure signs?**
   It scans shell history, startup files, cron/systemd, Windows Run keys, `.env`, `.npmrc`, `.aws/credentials`, and similar locations. That is the right instinct because Claude Code is an agentic tool that can read files, edit files, and run commands, so a compromised or trojanized workflow matters at the workstation level, not just inside one repo. ([Anthropic][4])

## Lines 1–20: bootstrap and platform support

- **Line 1**: `#!/usr/bin/env python3`
  Standard shebang; lets Unix-like systems run it as an executable script.

- **Line 2**: `from __future__ import annotations`
  Keeps type hints from being evaluated immediately. Harmless; mostly cleanliness and compatibility.

- **Lines 4–16**: imports
  These tell you the tool is local, filesystem-centric, regex-heavy, JSON-aware, and capable of **optional subprocess execution**. That last part matters for security review: even though the script markets itself as read-only, it does have a controlled path to run binaries later.

- **Lines 18–21**: conditional `winreg` import
  This is the cross-platform tell. On Windows it can inspect Run/RunOnce persistence; on Linux/macOS it degrades safely. Good design.

Security read: nothing here is dangerous on its own, but line 10 (`subprocess`) is the import I’d circle immediately because any “read-only” claim lives or dies on how that gets used later.

## Lines 23–71: the threat model is encoded in constants

This block is where the author hardcodes their working assumptions.

- `BAD_AXIOS_VERSIONS = {"1.14.1", "0.30.4"}`
  This is a narrow IOC-style detector. Good for triage; fragile over time.

- `CLAUDE_FIXED_FOR_RCE = (1, 0, 105)`

- `CLAUDE_FIXED_FOR_BASE_URL = (2, 0, 65)`

- `LEAKED_PACKAGE_VERSION = (2, 1, 88)`

  These are important because they drive later severity calls. `2.1.88` is consistent with public reporting on the leaked package version. The other two thresholds may be true, but I could not verify them directly from current official Anthropic release pages, so I would treat them as **investigator heuristics**, not ground truth. ([The Hacker News][1])

- `TEXT_FILE_EXTS`, `LOCKFILE_NAMES`, `CONFIG_FILE_NAMES`, `SENSITIVE_FILE_NAMES`
  These define the observable surface. Translation: “I am only going to examine text-like files, common dependency manifests, common Claude config files, and obvious secret containers.”

- `SUSPICIOUS_LEAK_PATTERNS`
  This is basically a lure dictionary. It exists because the immediate post-leak risk is not just exploitation of Anthropic; it is **social engineering against developers**. That is exactly what ThreatLabz reported. ([Zscaler][3])

- `KEY_PATTERNS`
  Regexes for Anthropic, OpenAI, and GitHub-style credentials. Good for basic triage; incomplete for real enterprise coverage.

- `DEFAULT_DANGEROUS_HISTORY_PATTERNS`
  These are excellent from a responder’s perspective:
  - `--dangerously-skip-permissions`
  - `bypassPermissions`
  - `ANTHROPIC_BASE_URL`
  - `claude.*(?:curl|wget).*(?:leak|source)`

  This is the clearest statement of the script’s threat thesis: **unsafe agent mode, traffic redirection, or developer curiosity around “leaked source” may have created compromise opportunities.** Anthropic’s docs confirm `bypassPermissions` and the dangerous-mode prompt behavior are real settings. ([Claude API Docs][2])

Security read: this block is thoughtful, but it is **IOC-driven**, not behaviorally rich. Great for first-pass hunting; weak against renamed lures, alternate tokens, or new package names.

## Lines 75–170: findings, stats, timer, scanner state

This is the scanner’s bookkeeping core.

- `Finding` dataclass
  Each hit gets a code, severity, title, detail, optional location, optional evidence.

- `ScanStats` dataclass
  Tracks operational limits: files seen, read, skipped, time exceeded, etc.

- `Deadline`
  Prevents the scanner from going feral on huge disks. For incident response, this matters; you want bounded blast radius and predictable runtime.

- `Scanner.__init__`
  Stores args, findings, stats, platform, repo dirs, stop reason, and a dedup set.

- `Scanner.add(...)`
  Deduplicates by `(code, location, detail)`. Good: reduces noisy repeated hits.

- `Scanner.should_stop()`
  Enforces `max_runtime` and `max_files`.

- `Scanner.safe_read_text()` / `safe_read_json()`
  Quietly fail on unreadable files and skip oversized files.

Security read: this is clean. The main blind spot is that **size caps and silent failures reduce visibility**. If a malicious artifact is large, binary, locked, or permission-protected, the scanner may miss it without telling you much beyond skipped counts. That is acceptable for a safe triage tool, but not enough for deep forensics.

## Lines 173–199: platform detection and CLI flags

This is the operator interface.

- `detect_platform()`
  Normalizes to `windows` or `linux`.

- `parse_args()`
  Defines the scanner’s command-line controls.

The important flags:

- `--json`, `--pretty-json`
  Good for fleet aggregation and SIEM-style ingestion.

- `--max-files`, `--max-file-bytes`, `--max-runtime`, `--recent-days`
  Bound the scan.

- `--claude-bin`, `--npm-bin`, `--git-bin`
  These are the hardening move. Instead of trusting PATH, the caller must provide absolute paths for optional execution.

- `--no-host-indicators`, `--no-repo-scan`
  Let you split workstation triage from repo triage.

Security read: this is one of the strongest parts of the file. It directly addresses the classic responder mistake of accidentally running attacker-controlled binaries from an untrusted PATH.

## Lines 200–399: roots, filesystem traversal, and skip logic

This block determines **where** the scanner looks.

- `iter_existing_roots()`
  Resolves and deduplicates scan roots.

- `default_search_roots()`
  Starts with `Path.cwd()` and then common developer folders like `code`, `src`, `projects`, `repos`, `Documents`, `Desktop`.

  This is exactly right for this incident. In the real world, developers clone shady repos into “somewhere under home.”

- `download_locations()`
  Adds `Downloads`, `Desktop`, and on Linux `/tmp`, `/var/tmp`. This is aimed squarely at lure installers and archives.

- `history_paths()` / `shell_rc_paths()` / `claude_config_candidates()`
  These functions are threat-model gold. They encode the places where unsafe commands, persistence, and agent settings actually live.

- `linux_systemd_paths()`, `linux_cron_paths()`, `windows_startup_paths()`, `windows_scheduled_task_paths()`
  These define host persistence surfaces.

- `should_skip_dir()`
  Skips bulky/noisy paths like `.git/objects`, `.cache`, `venv`, `dist`, `build`, `__pycache__`.

- `iter_tree()` / `iter_files()`
  The actual recursive walkers. They enforce depth limits and global stop conditions.

Security read: strong practical IR design. The main weakness is **depth limits and skip lists**. A determined attacker can hide outside these assumptions. Also, `iter_files()` increments the global file counter across multiple independent scan phases, so a very large early phase can starve later checks.

## Lines 400–460: redaction and version parsing

This is the “don’t leak more while investigating” layer.

- `redact_token()`
  Masks Anthropic/OpenAI/GitHub token-like strings and some password/AWS patterns.

- `redact_url()`
  Preserves scheme, host, and basename while hiding most path content.

- `redact_line()`
  Applies token and URL redaction and trims evidence length.

- `parse_version()` / `version_lt()`
  Minimal semver-ish helpers.

- `safe_exec()`
  This is the critical safety control:
  - refuses absent path
  - refuses non-absolute path
  - refuses nonexistent/non-file path
  - runs with timeout
  - reports errors as findings instead of crashing

Security read: this is careful. But remember: **if you pass a compromised binary by absolute path, the script will still execute it.** Absolute path is trust scoping, not trust verification.

## Lines 462–523: optional version checks and environment inspection

This is the only place the script intentionally runs external binaries.

- `check_optional_versions()`
  If `--claude-bin` is supplied, it runs `claude --version`.
  If `--npm-bin` is supplied, it runs `npm list -g @anthropic-ai/claude-code --depth=0`.
  If `--git-bin` is supplied, it runs `git --version`.

  Then it:
  - records informational version findings
  - compares Claude version to the hardcoded thresholds
  - flags exact `2.1.88`

Security read:

- Good: tool execution is opt-in and absolute-path gated.

- Bad: the hardcoded “fixed version” thresholds are not self-documenting and not cited in-code.

- Important nuance: flagging `2.1.88` as a warning makes sense because public reporting tied that version to the source-map exposure, but its presence alone is not proof of compromise. ([The Hacker News][1])

- `check_environment()`
  Looks for `ANTHROPIC_BASE_URL` in the current environment and marks it `CRITICAL` if present.

Security read: this is directionally smart, because Anthropic’s tooling does support custom gateways and `ANTHROPIC_BASE_URL` appears in official changelog/settings contexts. But the severity is arguably too blunt; plenty of legitimate enterprises use approved proxies. A better version would distinguish:

- approved corporate gateway
- localhost dev proxy
- unknown external host ([Claude API Docs][5])

## Lines 524–597: history scraping and JSON config introspection helpers

This is where the script starts building behavioral evidence.

- `scan_history_and_shell()`
  Reads shell histories and startup files, then searches for:
  - dangerous Claude flags
  - `bypassPermissions`
  - `ANTHROPIC_BASE_URL`
  - suspicious `claude ... curl|wget ... leak|source`
  - credential regex hits

  This is exactly what I’d want after the leak: “Did the user fetch a fake repo or set unsafe flags while experimenting?”

- `is_meaningful_scalar()` / `is_real_mcp_server_config()` / `extract_real_mcp_servers()` / `walk_json()`
  These helpers decide whether an MCP server entry is substantive and recursively enumerate JSON config content.

Security read: the MCP logic matters because Anthropic docs make clear MCP can expose Claude tools and that confirmation handling depends on the client. Also, Anthropic’s own help docs warn that MCP connections can still allow communication even when normal network egress is disabled. That is why a triage scanner should care about MCP presence at all. ([Claude API Docs][6])

## Lines 598–646: config analysis for Claude-specific risk

This is one of the most valuable sections.

- `inspect_json_like_config()`
  Reads JSON-like config and flags:
  - `anthropic_base_url`
  - `defaultMode == bypassPermissions`
  - `skipDangerousModePermissionPrompt == true`
  - hook definitions
  - configured MCP servers

- It also falls back to regex scanning if the JSON cannot be parsed.

Why these checks matter:

- Anthropic docs explicitly document `bypassPermissions` and `skipDangerousModePermissionPrompt`. Those are real trust-boundary reducers. ([Claude API Docs][2])

- Hooks can run custom commands or HTTP calls; official docs even document allowlists for hook URLs and env vars. That means hooks are part of the organization’s attack surface, not just a convenience feature. ([Claude API Docs][2])

- MCP servers widen the agent’s capability surface and may create side channels even when standard network egress is restricted. ([Claude API Docs][6])

- `scan_claude_configs()`
  Checks standard Claude config locations plus `.claude/`, `.claude.json`, and `.mcp.json` under scan roots.

Security read: excellent prioritization. The biggest limitation is false positives: **hooks and MCP servers are not malicious by default**. They are only interesting because, in this incident, attackers gained insight into internal agent behavior and users may be tempted to try unofficial forks or modified configs.

## Lines 647–747: repo discovery and supply-chain indicators

This block turns from host triage to repo triage.

- `parse_git_config()`
  Extracts remote URLs from `.git/config`.

- `find_repo_dirs()`
  Detects repos by `.git` directory or gitfile.

- `scan_repo_indicators()`
  Flags:
  - repo paths with lure-like names
  - remotes containing “claude” + “leak/source”
  - remotes with embedded credentials

This is clever because a suspicious remote URL is strong evidence of developer curiosity turning into supply-chain risk.

- `scan_keys_in_files()`
  Searches text/config/lock/sensitive files for token-like patterns.

- `scan_lockfiles_for_axios()`
  Hunts for:
  - `plain-crypto-js` in `node_modules` or lockfiles
  - hardcoded bad Axios versions in `package.json` and lockfiles
  - presence of `bun.lockb`

Security read: this section is clearly shaped by the immediate post-leak panic around package and dependency risk. Public reporting and third-party research both describe typosquatting/dependency-confusion concerns and a trojanized Axios event in the same window. ([The Hacker News][1])

The weakness: this is still **point-in-time IOC logic**. If attackers rename packages tomorrow, this scanner will not know.

## Lines 748–867: suspicious artifacts, persistence, and sensitive files

This is the endpoint-compromise part.

- `scan_suspicious_artifacts()`
  Looks in Downloads/Desktop/tmp-ish locations for `.exe`, `.msi`, `.zip`, `.7z`, `.rar`, `.tar`, `.gz` with lure-like names. Recent ones are `CRITICAL`, older ones `WARNING`.

This is directly aligned with ThreatLabz’s observation of a malicious “Claude Code - Leaked Source Code” archive containing `ClaudeCode_x64.exe`. ([Zscaler][3])

- `scan_linux_persistence()`
  Parses service/cron content for suspicious patterns like:
  - `curl`, `wget`
  - `base64 -d`
  - `/dev/tcp/`
  - `bash -c` or `python -c` download/socket patterns
  - `nc -e`, `socat EXEC:`

This is reasonable heuristic hunting for persistence.

- `scan_windows_registry_run()`
  Checks standard Run/RunOnce registry keys for suspicious command interpreters or LOLBins.

- `scan_windows_startup_and_tasks()`
  Searches startup folders and scheduled task content for suspicious command patterns.

- `scan_sensitive_files()`
  Reads:
  - `~/.npmrc`
  - `~/.git-credentials`
  - `~/.aws/credentials`
  - `~/.config/gh/hosts.yml`
  - Claude settings files
    Then looks for token patterns and `_authToken`-style npm auth material.

Security read: this is the right place to end up, because once a fake Claude-related artifact has been run, the question is no longer “was Claude unsafe?” It becomes “did the workstation gain persistence or lose secrets?”

## Lines 868–991: severity ranking, summaries, orchestration

This is the reporting and control plane.

- `severity_rank()`
  Orders findings by severity.

- `summarize_text()`
  Prints a human-readable incident report:
  - host/platform
  - roots and repo count
  - elapsed/files seen
  - findings with evidence
  - follow-up actions

Notably, if there are criticals, it recommends:

1. isolate machines from secrets work
2. rotate credentials
3. inspect persistence findings
4. rebuild/reimage if fake leak binaries/repos were executed

That is exactly the right responder posture.

- `summarize_json()`
  Produces stable machine-readable output suitable for aggregation.

- `run_scan()`
  This is the execution order:
  1. build scanner
  2. assemble roots, always preferring `cwd`
  3. optional binary version checks
  4. environment check
  5. host indicators
  6. repo scan
  7. emit text or JSON

- `main()` and `if __name__ == "__main__":`
  Standard CLI entrypoint.

Security read: the orchestration is sane. The one thing I’d change for enterprise automation is the exit code: it always returns `0`. That makes it harder to gate CI or endpoint workflows on critical findings.

## The strongest parts of the file

From a responder’s perspective, the best decisions here are:

- It **does not trust PATH** for `claude`, `npm`, or `git`; execution is opt-in and absolute-path only.
- It **redacts evidence** before printing it, reducing secondary secret leakage.
- It covers both **repo indicators** and **host indicators**.
- It prioritizes the exact real-world danger zone after the leak: fake repos, dangerous permission modes, hook/MCP widening, credential exposure, and persistence.
- It outputs **JSON** for fleet triage.

## The biggest blind spots

This is where I’d push harder, as a security researcher:

- The version thresholds for `1.0.105` and `2.0.65` are **hardcoded but not sourced**. I would not use them as authoritative without independent verification.
- `ANTHROPIC_BASE_URL` being `CRITICAL` is too coarse. Many orgs use legitimate gateways.
- Token regexes are narrow and miss many real secret formats.
- The scanner is mostly **text and config hunting**. It does not do process inspection, network connection review, executable hashing, binary YARA, browser download history, or shell alias hijack analysis.
- IOC coverage is time-sensitive. Hardcoded lure names and package names will age.
- It does not validate signatures or hashes for the trusted binaries you pass in.
- It always exits `0`, so it is not yet ideal for automated policy enforcement.
- It treats hooks and MCP servers as warning-worthy on presence alone; that is good for awareness, but it will create benign noise in mature orgs.

## What this file says about the new organizational threat

The source leak itself was bad, but the **organizational threat is the second-order effect**:

- developers searching for or running unofficial Claude forks/installers;
- dependency confusion and typosquatting around internal or newly exposed package names;
- attackers learning how the agent is wired and then crafting more targeted prompt-injection, persistence, or exfil paths;
- unsafe configuration drift (`bypassPermissions`, hooks, MCP, custom base URLs);
- workstation compromise leading to token theft and lateral movement. ([Zscaler][3])

That is exactly why this script spends so much time on **history, startup files, configs, remotes, Downloads, and secrets** instead of obsessing over the leak artifact alone. The author understands the real problem: once developers get curious, the enterprise risk moves from “Anthropic leaked code” to **“our people may run the wrong thing on privileged machines.”**

If you want, I’ll do a second pass that annotates the file with **inline comments for every function and major line block**, like a researcher’s reviewed edition.

[1]: https://thehackernews.com/2026/04/claude-code-tleaked-via-npm-packaging.html "Claude Code Source Leaked via npm Packaging Error, Anthropic Confirms"
[2]: https://docs.anthropic.com/en/docs/claude-code/settings "Claude Code settings - Claude Code Docs"
[3]: https://www.zscaler.com/blogs/security-research/anthropic-claude-code-leak "Anthropic Claude Code Leak | ThreatLabz"
[4]: https://www.anthropic.com/engineering/claude-code-best-practices?utm_source=chatgpt.com "Claude Code overview - Claude Code Docs"
[5]: https://docs.anthropic.com/en/release-notes/claude-code "claude-code/CHANGELOG.md at main · anthropics/claude-code · GitHub"
[6]: https://docs.anthropic.com/en/docs/claude-code/mcp "Connect Claude Code to tools via MCP - Claude Code Docs"
