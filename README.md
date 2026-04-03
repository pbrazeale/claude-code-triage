# Claude / Dev Environment Triage Scanner

A defensive, read-only triage scanner for developer workstations and repository trees after the Claude Code leak / lure wave.

This repository is built to answer a practical incident-response question:

> Did a developer machine touch suspicious Claude-related artifacts, weaken local Claude Code safeguards, expose credentials, or pick up persistence indicators?

The codebase is intentionally narrow in scope. It is a **triage tool**, not a forensic suite, not an EDR replacement, and not an automated remediation workflow.

## Repository layout

```text
.
├── claude_triage_hardened.py   # Cross-platform scanner; core logic
├── run-linux-triage.sh         # Linux wrapper; writes JSON + text reports
└── docs/
    ├── claude_triage_hardened.md
    ├── run-linux-triage.md
    └── README.md
```

## What this codebase contains

### `claude_triage_hardened.py`
The main scanner.

It performs a bounded, read-only scan of common developer paths and host-level persistence locations, then emits either:

- a human-readable text summary; or
- structured JSON with stable finding codes.

The scanner is designed around a few core ideas:

- **Do not trust PATH by default for optional tool execution.** Any optional `claude`, `npm`, or `git` version checks require explicit binary paths.
- **Scan both the host and the repo surface.** The risk model includes developer workstations, shell history, Claude config drift, suspicious downloads, repo remotes, lockfiles, and obvious secret-bearing files.
- **Redact before printing.** Evidence is trimmed and token-like material is masked before it is written to output.
- **Stay bounded.** Runtime, file count, and file-size limits prevent the tool from becoming an unbounded crawl.

### `run-linux-triage.sh`
A convenience wrapper for Linux operators.

It runs the Python scanner twice:

1. once with `--pretty-json` to write a machine-readable artifact;
2. once in default text mode to write a human-readable summary.

This is meant for field use: hand the wrapper to a Linux developer, have them run it locally, and collect both outputs.

## Threat model the scanner is built around

The scanner is optimized for the immediate post-leak organizational risks, including:

- developers downloading or cloning fake “leaked Claude Code” lures;
- unsafe Claude Code configuration drift such as `bypassPermissions` or dangerous-mode suppression;
- suspicious `ANTHROPIC_BASE_URL` usage;
- exposed credentials in shell history, env files, or common developer credential stores;
- suspicious repo indicators such as leak-themed paths or remotes;
- host persistence indicators in cron, systemd, startup folders, or Windows Run keys;
- known suspicious dependency markers currently hardcoded into the scanner.

This design makes the tool useful for **rapid triage** after a security incident, but it also means some checks are intentionally heuristic and time-sensitive.

## What the scanner checks

At a high level, the scanner looks for:

- `ANTHROPIC_BASE_URL` in the current environment;
- Claude config files and repo-local Claude config files;
- dangerous shell / history / profile patterns;
- hook definitions and configured MCP servers in Claude-related config;
- credential-like patterns in common sensitive files and repo/dev files;
- suspicious recent downloads and leak-themed artifacts;
- repo discovery, suspicious remote URLs, and leak-themed repo names;
- known-bad Axios versions and `plain-crypto-js` references;
- Linux persistence locations such as systemd, autostart, and cron;
- Windows persistence locations such as Run / RunOnce keys, Startup folders, and scheduled task files.

## What the scanner does **not** do

A clean run is **not** proof of a clean machine.

This repository does **not** currently provide:

- process inspection;
- live network connection analysis;
- executable hashing or signature verification;
- browser download history analysis;
- YARA scanning;
- memory forensics;
- automated containment or remediation.

Treat the output as a prioritization aid for responders, not a final verdict.

## How the pieces fit together

### Normal execution path

On Linux, you can invoke the scanner directly:

```bash
python3 ./claude_triage_hardened.py --pretty-json > triage.json
python3 ./claude_triage_hardened.py > triage.txt
```

Or use the wrapper:

```bash
chmod +x ./run-linux-triage.sh
./run-linux-triage.sh
```

The wrapper:

- resolves its own directory;
- chooses a Python interpreter;
- creates a timestamped output directory;
- runs the scanner twice;
- writes one JSON file and one text file.

### Optional trusted-binary checks

The scanner can optionally execute trusted binaries to collect version information:

```bash
python3 ./claude_triage_hardened.py \
  --claude-bin /absolute/path/to/claude \
  --npm-bin /absolute/path/to/npm \
  --git-bin /absolute/path/to/git
```

These checks are **opt-in**. The scanner deliberately does not execute external tools by default.

## Output model

The scanner supports two main output modes:

### Text output
A responder-friendly summary sorted by severity, including:

- host and platform details;
- scan limits and stop conditions;
- findings with codes, titles, locations, and optional redacted evidence;
- immediate follow-up guidance.

### JSON output
A machine-readable report designed for fleet aggregation, including:

- host metadata;
- scan roots and discovered repo directories;
- execution limits and stats;
- stable finding codes;
- per-severity summary counts.

This is the mode to use if you want to rank workstations across an incident by severity or by finding code.

## Common usage

### Linux

```bash
python3 ./claude_triage_hardened.py --pretty-json > triage.json
python3 ./claude_triage_hardened.py > triage.txt
```

### Linux wrapper

```bash
./run-linux-triage.sh
```

### Windows

```powershell
python .\claude_triage_hardened.py --pretty-json > triage.json
python .\claude_triage_hardened.py > triage.txt
```

### Useful scan bounds

```bash
--max-files 40000
--max-file-bytes 2000000
--max-runtime 180
--recent-days 30
```

## Security notes

A few design choices matter for operators:

- The Python scanner is more defensive than the Linux wrapper when it comes to executable trust.
- The wrapper defaults to `python3` from `PATH`, which is convenient but weaker than requiring an absolute interpreter path on a suspect host.
- Findings involving hooks, MCP servers, or `ANTHROPIC_BASE_URL` are not automatically malicious; they are triage signals that need human review.
- Some findings are IOC-driven and will age over time; maintaining this repo means updating those heuristics as the threat picture changes.

## Extending the codebase

Good next improvements would include:

- explicit non-zero exit codes for critical findings;
- better differentiation between legitimate and suspicious `ANTHROPIC_BASE_URL` values;
- broader secret detectors;
- hashing or signature checks for optional binaries;
- single-pass generation of both JSON and text output from one scan;
- deeper host telemetry integration.

## Documentation

For deeper explanation and security-review context, see:

- [`/docs/claude_triage_hardened.md`](/docs/claude_triage_hardened.md) — detailed walkthrough of the Python scanner, its threat model, strengths, and blind spots.
- [`/docs/run-linux-triage.md`](/docs/run-linux-triage.md) — line-by-line analysis of the Linux wrapper and its operational trust assumptions.
- [`/docs/README.md`](/docs/README.md) — prior compact operator-facing README for quick usage and rollout guidance.

## Bottom line

This repository is best understood as a **defensive incident-triage utility for developer environments**.

It helps responders answer, quickly and safely:

- Did this workstation interact with suspicious Claude-related artifacts?
- Was Claude configured in a riskier-than-intended way?
- Are there obvious credential or persistence indicators worth escalating?
- Which machines should responders investigate first?

That is the right job for this codebase. It should stay focused on that job.
