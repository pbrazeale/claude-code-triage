This file is **not the scanner itself**; it is a **thin Bash launcher** that runs the hardened Python triage tool twice and saves the results in two formats. In incident-response terms, this is the **operator convenience wrapper** around the real scanner.

In the context of the Claude Code 2.1.88 source-map exposure and the follow-on malicious “leaked Claude Code” lures that dropped Vidar and GhostSocks, this wrapper matters because it defines **how responders actually invoke the triage** on a Linux host. The public reporting around the incident is what makes the surrounding workflow security-relevant here, not because this shell script is malicious, but because wrapper scripts can quietly reintroduce trust problems the Python scanner tried to avoid. ([Claude API Docs][1])

## What it does at a glance

This script:

- finds the directory it lives in;
- decides which Python binary to use;
- creates an output folder;
- builds timestamped output filenames;
- runs `claude_triage_hardened.py` once for pretty JSON output;
- runs it a second time for human-readable text output;
- prints where the files were written.

That is all. No scanning logic lives here. No persistence logic. No network activity. No deletion. No privilege escalation. It is a wrapper.

## Line by line

### Line 1

```bash
#!/usr/bin/env bash
```

This tells the OS to run the file with `bash` found via `env`. It is the standard portable shebang for a Bash script. From a security perspective, it means the script depends on the environment’s ability to resolve `bash` correctly. On a normal Linux workstation, that is fine; on a compromised host, even basic interpreter resolution is part of the trust chain.

### Line 2

```bash
set -euo pipefail
```

This is a strong defensive Bash pattern.

- `-e`: exit on error;
- `-u`: error on unset variables;
- `-o pipefail`: fail pipelines if any command in the pipeline fails.

Security read: this is good. It reduces silent failure during triage. If the Python scan fails, the wrapper stops instead of pretending the run succeeded. For IR work, that matters because false confidence is dangerous.

### Line 4

```bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
```

This resolves the directory where the shell script itself lives.

Why that matters: the wrapper wants to call `claude_triage_hardened.py` from the **same folder** as the wrapper, not from the current working directory. That is the right design because it avoids “I ran the wrapper from somewhere else and accidentally picked up the wrong Python file.”

Security read: this is a trust-anchor decision. The script is saying, “use my sibling Python scanner.” Good instinct.

### Line 5

```bash
PYTHON_BIN="${PYTHON_BIN:-python3}"
```

This sets `PYTHON_BIN` to either:

- the existing environment variable `PYTHON_BIN`, if the user already set it; or
- `python3`, by default.

Operationally, this is flexible. Security-wise, this is the weakest line in the file.

Why? Because the Python scanner itself was careful to avoid blindly executing tools from an untrusted `PATH`. This wrapper is looser: if `PYTHON_BIN` is not set, it falls back to plain `python3`, which gets resolved from the current `PATH`. If the host’s PATH is poisoned, aliased, or otherwise manipulated, the wrapper could launch the wrong interpreter.

So as a researcher, I would call this out clearly:

**The Python scanner hardened optional binary execution; this wrapper partially gives that hardening back.**

That does not make it malicious. It does make it a little less trustworthy on a potentially compromised machine.

### Line 6

```bash
OUT_DIR="${OUT_DIR:-$PWD/triage-output}"
```

This sets the output directory:

- use `OUT_DIR` from the environment if already set;
- otherwise default to `./triage-output` under the current working directory.

Operationally, this is convenient.

Security read:

- good: results are written to a predictable local location;
- mild concern: because it defaults to `$PWD`, the output location depends on where the responder ran it from;
- mild concern: if run inside a repo, the triage outputs could land inside that repo unless ignored properly.

That is not a breach risk by itself, but in real organizations it can create evidence-handling mistakes.

### Line 7

```bash
STAMP="$(date +%Y%m%d-%H%M%S)"
```

Creates a timestamp like `20260403-104500`.

Purpose: prevent overwriting previous triage runs and make artifacts sortable.

Security read: good responder ergonomics. Timestamped outputs are what you want in an incident workflow.

### Line 8

```bash
HOST="$(hostname 2>/dev/null || echo unknown-host)"
```

Gets the host name. If `hostname` fails, it falls back to `unknown-host`.

Purpose: include the machine name in output filenames so you can collect triage files from multiple developer workstations without collisions.

Security read: smart for fleet triage. After the Claude Code leak, the real organizational problem is rarely one machine; it is “which subset of dev boxes touched the lure, updated on the bad day, or weakened local controls?” Public reporting on the incident specifically emphasizes workstation compromise and supply-chain fallout around the leak window. ([Zscaler][2])

### Line 9

```bash
mkdir -p "$OUT_DIR"
```

Creates the output directory if it does not already exist.

`-p` means no error if it already exists.

Security read: standard and safe. No issue here.

### Lines 11–12

```bash
JSON_OUT="$OUT_DIR/${HOST}-claude-triage-${STAMP}.json"
TEXT_OUT="$OUT_DIR/${HOST}-claude-triage-${STAMP}.txt"
```

Builds two output filenames.

Example:

- `blowfish-claude-triage-20260403-104500.json`
- `blowfish-claude-triage-20260403-104500.txt`

This is the wrapper’s whole mission: produce both machine-readable and human-readable artifacts.

Security read: excellent for incident response. JSON is for aggregation; text is for humans.

### Line 14

```bash
"$PYTHON_BIN" "$SCRIPT_DIR/claude_triage_hardened.py" --pretty-json "$@" > "$JSON_OUT"
```

This is the first real action.

It runs the Python scanner with:

- the selected Python interpreter;
- the sibling file `claude_triage_hardened.py`;
- the extra flag `--pretty-json`;
- any extra arguments passed into the shell wrapper (`"$@"`);
- and redirects stdout into the JSON output file.

A few important observations:

1. **It executes the scanner, not just shells out blindly.**
   The scanner path is pinned relative to `SCRIPT_DIR`, which is good.

2. **It passes through all user arguments untouched.**
   So if you invoke:

   ```bash
   ./run-linux-triage.sh --max-runtime 30 --no-repo-scan
   ```

   those flags go straight to the Python script.

3. **It captures stdout only.**
   If the Python tool writes errors to stderr, they will still appear in the terminal unless the script exits first due to `set -e`.

4. **The JSON run and text run are separate full scans.**
   That means it scans the machine twice.

Security read: that last point matters. This is not “one scan, two formats.” It is **two independent executions**. On a large developer workstation, that means more disk walking, more time, and slightly more race-condition exposure if files are changing during the run. It is acceptable for convenience, but not optimal.

### Line 15

```bash
"$PYTHON_BIN" "$SCRIPT_DIR/claude_triage_hardened.py" "$@" > "$TEXT_OUT"
```

This runs the same Python scanner a second time, but without `--pretty-json`, so the scanner emits its default human-readable summary text instead.

Security read: still safe, but redundant. A more polished design might run once in JSON mode and then render text from the JSON artifact, rather than re-scanning the machine.

As written, though, this is simple and reliable.

### Lines 17–18

```bash
echo "Wrote: $JSON_OUT"
echo "Wrote: $TEXT_OUT"
```

This prints where the artifacts were saved.

Operationally, this gives the responder something copy-pasteable when collecting triage results across hosts.

Security read: no problem here.

## Security researcher’s assessment

This wrapper is **boring in the good way**. It is not doing anything sneaky. It is an operator helper.

But from a breach-investigation perspective, I would highlight three things.

### 1. The biggest trust weakness is `PYTHON_BIN`

The wrapper defaults to plain `python3` from PATH. On a normal machine, that is fine. On a suspected-compromised machine, it is weaker than ideal.

If I were hardening this for enterprise IR, I would prefer one of these:

- require an absolute interpreter path;
- resolve `python3` once and print the full path used;
- optionally hash the interpreter before use.

### 2. It runs the full scan twice

That is operationally simple, but from an IR standpoint it is wasteful and can slightly complicate reproducibility. If files change between the JSON and text runs, the two outputs might not match perfectly.

### 3. It inherits the environment

This is both useful and risky.

Useful because responders can set:

- `PYTHON_BIN`
- `OUT_DIR`

Risky because hostile environment tampering is a real post-compromise concern. In the current Claude Code incident landscape, that matters because the bigger story is not only the source-map leak, but the surrounding risk of trojanized tooling, malicious repos, and workstation compromise. ([Zscaler][2])

## What this file is really for in the breach context

The earlier Python file was the **analyst’s logic**.
This Bash file is the **field operator’s launcher**.

In a real organization responding to the Claude Code incident, this wrapper would be the thing you hand Linux developers and say:

“Run this on your workstation; send me the JSON and text outputs.”

That makes sense because current public reporting describes exactly the sort of risk this workflow is aimed at: developers searching for the leak, cloning suspicious repos, downloading fake binaries, and potentially exposing tokens or picking up persistence on their workstation. ([Zscaler][2])

## Bottom line

This shell script:

- is **not malicious**;
- is **not the scanner itself**;
- is a **thin Linux wrapper** around the hardened Python triage tool;
- produces both JSON and text artifacts;
- is mostly well-behaved;
- but **trusts `python3` from PATH by default**, which is the one real security footnote I would not ignore.

The cleanest one-line summary is this:

**The Python file is the investigator; this Bash file is just the runner — but the runner is slightly less paranoid than the investigator.**

If you want, I’ll do the next pass the same way on any third file, or I can rewrite this Bash wrapper into a stricter IR-safe version.

[1]: https://docs.anthropic.com/en/release-notes/claude-code?utm_source=chatgpt.com "claude-code/CHANGELOG.md at main"
[2]: https://www.zscaler.com/blogs/security-research/anthropic-claude-code-leak?utm_source=chatgpt.com "Anthropic Claude Code Leak | ThreatLabz"
