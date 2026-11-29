# Minecraft mod security reviewer

A [Docker Agent](https://docs.docker.com/ai/docker-agent/) that statically reviews Minecraft mod `.jar` files for malware and unsafe behaviour, and writes a verdict report with file and line evidence. The mod is never run.

It uses your **Claude subscription** through Docker Agent's `claude-code` harness. No API key is needed.

## Layout

```
mc-mod-reviewer.yaml        Docker Agent config (claude-code harness)
scanner/                    the mcscan container image
  Dockerfile                JDK 25, Vineflower decompiler (checksum-verified), ripgrep, file, binutils
  mcscan.sh                 extract / inventory / decompile / scan / javap / strings
  patterns.tsv              risky-pattern rules used by scan
workspace/                  run reviews from here; put jars directly here (no subfolders)
  AGENTS.md                 review instructions and report format
  .claude/agents/           mod-code-analyst, mod-artifact-analyst subagents
  .claude/settings.json     PreToolUse guard hook (+ deny rules, claudeMdExcludes)
  .claude/hooks/guard.mjs   the allow-list
  mcscan                    wrapper that runs the container
  reports/                  output (gitignored)
  .mcscan/                  extracted and decompiled jars (gitignored)
```

## How it works

1. The lead (Claude Code in `workspace/`) extracts and triages the jar: hashes, zip-slip, zip-bomb and symlink checks, nested jars, metadata, decompiling, and the pattern scan.
2. The lead starts two subagents in parallel:
   - `mod-code-analyst` traces data from source to sink in the decompiled Java: tokens, files, network, programs it runs, code it loads.
   - `mod-artifact-analyst` checks the metadata, manifests, nested libraries, binaries, disguised or high-entropy files and readmes.
3. The lead settles any disagreement and writes `reports/<name>.md`.

## Safety

The jars are hostile input and may contain text meant to steer the agent. The harness starts Claude Code **with permission prompts turned off**, so the protection comes from three places:

- **Guard hook** (`workspace/.claude/hooks/guard.mjs`). Hooks still run when prompts are off. The guard allows only:
  - `./mcscan <command> [safe args]`, with no pipes, `;`, `$()` or other commands
  - Read, Grep and Glob inside `workspace/`, with symlinks resolved
  - Write and Edit under `workspace/reports/` only
  - subagents and todos

  Everything else is denied: web, MCP, other shell commands, and edits to `.claude/`. If the guard crashes, times out, or `node` is missing, the call is blocked.
- **Instruction-file excludes** (`claudeMdExcludes` in `workspace/.claude/settings.json`). Claude Code loads any `CLAUDE.md`, `AGENTS.md` or `.claude/rules/` file in a folder it reads from, so a jar could ship its own instructions. Those files are ignored under `.mcscan/` and `reports/`.
- **mcscan container.** It runs with `--network none`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, a non-root user, and pid and memory limits. `workspace/` is mounted read-only and only `.mcscan/` is writable. Arguments are validated again inside the container, and symlinks from the jar are deleted after extraction.

The guard only loads when Claude Code starts in `workspace/`, so always run reviews from there. `mc-mod-reviewer.yaml` enforces this: a Docker Agent hook stops the run before Claude Code starts unless the current folder has the guard and `mcscan`. Claude Code sessions at the repo root are not restricted, so you can keep developing the reviewer normally.

## Setup

Requires Docker Desktop with Docker Agent, the Claude Code CLI (2.1.295 or later, which reads `AGENTS.md` and blocks the call when the guard fails) logged in to your subscription, and Node.js (for the guard).

```sh
docker build -t mcscan:latest scanner
docker agent doctor mc-mod-reviewer.yaml   # checks claude is installed and logged in
```

Reviews use Claude Code's `opus` model at `high` effort; change `model` and `effort` in `mc-mod-reviewer.yaml`.

## Use

```sh
cd workspace
docker agent run ../mc-mod-reviewer.yaml "review mymod-1.0.jar"
docker agent run ../mc-mod-reviewer.yaml "review every jar"
docker agent run --exec ../mc-mod-reviewer.yaml "review mymod-1.0.jar"   # no TUI
```

You can run the scanner by hand: `./mcscan list`, `./mcscan extract mymod-1.0.jar`, `./mcscan scan mymod-1.0`, and so on.

## Limits

- This is a static review. Heavy obfuscation, native code, or payloads downloaded at runtime can only be partly analysed. The report says so and lowers its confidence.
- "NO ISSUES FOUND" means no evidence of malice, not a guarantee. Also compare the sha1 with the official Modrinth or CurseForge listing.
- On Linux hosts, `workspace/.mcscan/` must be writable by uid 10001 (for example `chmod 777 workspace/.mcscan`).
