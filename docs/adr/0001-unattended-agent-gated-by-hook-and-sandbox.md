# Unattended agent gated by a hook and a sandbox

Reviews run Claude Code through Docker Agent's `claude-code` harness, which starts it with permission prompts turned off, so nobody approves tool calls while it reads hostile jars. We accept that and put the safety in three places that still apply with prompts off: a PreToolUse guard hook that allows only `./mcscan`, reads inside the workspace and writes under `reports/`, and fails closed; `claudeMdExcludes`, so instruction files shipped inside a jar are never loaded; and the `mcscan` container (no network, read-only, no capabilities, non-root), which is the only place jar contents are processed.

## Considered Options

- **Permission rules in `settings.json` alone.** With prompts off every call not denied is allowed, and deny rules are too coarse to express "this one script with these argument shapes". The file still carries a few deny rules as a backstop.
- **Docker Agent's own tools instead of Claude Code.** Needs an API key instead of the user's Claude subscription, and loses Claude Code's subagents.

## Consequences

The guard is the security boundary: every new tool or `mcscan` command must be allowed there explicitly, and a guard that errors or times out must block. Reviews must start in `workspace/`, because the guard and excludes only load there; a Docker Agent `before_llm_call` hook in `mc-mod-reviewer.yaml` refuses to start a run anywhere else, and blocks if it fails.
