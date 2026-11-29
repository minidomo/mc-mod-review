// PreToolUse guard for the mod-reviewer workspace.
//
// Docker Agent's claude-code harness starts Claude Code with permission checks
// turned off, and the jars under review are hostile input that may try to steer
// the agent. Hooks still run in that mode, so this hook is the allow-list:
//   - Bash: only `./mcscan <command> [safe args]` (the sandboxed scanner)
//   - Read / Glob / Grep: only inside this workspace (symlinks resolved)
//   - Write / Edit: only inside reports/
//   - Agent, TodoWrite: allowed
//   - everything else (web, MCP, notebooks, skills, ...): denied
// settings.json runs it with `onFailure: "block"`, so a crash, a timeout, or
// node being missing also blocks the call.
import fs from "node:fs";
import path from "node:path";

const deny = (reason) => {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: `mod-reviewer guard: ${reason}`,
    },
  }));
  process.exit(0);
};
const allow = () => process.exit(0);

let input;
try {
  input = JSON.parse(fs.readFileSync(0, "utf8"));
} catch {
  process.stderr.write("mod-reviewer guard: unreadable hook input\n");
  process.exit(2);
}

const tool = input.tool_name ?? "";
const args = input.tool_input ?? {};
const base = path.resolve(process.env.CLAUDE_PROJECT_DIR || input.cwd || process.cwd());
const root = fs.realpathSync(base);

// Resolve a path the way the OS will: absolute, with every symlink followed.
// For a path that doesn't exist yet, resolve the nearest existing parent.
function real(p) {
  let abs = path.resolve(input.cwd || root, p);
  const tail = [];
  while (!fs.existsSync(abs)) {
    const parent = path.dirname(abs);
    if (parent === abs) break;
    tail.unshift(path.basename(abs));
    abs = parent;
  }
  return path.join(fs.realpathSync(abs), ...tail);
}
const within = (abs, dir) => {
  const rel = path.relative(dir, abs);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};
// Check lexically first (against the project dir as given and its realpath) so
// UNC, device and other-drive paths are denied without touching them: Windows
// would try an SMB connection and stall past the hook timeout.
const inside = (p, sub = "") => {
  const abs = path.resolve(input.cwd || root, p);
  if (!within(abs, path.join(base, sub)) && !within(abs, path.join(root, sub))) return false;
  return within(real(abs), path.join(root, sub));
};

const SCANNER = /^\.\/mcscan (list|extract|inventory|decompile|scan|javap|strings)( [A-Za-z0-9][A-Za-z0-9._+~\/-]*){0,2}$/;

switch (tool) {
  case "Bash": {
    const cmd = String(args.command ?? "").trim();
    if (SCANNER.test(cmd) && !cmd.includes("..")) allow();
    deny("the only allowed shell command is `./mcscan <list|extract|inventory|decompile|scan|javap|strings> [name] [arg]`, " +
         "run from the workspace with no pipes, redirects, cd or other commands. Use Read, Grep and Glob to look at files.");
  }
  case "Read":
  case "Glob":
  case "Grep": {
    const p = args.file_path ?? args.path ?? ".";
    for (const g of [args.pattern, args.glob]) {
      if (tool !== "Grep" || g === args.glob) {
        if (g && (String(g).includes("..") || path.isAbsolute(String(g)) || /^[A-Za-z]:/.test(String(g)) || String(g).startsWith("~")))
          deny(`${tool} patterns must be relative to the workspace and must not use '..'.`);
      }
    }
    if (inside(p)) allow();
    deny(`${tool} is limited to the review workspace; '${p}' is outside it.`);
  }
  case "Write":
  case "Edit":
  case "MultiEdit": {
    const p = args.file_path ?? "";
    if (p && inside(p, "reports")) allow();
    deny(`writing is only allowed under reports/; '${p}' is not.`);
  }
  case "Agent":
  case "Task":
  case "TodoWrite":
  case "TaskCreate":
  case "TaskUpdate":
  case "TaskList":
  case "TaskGet":
    allow();
  default:
    deny(`${tool} is not available in the mod-reviewer workspace.`);
}
