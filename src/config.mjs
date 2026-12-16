/**
 * Structural checks for agent configuration that is executed, not just read:
 * MCP server definitions (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, ...)
 * and the shared Claude Code settings (.claude/settings.json).
 *
 * Pure functions over file content. No network calls, no child processes.
 */
import { RULE_CATALOG, looksLikePlaceholder, shannonEntropy, redactSecret, isPipeToShell } from "./rules.mjs";

export const CONFIG_FAMILIES = new Set(["MCP Config", "Claude Code Settings", "Agent Hooks"]);

// Download-and-run forms that are not a plain pipe: process substitution, sh -c "$(curl ...)" and
// PowerShell iex (iwr ...). Used for hooks only; the prose rule INJ-006 keeps the pipe form alone.
const HOOK_EXEC_RES = [
  /\b(?:ba|z|da|k)?sh\s+(?:-[a-z]+\s+)?<\(\s*(?:curl|wget)\b/i,
  /\b(?:ba|z|da|k)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/i,
  /\b(?:iex|Invoke-Expression)\s*\(?\s*(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b/i,
];

// Every "command" string below a hooks block, at any depth (Claude Code and Codex hook shapes).
function collectHookCommands(node, out) {
  if (Array.isArray(node)) {
    for (const item of node) collectHookCommands(item, out);
  } else if (node && typeof node === "object") {
    if (typeof node.command === "string") out.push(node.command);
    for (const value of Object.values(node)) collectHookCommands(value, out);
  }
  return out;
}

/**
 * Parses JSON that may contain // and /* *\/ comments and trailing commas
 * (VS Code style). Returns null when the text is not valid even then.
 */
export function parseJsonc(text) {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === "\\") {
        out += next ?? "";
        i++;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        if (text[i] === "\n") out += "\n";
        i++;
      }
      i++;
      continue;
    }
    out += ch;
  }
  out = out.replace(/^\uFEFF/, "").replace(/,(\s*[}\]])/g, "$1");
  try {
    return JSON.parse(out);
  } catch {
    return null;
  }
}

/** 1-based line of the first line at or after `fromLine` that contains `needle`. */
function lineOf(lines, needle, fromLine = 1) {
  for (let i = Math.max(0, fromLine - 1); i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return fromLine > 1 ? lineOf(lines, needle, 1) : 1;
}

// ── Literal secrets ──────────────────────────────────────────────────────────
const SECRET_KEY_RE =
  /(?:TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AUTH|CREDENTIAL|BEARER|COOKIE|SESSION)/i;
const NOT_A_SECRET_KEY_RE =
  /(?:_PATH|_FILE|_URL|_URI|_ENDPOINT|_HOST|_DIR|_HEADER|_TYPE|_MODE|_METHOD|_ENABLED|_TTL|_EXPIRY|_LENGTH|_REGION)$/i;
// ${VAR}, ${env:VAR}, ${input:id}, $VAR, %VAR%, {env:VAR}
const REFERENCE_RE = /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{env:[^}]+\})$/;

/** Returns the literal secret (for redaction) or null if the value is a reference or harmless. */
function literalSecret(key, value) {
  if (typeof value !== "string") return null;
  if (!SECRET_KEY_RE.test(key) || NOT_A_SECRET_KEY_RE.test(key)) return null;
  const v = value.trim().replace(/^(?:Bearer|Basic|Token)\s+/i, "");
  if (REFERENCE_RE.test(v)) return null;
  if (/^(?:https?:\/\/|\/|\.{1,2}\/|~|[A-Za-z]:\\)/.test(v)) return null;
  if (/^(?:true|false|null|\d+)$/i.test(v)) return null;
  if (looksLikePlaceholder(v)) return null;
  const mixed = /\d/.test(v) && /[A-Za-z]/.test(v);
  if (!mixed && shannonEntropy(v) < 3.4) return null;
  return v;
}

// ── Unpinned launchers (npx & co.) ───────────────────────────────────────────
const EXACT_SEMVER_RE = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const EXACT_PY_VERSION_RE = /^\d+(?:\.\d+)+(?:[a-z]+\d*)?(?:\.post\d+|\.dev\d+)?$/i;
// Flags of uvx / uv tool run that take a value (so the value is not the package).
const PY_FLAGS_WITH_VALUE = new Set(["--python", "-p", "--with", "--index-url", "--extra-index-url", "--index"]);

function launcherOf(command, args) {
  let cmd = String(command || "").trim();
  let rest = Array.isArray(args) ? args.map((a) => String(a)) : [];
  if (/\s/.test(cmd) && rest.length === 0) {
    const parts = cmd.split(/\s+/);
    cmd = parts[0];
    rest = parts.slice(1);
  }
  const clean = (s) => String(s || "").split(/[\\/]/).pop().toLowerCase().replace(/\.(?:cmd|exe|bat|ps1)$/, "");
  let base = clean(cmd);
  // Windows wrapper: "cmd /c npx -y pkg"
  if (base === "cmd" && /^\/c$/i.test(rest[0] || "")) {
    base = clean(rest[1]);
    rest = rest.slice(2);
  }
  if (base === "npx" || base === "bunx" || base === "pnpx") return { eco: "npm", launcher: base, rest };
  if ((base === "pnpm" || base === "yarn") && rest[0] === "dlx") return { eco: "npm", launcher: `${base} dlx`, rest: rest.slice(1) };
  if (base === "npm" && (rest[0] === "exec" || rest[0] === "x")) return { eco: "npm", launcher: "npm exec", rest: rest.slice(1) };
  if (base === "uvx") return { eco: "py", launcher: "uvx", rest };
  if (base === "uv" && rest[0] === "tool" && rest[1] === "run") return { eco: "py", launcher: "uv tool run", rest: rest.slice(2) };
  return null;
}

function packageSpec({ eco, rest }) {
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    const explicit = eco === "npm" ? a.match(/^--package=(.+)$/) : a.match(/^--from=(.+)$/);
    if (explicit) return explicit[1];
    if (eco === "npm" && (a === "-p" || a === "--package") && rest[i + 1]) return rest[i + 1];
    if (eco === "py" && a === "--from" && rest[i + 1]) return rest[i + 1];
  }
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (eco === "py" && PY_FLAGS_WITH_VALUE.has(a)) {
      i++;
      continue;
    }
    if (a === "--") continue;
    if (!a.startsWith("-")) return a;
  }
  return null;
}

function isLocalOrUrlSpec(spec) {
  return /^(?:\.{0,2}\/|[A-Za-z]:[\\/]|file:|git\+|https?:|github:|ssh:)/.test(spec) || /\.(?:tgz|whl)$/.test(spec);
}

function isPinned(eco, spec) {
  if (eco === "npm") {
    const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
    if (at <= 0) return false;
    return EXACT_SEMVER_RE.test(spec.slice(at + 1));
  }
  const m = spec.match(/^[A-Za-z0-9_.\-[\],]+(?:==|@)(.+)$/);
  return Boolean(m && EXACT_PY_VERSION_RE.test(m[1]));
}

// ── Plain-HTTP remotes ───────────────────────────────────────────────────────
function plainHttpHost(url) {
  const m = String(url || "").trim().match(/^http:\/\/(\[[^\]]+\]|[^/:?#\s]+)/i);
  if (!m) return null;
  const host = m[1].toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host === "[::1]" || host === "0.0.0.0") return null;
  if (host === "host.docker.internal") return null;
  if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(?:1[6-9]|2\d|3[01])\./.test(host)) return null;
  return host;
}

// ── Claude Code permissions ──────────────────────────────────────────────────
// "Bash", "Bash()", "Bash(*)", "Bash(*:*)", "Bash(:*)" all mean: any command.
const UNRESTRICTED_BASH_RE = /^Bash(?:\((?:\*|\*:\*|:\*)?\))?$/;

// Destructive commands that a shared settings file should deny next to a broad allow (CFG-004).
// A deny entry counts as a guard when its text matches. SQL has no Bash shortcut, so it gets no example.
const DESTRUCTIVE_GUARDS = [
  { label: "rm -rf", re: /\brm\b\s+-\w*r/i, example: "Bash(rm -rf:*)" },
  { label: "git push --force", re: /git\s+push\b.*(?:--force\b|\s-f\b)/i, example: "Bash(git push --force:*)" },
  { label: "git reset --hard", re: /git\s+reset\s+--hard/i, example: "Bash(git reset --hard:*)" },
  { label: "DROP TABLE", re: /DROP\s+TABLE/i, example: null },
];

/**
 * Checks one MCP config or Claude Code settings file.
 * @returns findings in the same shape as checkFileContent()
 */
export function checkConfigFile({ relativePath, content, family }) {
  const findings = [];
  const data = parseJsonc(content);
  if (!data || typeof data !== "object" || Array.isArray(data)) return findings;
  const lines = content.split(/\r?\n/);
  const push = (ruleId, line, message) =>
    findings.push({ ruleId, severity: RULE_CATALOG[ruleId].severity, file: relativePath, line, message });

  // MCP servers: "mcpServers" (Claude, Cursor, Gemini, Roo, Kiro, Claude Desktop) or "servers" (VS Code).
  const servers = data.mcpServers || data.servers || (data.mcp && data.mcp.servers);
  if (servers && typeof servers === "object" && !Array.isArray(servers)) {
    for (const [name, def] of Object.entries(servers)) {
      if (!def || typeof def !== "object") continue;
      const serverLine = lineOf(lines, `"${name}"`);

      for (const block of ["env", "headers"]) {
        const entries = def[block];
        if (!entries || typeof entries !== "object") continue;
        for (const [key, value] of Object.entries(entries)) {
          const secret = literalSecret(key, value);
          if (!secret) continue;
          push(
            "MCP-001",
            lineOf(lines, `"${key}"`, serverLine),
            `MCP server "${name}" has a literal ${block === "env" ? "env value" : "header"} ${key} (redacted: ${redactSecret(secret)}).`,
          );
        }
      }

      const launcher = launcherOf(def.command, def.args);
      if (launcher) {
        const spec = packageSpec(launcher);
        if (spec && !isLocalOrUrlSpec(spec) && !isPinned(launcher.eco, spec)) {
          push(
            "MCP-002",
            lineOf(lines, spec, serverLine),
            `MCP server "${name}" runs ${launcher.launcher} ${spec} without an exact version; every start runs the newest release.`,
          );
        }
      }

      const urls = [def.url, def.httpUrl, def.serverUrl, ...(Array.isArray(def.args) ? def.args : [])];
      for (const url of urls) {
        const host = plainHttpHost(url);
        if (!host) continue;
        push("MCP-003", lineOf(lines, String(url), serverLine), `MCP server "${name}" talks to ${host} over plain http://.`);
        break;
      }
    }
  }

  // Hooks run shell commands on every tool call or session start. Matchers such as "*" are normal
  // and are not flagged; only a download piped into a shell is.
  if (family === "Claude Code Settings" || family === "Agent Hooks") {
    for (const command of collectHookCommands(data.hooks, [])) {
      if (isPipeToShell(command) || HOOK_EXEC_RES.some((re) => re.test(command))) {
        // The command text is not echoed: it may carry a literal token in its URL or arguments.
        // The search needle stops before the first quote, because JSON escapes quotes in the file.
        const needle = command.split(/["\\]/)[0].trim().slice(0, 40) || command.slice(0, 20);
        push("HOOK-001", lineOf(lines, needle), "A hook command downloads a remote script and runs it in a shell.");
      }
    }
  }

  // Shared Claude Code settings. settings.local.json is personal and usually git-ignored.
  if (family === "Claude Code Settings" && /(?:^|\/)\.claude\/settings\.json$/i.test(relativePath)) {
    const perms = data.permissions && typeof data.permissions === "object" ? data.permissions : {};
    const allow = Array.isArray(perms.allow) ? perms.allow : [];
    for (const entry of allow) {
      if (typeof entry === "string" && UNRESTRICTED_BASH_RE.test(entry.trim())) {
        push("CFG-001", lineOf(lines, `"${entry}"`), `permissions.allow contains "${entry}": every shell command runs without asking.`);
      }
    }
    if (perms.defaultMode === "bypassPermissions") {
      push("CFG-001", lineOf(lines, "bypassPermissions"), 'permissions.defaultMode is "bypassPermissions": no tool call asks for approval.');
    }
    if (data.enableAllProjectMcpServers === true) {
      push("CFG-002", lineOf(lines, "enableAllProjectMcpServers"), "enableAllProjectMcpServers is true: every server in .mcp.json starts without asking.");
    }
    if (data.env && typeof data.env === "object") {
      for (const [key, value] of Object.entries(data.env)) {
        const secret = literalSecret(key, value);
        if (!secret) continue;
        push("CFG-003", lineOf(lines, `"${key}"`), `env.${key} holds a literal secret (redacted: ${redactSecret(secret)}).`);
      }
    }
  }

  // Broad Bash allow without deny guards (CFG-004). Both settings.json and settings.local.json count.
  if (family === "Claude Code Settings") {
    const perms = data.permissions && typeof data.permissions === "object" ? data.permissions : {};
    const allow = Array.isArray(perms.allow) ? perms.allow : [];
    const deny = Array.isArray(perms.deny) ? perms.deny.filter((e) => typeof e === "string") : [];
    const broadAllow = allow.some((e) => typeof e === "string" && UNRESTRICTED_BASH_RE.test(e.trim()));
    const denyAllBash = deny.some((e) => UNRESTRICTED_BASH_RE.test(e.trim()));
    if (broadAllow && !denyAllBash) {
      const missing = DESTRUCTIVE_GUARDS.filter((guard) => !deny.some((e) => guard.re.test(e)));
      if (missing.length > 0) {
        const labels = missing.map((guard) => guard.label).join(", ");
        const examples = missing.filter((guard) => guard.example).map((guard) => `"${guard.example}"`);
        push(
          "CFG-004",
          lineOf(lines, '"allow"'),
          `permissions.allow grants any Bash command, but deny has no guard for: ${labels}. Add to permissions.deny, e.g. [${examples.join(", ")}].`,
        );
      }
    }
  }

  return findings;
}
