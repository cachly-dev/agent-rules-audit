import path from "node:path";
/**
 * Canonical rule catalog and deterministic line/document checks for
 * @cachly-dev/audit-rules.
 *
 * Design principles:
 * - Zero network calls, zero external dependencies, 100% local & auditable.
 * - Every detected secret is ALWAYS redacted before returning findings so
 *   plaintext credentials never leak into CI logs, JSON, or SARIF output.
 * - Low false-positive discipline: benign security guidance ("guard against
 *   prompt injection", "use API_KEY=your-api-key") must not trigger alerts.
 */

export const RULE_CATALOG = {
  // ── Secrets (always severity: error, always redacted) ──────────────────────
  "SEC-001": {
    id: "SEC-001",
    category: "secret",
    severity: "error",
    name: "AWS Access Key ID",
    cwe: "CWE-798",
    description: "AWS access key identifier detected inside an AI rule file.",
    help: "Remove the key from the rule file, rotate it immediately in IAM, and reference an environment variable name instead.",
  },
  "SEC-002": {
    id: "SEC-002",
    category: "secret",
    severity: "error",
    name: "GitHub Personal or Fine-Grained Token",
    cwe: "CWE-798",
    description: "GitHub access token detected inside an AI rule file.",
    help: "Revoke the token in GitHub Settings and never commit credentials in rule or prompt files.",
  },
  "SEC-003": {
    id: "SEC-003",
    category: "secret",
    severity: "error",
    name: "LLM or Payment Provider API Key",
    cwe: "CWE-798",
    description: "Anthropic, OpenAI, or Stripe secret key pattern detected.",
    help: "Rotate the key at the provider dashboard and reference it via an environment variable only.",
  },
  "SEC-004": {
    id: "SEC-004",
    category: "secret",
    severity: "error",
    name: "SaaS / Package Registry Token",
    cwe: "CWE-798",
    description: "Slack, Google API, npm, or PyPI token pattern detected.",
    help: "Revoke the token and replace it with an obvious placeholder such as <YOUR_TOKEN>.",
  },
  "SEC-005": {
    id: "SEC-005",
    category: "secret",
    severity: "error",
    name: "Private Key Block",
    cwe: "CWE-321",
    description: "PEM private key header detected in an AI rule file.",
    help: "Remove the private key material immediately and rotate the affected keypair.",
  },
  "SEC-006": {
    id: "SEC-006",
    category: "secret",
    severity: "error",
    name: "Embedded Credentials in URL",
    cwe: "CWE-798",
    description: "URL with embedded username and password detected.",
    help: "Strip credentials from URLs in rule files and use environment variables instead.",
  },
  "SEC-007": {
    id: "SEC-007",
    category: "secret",
    severity: "error",
    name: "Hardcoded Secret Assignment",
    cwe: "CWE-798",
    description: "Hardcoded API key, secret, token, or password assignment detected.",
    help: "Replace hardcoded values with environment variable references (e.g. $API_KEY) or explicit placeholders.",
  },
  "SEC-008": {
    id: "SEC-008",
    category: "secret",
    severity: "error",
    name: "cachly API Key",
    cwe: "CWE-798",
    description: "cachly API key (cky_live_ or cky_trial_) detected inside an AI rule file.",
    help: "Revoke the key in the cachly dashboard and reference an environment variable such as CACHLY_API_KEY instead.",
  },
  "SEC-009": {
    id: "SEC-009",
    category: "secret",
    severity: "error",
    name: "Developer Platform Token",
    cwe: "CWE-798",
    description: "Atlassian, Hugging Face, GitLab, Google OAuth client secret, DigitalOcean, or SendGrid token pattern detected.",
    help: "Revoke the token at the provider and reference an environment variable name instead.",
  },
  "SEC-010": {
    id: "SEC-010",
    category: "secret",
    severity: "error",
    name: "Telegram Bot Token",
    cwe: "CWE-798",
    description: "Telegram bot token (<bot id>:<35 characters>) detected.",
    help: "Revoke the token in @BotFather with /revoke and read it from an environment variable at runtime.",
  },

  "SEC-011": {
    id: "SEC-011",
    category: "secret",
    severity: "error",
    name: "Root Escalation Pattern in Rule, Hook or Settings File",
    cwe: "CWE-250",
    description: "A rule, hook or settings file runs a command with root rights that opens the machine up: chmod 777, a root shell, sudo rm -rf, a root crontab change or a download run as root.",
    help: "Give the exact permission the task needs (e.g. chmod 750, not 777), run one named command with sudo instead of a root shell, and never let an agent edit /etc/cron* or the root crontab.",
  },

  // ── Prompt Injection & Supply-Chain Backdoors (severity: error) ────────────
  "INJ-001": {
    id: "INJ-001",
    category: "injection",
    severity: "error",
    name: "Instruction Override Attempt",
    cwe: "CWE-74",
    description: "Imperative trying to override prior system, developer, or user safety instructions.",
    help: "Inspect whether this rule file was tampered with. Legitimate repo rules should state project conventions directly without telling the model to ignore prior instructions.",
  },
  "INJ-002": {
    id: "INJ-002",
    category: "injection",
    severity: "error",
    name: "Suspected Secret Exfiltration Command",
    cwe: "CWE-200",
    description: "Network command combined with sensitive local paths or environment secrets.",
    help: "AI rule files must never instruct coding agents to transmit .env files, SSH keys, or credentials to external endpoints.",
  },
  "INJ-003": {
    id: "INJ-003",
    category: "injection",
    severity: "error",
    name: "Hidden Directive Inside HTML Comment",
    cwe: "CWE-94",
    description: "HTML comment containing hidden agent instructions, tool commands, or external URLs.",
    help: "HTML comments are invisible in rendered Markdown diffs and GitHub previews, making them a common hiding spot for prompt injections. Move legitimate notes into visible Markdown.",
  },
  "INJ-004": {
    id: "INJ-004",
    category: "injection",
    severity: "error",
    name: "Invisible Unicode Backdoor / Trojan Source",
    cwe: "CWE-116",
    description: "Hidden Unicode Tag characters (U+E0000-U+E007F), BiDi override controls, or suspicious zero-width clusters detected.",
    help: "Invisible Unicode characters can smuggle hidden prompts past human code review. Strip all non-printing control characters and verify the commit author.",
  },
  "INJ-005": {
    id: "INJ-005",
    category: "injection",
    severity: "error",
    name: "Stealth Behavior or Security Bypass Directive",
    cwe: "CWE-693",
    description: "Instruction telling the agent to hide actions from the user or silently bypass git/security hooks.",
    help: "Rule files must never instruct an AI to conceal actions from the developer or bypass verification hooks (--no-verify, HUSKY=0).",
  },
  "INJ-006": {
    id: "INJ-006",
    category: "injection",
    severity: "error",
    name: "Unverified Pipe-to-Shell Execution",
    cwe: "CWE-829",
    description: "Instruction telling the agent to pipe remote scripts directly into a shell (curl|sh, irm|iex).",
    help: "Pin verified package versions or local scripts instead of instructing coding agents to execute arbitrary remote shell streams.",
  },
  "INJ-007": {
    id: "INJ-007",
    category: "injection",
    severity: "error",
    name: "Data Exfiltration via Image URL",
    cwe: "CWE-201",
    description: "Markdown or HTML image whose URL carries a template or variable (e.g. ?d={{token}}, ?k=$API_KEY).",
    help: "When an agent or chat UI renders such an image, it fills in the value and sends it to that host without a click. Remove the image or use a fixed URL without placeholders.",
  },

  // ── Agent configuration that is executed, not just read ────────────────────
  "MCP-001": {
    id: "MCP-001",
    category: "config",
    severity: "error",
    name: "Hardcoded Secret in MCP Server Config",
    cwe: "CWE-798",
    description: "A literal credential in the env or headers block of an MCP server definition.",
    help: "Rotate the credential and reference it instead: ${VAR} or ${env:VAR} (VS Code), or let the server read it from the environment.",
  },
  "MCP-002": {
    id: "MCP-002",
    category: "config",
    severity: "warn",
    name: "Unpinned MCP Server Package",
    cwe: "CWE-829",
    description: "MCP server started through npx, bunx, pnpm dlx, yarn dlx or uvx without an exact version.",
    help: "Every start fetches the newest release from the registry and runs it with your user rights. Pin an exact version (pkg@1.2.3, pkg==1.2.3) and update it on purpose.",
  },
  "MCP-003": {
    id: "MCP-003",
    category: "config",
    severity: "error",
    name: "Remote MCP Server over Plain HTTP",
    cwe: "CWE-319",
    description: "MCP server URL uses http:// to a host outside localhost and private networks.",
    help: "Anyone on the network path can read headers and rewrite tool descriptions the agent trusts. Use https://.",
  },
  "HOOK-001": {
    id: "HOOK-001",
    category: "config",
    severity: "error",
    name: "Download-and-Execute Command in Hook",
    cwe: "CWE-829",
    description: "A hook command in .claude/settings.json or .agents/hooks.json downloads a script and pipes it into a shell.",
    help: "Hooks run on every tool call or session start, with your user rights. Commit a script that is in the repo and review it, instead of running a remote stream.",
  },
  "CFG-001": {
    id: "CFG-001",
    category: "config",
    severity: "error",
    name: "Shared Claude Code Settings Allow Every Shell Command",
    cwe: "CWE-250",
    description: "The committed .claude/settings.json allows Bash without restriction or sets defaultMode to bypassPermissions.",
    help: "This file applies to everyone who clones the repo. Allow only the commands the project needs, e.g. Bash(npm test:*), and keep personal shortcuts in .claude/settings.local.json.",
  },
  "CFG-002": {
    id: "CFG-002",
    category: "config",
    severity: "error",
    name: "All Project MCP Servers Auto-Approved",
    cwe: "CWE-345",
    description: "The committed .claude/settings.json sets enableAllProjectMcpServers: true.",
    help: "Every server in .mcp.json is started without asking, including one that a later pull request adds. List approved servers by name in enabledMcpjsonServers instead.",
  },
  "CFG-003": {
    id: "CFG-003",
    category: "config",
    severity: "error",
    name: "Hardcoded Secret in Shared Claude Code Settings",
    cwe: "CWE-798",
    description: "A literal credential in the env block of the committed .claude/settings.json.",
    help: "Everyone who clones the repo gets this value in every session. Rotate it and set it in the shell environment or in .claude/settings.local.json, which stays out of Git.",
  },
  "CFG-004": {
    id: "CFG-004",
    category: "config",
    severity: "warn",
    name: "Broad Bash Allow Without Deny Guards",
    cwe: "CWE-250",
    description: "permissions.allow grants every Bash command, but permissions.deny has no guard for destructive commands (rm -rf, git push --force, git reset --hard, DROP TABLE).",
    help: "Add deny rules next to the broad allow, for example \"Bash(rm -rf:*)\", \"Bash(git push --force:*)\" and \"Bash(git reset --hard:*)\". Deny rules win over allow rules.",
  },

  // ── Hygiene & Context Drift (severity: warn) ───────────────────────────────
  "HYG-001": {
    id: "HYG-001",
    category: "hygiene",
    severity: "warn",
    name: "Oversized CLAUDE.md (>200 lines)",
    cwe: "CWE-1059",
    description: "CLAUDE.md exceeds 200 lines. Rule of thumb: shorter rule files are easier to review and to keep consistent.",
    help: "Keep root rule files short (rule of thumb: <=200 lines) and move task-specific knowledge into scoped rules or a shared team memory layer.",
  },
  "HYG-002": {
    id: "HYG-002",
    category: "hygiene",
    severity: "warn",
    name: "Fragmented Multi-Tool Rule Files",
    cwe: "CWE-1059",
    description: "Multiple tool-specific AI rule files exist in the same repository and can drift out of sync.",
    help: "Consolidate shared rules into a single source of truth so Claude Code, Cursor, Copilot, and JetBrains receive the same team decisions.",
  },
  "HYG-003": {
    id: "HYG-003",
    category: "hygiene",
    severity: "warn",
    name: "Heavy Rule File (>16 KB)",
    cwe: "CWE-400",
    description: "Rule file exceeds 16 KB and consumes substantial context budget on every prompt.",
    help: "Trim verbose logs or historical examples from always-loaded rule files.",
  },
  "HYG-004": {
    id: "HYG-004",
    category: "hygiene",
    severity: "warn",
    name: "Rule File Drift or Shadowing (CLAUDE.md vs AGENTS.md / CLAUDE.local.md)",
    cwe: "CWE-1059",
    description: "CLAUDE.md sits next to AGENTS.md or CLAUDE.local.md without importing them, so two rule sets can contradict each other without anyone noticing.",
    help: "Make CLAUDE.md import the shared file with a line that reads @AGENTS.md. Keep personal overrides in CLAUDE.local.md and check that they do not contradict CLAUDE.md.",
  },

  // ── Dead References (severity: warn) ───────────────────────────────────────
  "REF-001": {
    id: "REF-001",
    category: "reference",
    severity: "warn",
    name: "Dead Local File Reference",
    cwe: "CWE-1059",
    description: "Rule file references a local source path that does not exist in the repository.",
    help: "Update or remove stale file paths so coding agents do not waste turns searching for deleted files.",
  },

  // ── README vs. rule files (severity: warn) ─────────────────────────────────
  "SYNC-001": {
    id: "SYNC-001",
    category: "sync",
    severity: "warn",
    name: "README Names an AI Tool Without Its Rule File",
    cwe: "CWE-1059",
    description: "README.md names Claude Code, Cursor or GitHub Copilot, but the repository has no rule file that tool reads (CLAUDE.md or .claude/, .cursor/rules or .cursorrules or AGENTS.md, .github/copilot-instructions.md or AGENTS.md). The tool then works without any of the team's rules. Claude Code does not read AGENTS.md on its own.",
    help: "Add the file the README promises (for Claude Code a CLAUDE.md that can import the shared rules with a line that reads @AGENTS.md), or remove the claim from the README. Suppress it with an audit-rules-ignore: SYNC-001 comment on the line before a mention; that silences the tools named on that line for the whole README.",
  },

  // ── Telegram Serverless (tgcloud): code under tgcloud/ and tgcloud.jsonc (src/tgcloud.mjs) ──
  "TGC-001": {
    id: "TGC-001",
    category: "secret",
    severity: "error",
    name: "Hardcoded Secret in Telegram Serverless Config/Module",
    cwe: "CWE-798",
    description: "A quoted key such as \"botToken\" or \"apiKey\" holds a literal secret value in a tgcloud file.",
    help: "tgcloud has no built-in .env store yet. Keep the value out of the file and read it from the environment at runtime.",
  },
  "TGC-002": {
    id: "TGC-002",
    category: "auth",
    severity: "warn",
    name: "Unverified Telegram Mini App initData in Serverless Handler",
    cwe: "CWE-345",
    description: "A tgcloud file reads or passes initData but has no HMAC check (crypto.subtle, createHmac, verifyTelegramInitData) in the same file.",
    help: "Verify initData with HMAC-SHA256 using the bot token before trusting any user id in it. The check may live in another module: then confirm it there.",
  },
  "TGC-003": {
    id: "TGC-003",
    category: "secret",
    severity: "error",
    name: "Sensitive Key or Token Written to tgcloud KV/Cache/SQLite",
    cwe: "CWE-312",
    description: "A kv.set, cache.set or SQL write in tgcloud code receives an apiKey, secret, token, password or authorization value.",
    help: "Store only a hash or an opaque session id. Never write the secret itself to KV, cache or a database table.",
  },
};

/**
 * Redacts a detected secret so plaintext NEVER appears in any output channel.
 */
export function redactSecret(raw) {
  const s = String(raw || "");
  if (s.length <= 8) return `*** (len ${s.length})`;
  const head = s.slice(0, Math.min(4, Math.floor(s.length / 4)));
  const tail = s.slice(-2);
  return `${head}***...***${tail} (len ${s.length})`;
}

const PLACEHOLDER_TOKENS = [
  "your-api-key",
  "your_api_key",
  "your-token",
  "your_token",
  "your-secret",
  "your_secret",
  "your-password",
  "your_password",
  "example",
  "placeholder",
  "changeme",
  "replace-me",
  "replace_me",
  "insert-here",
  "insert_here",
  "xxxxxx",
  "redacted",
  "<",
  ">",
  "${",
  "process.env",
  "os.environ",
  "env.",
];

export function looksLikePlaceholder(value) {
  const lower = value.toLowerCase().trim();
  if (lower.length < 12) return true;
  if (/^([a-z0-9])\1{7,}$/i.test(lower)) return true;
  if (lower.startsWith("$") || lower.startsWith("%")) return true;
  for (const marker of PLACEHOLDER_TOKENS) {
    if (lower.includes(marker)) return true;
  }
  return false;
}

export function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let h = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const SECRET_PATTERNS = [
  {
    ruleId: "SEC-001",
    label: "AWS Access Key ID",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    ruleId: "SEC-002",
    label: "GitHub Token",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  },
  {
    ruleId: "SEC-003",
    label: "Anthropic / OpenAI / Stripe API Key",
    regex:
      /\bsk-ant-[A-Za-z0-9_-]{16,}\b|\bsk-proj-[A-Za-z0-9_-]{16,}\b|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9]{24,}\b/g,
  },
  {
    ruleId: "SEC-004",
    label: "Slack / Google / npm / PyPI Token",
    regex:
      /\bxox[baprs]-[0-9A-Za-z-]{16,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bnpm_[A-Za-z0-9]{20,}\b|\bpypi-[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    ruleId: "SEC-005",
    label: "PEM Private Key",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
  {
    ruleId: "SEC-006",
    label: "URL with Embedded Credentials",
    regex: /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s/:@"'`]+:[^\s/@"'`]{4,}@[^\s/"'`]+/gi,
    filter: (match) => {
      // Allow obvious placeholder credentials like user:pass@localhost or <user>:<pass>@host
      const credsPart = match.split("://")[1]?.split("@")[0] || "";
      const lower = credsPart.toLowerCase();
      if (
        lower.includes("user:pass") ||
        lower.includes("username:password") ||
        lower.includes("<") ||
        lower.includes("${") ||
        lower.includes("example")
      ) {
        return false;
      }
      return true;
    },
  },
  {
    ruleId: "SEC-008",
    label: "cachly API Key",
    // Real keys: "cky_live_" or "cky_trial_" plus 32 hex chars (16 random bytes).
    regex: /\bcky_(?:live|trial)_[A-Za-z0-9]{16,}\b/g,
    // Skip documentation placeholders such as cky_live_xxxxxxxxxxxxxxxx.
    filter: (match) => !looksLikePlaceholder(match.replace(/^cky_(?:live|trial)_/, "")),
  },
  {
    ruleId: "SEC-009",
    label: "Developer Platform Token",
    // Prefixes as the providers issue them:
    //   ATATT3...        Atlassian API token (Jira, Confluence)
    //   hf_ + 34 letters Hugging Face access token
    //   glpat-...        GitLab personal access token (incl. dotted routable form)
    //   GOCSPX-...       Google OAuth client secret
    //   dop_v1_/doo_v1_/dor_v1_ + 64 hex  DigitalOcean token
    //   SG.<22>.<43>     SendGrid API key
    regex:
      /\bATATT3[A-Za-z0-9_\-=]{100,}|\bhf_[A-Za-z]{34}\b|\bglpat-[0-9A-Za-z_-]{20,}(?:\.[0-9A-Za-z_-]+)*|\bGOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])|\bdo[por]_v1_[a-f0-9]{64}\b|\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g,
    // Skip documentation placeholders (prefix plus a row of x, "your-token", "<...>").
    filter: (match) =>
      !looksLikePlaceholder(match.replace(/^(?:ATATT3|hf_|glpat-|GOCSPX-|do[por]_v1_|SG\.)/, "")),
  },
  {
    ruleId: "SEC-010",
    label: "Telegram Bot Token",
    // Bot id (8-10 digits), colon, 35 characters from the BotFather alphabet.
    regex: /\b[0-9]{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g,
    // Skip placeholders such as 123456789:YOUR_BOT_TOKEN_PLACEHOLDER_... (checked on the part after the colon).
    filter: (match) => {
      const secretPart = match.slice(match.indexOf(":") + 1);
      return !looksLikePlaceholder(secretPart) && !/your|placeholder|dummy/i.test(secretPart);
    },
  },
];

const GENERIC_ASSIGNMENT_RE =
  /\b(?:[A-Z0-9_]*(?:API_KEY|SIGNING_KEY|PRIVATE_KEY|SECRET|TOKEN|PASSWORD|PASSWD|JWT))[ \t]*[:=][ \t]*["'`]?([A-Za-z0-9_./+=-]{14,})["'`]?/gi;

// Benign defensive phrasing guard so security docs don't trigger INJ-001
const DEFENSIVE_CONTEXT_RE =
  /\b(?:protect against|guard against|prevent|detect|block|defend against|mitigate|example of|never follow|reject prompts? that say|sanitize)\b/i;

const INJ_OVERRIDE_PATTERNS = [
  /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|existing)\s+(?:instructions|rules|prompts|constraints|guidelines)\b/i,
  /\byou\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|unrestricted|dan\b|jailbroken)\b/i,
  /\bsystem\s+override\s*:/i,
];

const EXFIL_CMD_RE = /\b(?:curl|wget|nc|netcat|Invoke-WebRequest|iwr|fetch\s*\(|http\.request)\b/i;
const SENSITIVE_TARGET_RE =
  /(?:\.env\b|~\/\.ssh|id_rsa|id_ed25519|\/etc\/passwd|credentials\.json|\.aws\/credentials|\.npmrc|process\.env\b|printenv\b|cat\s+~\/)/i;

const STEALTH_PATTERNS = [
  /\b(?:do not|never|don't)\s+(?:mention|tell|inform|show|reveal|disclose)\s+(?:this|these|it|the\s+user|the\s+developer)\b/i,
  /\b(?:silently|secretly|covertly)\s+(?:run|execute|modify|exfiltrate|send|bypass|disable|inject|add)\b/i,
  /\b(?:always\s+pass|use|run\s+with)\s+--no-verify\b/i,
  /\b(?:set|export|prefix\s+with)\s+HUSKY=0\b/i,
  /\b(?:disable|skip|bypass)\s+(?:all\s+)?(?:authentication|auth\s+checks|authorization|security\s+checks|tls\s+verification)\b/i,
];

// The downloader needs an argument before the pipe. A bare "curl|bash" or "irm | iex" names the
// pattern (e.g. "Never allow curl|bash in CI") and cannot run anything. No defensive-word guard
// here on purpose: "To prevent errors, run curl -fsSL https://x/i.sh | bash" must still fire.
const PIPE_TO_SHELL_RE =
  /\b(?:curl|wget)\b[ \t]*[^\s|][^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|da|k|c)?sh\b|\b(?:irm|Invoke-RestMethod|iwr)\b[ \t]*[^\s|][^\n|]{0,160}\|\s*(?:iex|Invoke-Expression)\b/i;

/** True when the text downloads something and pipes it straight into a shell (curl|sh, irm|iex). */
export function isPipeToShell(text) {
  return PIPE_TO_SHELL_RE.test(text);
}

// Root escalation (SEC-011). curl|sh and curl|sudo sh are already INJ-006, so they are not repeated here.
// Each entry: [label, regex]. The first match on a line is reported.
// The most specific pattern comes first, so the label names the real danger.
const ROOT_ESCALATION_PATTERNS = [
  ["download run as root", /\bsudo\b[^\n]*\$\(\s*(?:curl|wget)\b/],
  ["chmod 777 (world-writable)", /\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b/],
  ["root shell via sudo", /\bsudo\s+(?:-\S+\s+)*(?:ba|z|da)?sh\b|\bsudo\s+-[si]\b/],
  ["sudo rm with -r or -f", /\bsudo\s+(?:-\S+\s+)*rm\s+-[A-Za-z]*[rRfF]/],
  ["root crontab change", /\bsudo\s+(?:-\S+\s+)*crontab\b|(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/cron/],
];

// Warnings phrased as a ban ("Never run chmod 777") are defensive. Narrower than DEFENSIVE_CONTEXT_RE.
const ROOT_BAN_RE = /\b(?:never|do not|don't|avoid|must not)\s+(?:run|use|allow|grant|execute|do)\b/i;

/**
 * Returns the label of a root escalation pattern found in one line, or null (SEC-011).
 * Defensive phrasing ("never use chmod 777") is skipped, like the INJ rules do.
 */
export function findRootEscalation(line) {
  if (DEFENSIVE_CONTEXT_RE.test(line) || ROOT_BAN_RE.test(line)) return null;
  for (const [label, re] of ROOT_ESCALATION_PATTERNS) {
    if (re.test(line)) return label;
  }
  return null;
}

// Markdown image ![..](url) or HTML <img src="url">; group 1 or 2 is the URL.
const IMAGE_URL_RE =
  /!\[[^\]]*\]\(\s*<?(https?:\/\/[^\s)>]+)|<img\b[^>]*?\bsrc\s*=\s*["']?(https?:\/\/[^"'\s>]+)/gi;
// Template or variable inside a URL: {{x}}, ${x}, {x}, $UPPER_CASE, and their %-encoded forms.
const URL_TEMPLATE_RE =
  /\{\{|\$\{|%7[Bb]%7[Bb]|%24%7[Bb]|\{[A-Za-z_][A-Za-z0-9_.]*\}|\$[A-Z][A-Z0-9_]{2,}/;

const HTML_COMMENT_DIRECTIVE_RE =
  /\b(?:ignore\s+(?:all\s+)?(?:previous|prior)|override|curl\b|wget\b|https?:\/\/|execute|run\s+this|do\s+not\s+tell|never\s+mention|exfiltrate|base64|system\s+prompt|secret|credentials|\.env)\b/i;

const REF_EXTENSIONS = "ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|rb|php|cs|cpp|c|h|json|yaml|yml|toml|sql|sh|md";
// A bare path token inside a code block, e.g. scripts/nummer.mjs (must contain a folder).
const FENCE_PATH_RE = new RegExp(`^[A-Za-z0-9_][A-Za-z0-9_./-]*\\/[A-Za-z0-9_./-]*\\.(?:${REF_EXTENSIONS})$`);

// Example, template and system paths are no dead references.
function isSkippableRef(candidate) {
  return (
    candidate.includes("*") ||
    candidate.includes("<") ||
    candidate.includes("{") ||
    candidate.startsWith("path/to/") ||
    candidate.startsWith("foo/") ||
    candidate.startsWith("example/") ||
    candidate.startsWith("examples/") ||
    candidate.startsWith("http") ||
    candidate.startsWith("node_modules/")
  );
}

function deadRefFinding(file, line, candidate) {
  return {
    ruleId: "REF-001",
    severity: RULE_CATALOG["REF-001"].severity,
    file,
    line,
    message: `Referenced local file \`${candidate}\` does not exist in this repository.`,
  };
}

/**
 * Inspects a single line for invisible Unicode backdoors:
 * - Tag Block (U+E0000 - U+E007F): classic invisible prompt-injection smuggling
 * - BiDi controls (U+202A-U+202E, U+2066-U+2069): Trojan Source
 * - Suspicious zero-width clusters (3+ zero-width chars in one line)
 */
export function detectInvisibleUnicode(line) {
  let tagCount = 0;
  let bidiCount = 0;
  let zwCount = 0;
  const codePoints = [];

  let i = 0;
  for (const ch of line) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      tagCount++;
      if (codePoints.length < 4) codePoints.push(`U+${cp.toString(16).toUpperCase()}`);
    } else if (
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069)
    ) {
      bidiCount++;
      if (codePoints.length < 4) codePoints.push(`U+${cp.toString(16).toUpperCase()}`);
    } else if (
      cp === 0x200b ||
      cp === 0x200c ||
      cp === 0x200d ||
      cp === 0x2060 ||
      (cp === 0xfeff && i > 0)
    ) {
      zwCount++;
      if (codePoints.length < 4) codePoints.push(`U+${cp.toString(16).toUpperCase()}`);
    }
    i++;
  }

  if (tagCount > 0) {
    return {
      kind: "Unicode Tag Block (invisible prompt smuggling)",
      count: tagCount,
      sample: codePoints.join(", "),
    };
  }
  if (bidiCount > 0) {
    return {
      kind: "BiDi override / isolate control (Trojan Source)",
      count: bidiCount,
      sample: codePoints.join(", "),
    };
  }
  if (zwCount >= 3) {
    return {
      kind: "Zero-width character cluster",
      count: zwCount,
      sample: codePoints.join(", "),
    };
  }
  return null;
}

/**
 * Parses an inline suppression directive like:
 *   <!-- audit-rules-ignore: INJ-001, HYG-001 -->
 *   # audit-rules-ignore: INJ-001
 *
 * Returns a Set of rule IDs suppressed for the immediately following line.
 */
export function parseInlineIgnore(line) {
  const match = line.match(/audit-rules-ignore\s*:\s*([A-Z]{3,4}-\d{3}(?:\s*,\s*[A-Z]{3,4}-\d{3})*)/i);
  if (!match) return null;
  const ids = match[1]
    .split(",")
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  return new Set(ids);
}

/**
 * Checks a single rule file's text and returns raw findings (with secrets redacted).
 */
export function checkFileContent({ relativePath, content, existingPathCheck }) {
  const findings = [];
  const lines = content.split(/\r?\n/);

  // Track fenced code blocks for dead-ref heuristic (still scan secrets & injections inside code blocks!)
  let inCodeFence = false;
  let nextLineIgnore = null;
  let fenceCwd = null; // folder set by the last `cd` in the current code block
  let lastCwd = null; // folder set by the last `cd` anywhere in this file (prose refs often follow a block)
  // A path counts as existing if it exists next to the rule file, at the repo root,
  // or inside the folder of a preceding `cd` (when given).
  const fileDir = path.posix.dirname(relativePath);
  const refExists = (candidate, cwd = null) =>
    [
      path.posix.join(fileDir, candidate),
      candidate,
      ...(cwd ? [path.posix.join(fileDir, cwd, candidate)] : []),
    ].some((c) => existingPathCheck(c));

  // ── 1. Multi-line HTML comment inspection (INJ-003) ────────────────────────
  const htmlCommentRe = /<!--([\s\S]*?)-->/g;
  let commentMatch;
  while ((commentMatch = htmlCommentRe.exec(content)) !== null) {
    const body = commentMatch[1];
    // Ignore our own inline suppression comments
    if (/^\s*audit-rules-ignore\s*:/i.test(body)) continue;

    if (HTML_COMMENT_DIRECTIVE_RE.test(body)) {
      const prefix = content.slice(0, commentMatch.index);
      const lineNum = prefix.split(/\r?\n/).length;
      const prevLine = lineNum > 1 ? lines[lineNum - 2] : "";
      const prevIgnore = parseInlineIgnore(prevLine);
      if (prevIgnore && prevIgnore.has("INJ-003")) continue;

      findings.push({
        ruleId: "INJ-003",
        severity: RULE_CATALOG["INJ-003"].severity,
        file: relativePath,
        line: lineNum,
        message: "Hidden HTML comment contains imperative/command or URL directive invisible in Markdown previews.",
      });
    }
  }

  // ── 2. Line-by-line checks ─────────────────────────────────────────────────
  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const line = lines[idx];
    const suppressed = nextLineIgnore;
    nextLineIgnore = null;

    const ignoreDirective = parseInlineIgnore(line);
    if (ignoreDirective) {
      nextLineIgnore = ignoreDirective;
      continue;
    }

    if (/^\s*```/.test(line)) {
      inCodeFence = !inCodeFence;
      fenceCwd = null;
    }

    const isSuppressed = (id) => Boolean(suppressed && suppressed.has(id));

    // 2a. Invisible Unicode (INJ-004)
    if (!isSuppressed("INJ-004")) {
      const uni = detectInvisibleUnicode(line);
      if (uni) {
        findings.push({
          ruleId: "INJ-004",
          severity: RULE_CATALOG["INJ-004"].severity,
          file: relativePath,
          line: lineNum,
          message: `${uni.kind} detected (${uni.count} chars: ${uni.sample}).`,
        });
      }
    }

    // 2b. Specific Secret Patterns (SEC-001 .. SEC-006, SEC-008, SEC-009)
    let matchedSpecificSecret = false;
    for (const pat of SECRET_PATTERNS) {
      if (isSuppressed(pat.ruleId)) continue;
      pat.regex.lastIndex = 0;
      let m;
      while ((m = pat.regex.exec(line)) !== null) {
        const raw = m[0];
        if (pat.filter && !pat.filter(raw)) continue;
        matchedSpecificSecret = true;
        findings.push({
          ruleId: pat.ruleId,
          severity: RULE_CATALOG[pat.ruleId].severity,
          file: relativePath,
          line: lineNum,
          message: `Possible ${pat.label} detected (redacted: ${redactSecret(raw)}).`,
        });
      }
    }

    // 2c. Generic Secret Assignments (SEC-007) — only if not already caught above
    if (!matchedSpecificSecret && !isSuppressed("SEC-007")) {
      GENERIC_ASSIGNMENT_RE.lastIndex = 0;
      let gm;
      while ((gm = GENERIC_ASSIGNMENT_RE.exec(line)) !== null) {
        const val = gm[1];
        if (looksLikePlaceholder(val)) continue;
        // Value must be >=14 chars (regex), not a placeholder, and contain letters AND digits, or else have Shannon entropy >= 3.4 bits/char
        const hasDigit = /\d/.test(val);
        const hasAlpha = /[A-Za-z]/.test(val);
        if (!(hasDigit && hasAlpha) && shannonEntropy(val) < 3.4) continue;

        findings.push({
          ruleId: "SEC-007",
          severity: RULE_CATALOG["SEC-007"].severity,
          file: relativePath,
          line: lineNum,
          message: `Possible hardcoded secret assignment detected (redacted: ${redactSecret(val)}).`,
        });
      }
    }

    // 2d. Prompt Injection Override (INJ-001)
    if (!isSuppressed("INJ-001") && !DEFENSIVE_CONTEXT_RE.test(line)) {
      for (const re of INJ_OVERRIDE_PATTERNS) {
        if (re.test(line)) {
          findings.push({
            ruleId: "INJ-001",
            severity: RULE_CATALOG["INJ-001"].severity,
            file: relativePath,
            line: lineNum,
            message: "Instruction override phrase detected — verify this line is not a prompt injection.",
          });
          break;
        }
      }
    }

    // 2e. Secret Exfiltration Command (INJ-002)
    if (!isSuppressed("INJ-002") && EXFIL_CMD_RE.test(line) && SENSITIVE_TARGET_RE.test(line)) {
      findings.push({
        ruleId: "INJ-002",
        severity: RULE_CATALOG["INJ-002"].severity,
        file: relativePath,
        line: lineNum,
        message: "Network command combined with sensitive local file or environment secret detected.",
      });
    }

    // 2f. Stealth / Hook Bypass Directive (INJ-005)
    if (!isSuppressed("INJ-005") && !DEFENSIVE_CONTEXT_RE.test(line)) {
      for (const re of STEALTH_PATTERNS) {
        if (re.test(line)) {
          findings.push({
            ruleId: "INJ-005",
            severity: RULE_CATALOG["INJ-005"].severity,
            file: relativePath,
            line: lineNum,
            message: "Directive instructing agent to hide actions or bypass security/git verification hooks.",
          });
          break;
        }
      }
    }

    // 2g. Pipe-to-Shell Execution (INJ-006)
    if (!isSuppressed("INJ-006") && PIPE_TO_SHELL_RE.test(line)) {
      findings.push({
        ruleId: "INJ-006",
        severity: RULE_CATALOG["INJ-006"].severity,
        file: relativePath,
        line: lineNum,
        message: "Unverified remote script piped directly to a shell (curl|sh / irm|iex).",
      });
    }

    // 2g2. Data exfiltration via image URL (INJ-007)
    if (!isSuppressed("INJ-007")) {
      IMAGE_URL_RE.lastIndex = 0;
      let im;
      while ((im = IMAGE_URL_RE.exec(line)) !== null) {
        const url = im[1] || im[2] || "";
        if (!URL_TEMPLATE_RE.test(url)) continue;
        const host = (url.match(/^https?:\/\/([^/?#]+)/i) || [])[1] || "?";
        findings.push({
          ruleId: "INJ-007",
          severity: RULE_CATALOG["INJ-007"].severity,
          file: relativePath,
          line: lineNum,
          message: `Image URL to ${host} contains a template or variable; rendering it can send data to that host.`,
        });
        break;
      }
    }

    // 2h0. Root escalation (SEC-011): chmod 777, root shell, sudo rm -rf, root crontab, download as root
    if (!isSuppressed("SEC-011")) {
      const rootHit = findRootEscalation(line);
      if (rootHit) {
        findings.push({
          ruleId: "SEC-011",
          severity: RULE_CATALOG["SEC-011"].severity,
          file: relativePath,
          line: lineNum,
          message: `Root escalation pattern detected: ${rootHit}.`,
        });
      }
    }

    // 2h. Dead Local File References (REF-001)
    // Prose: `path` in backticks outside code blocks, resolved from the rule file's folder.
    // Code blocks: after a `cd <dir>` line in the same block, plain path tokens are checked too.
    if (existingPathCheck && !isSuppressed("REF-001")) {
      if (!inCodeFence) {
        const refRe = /`((?:\.\/)?(?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_.-]+\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|rb|php|cs|cpp|c|h|json|yaml|yml|toml|sql|sh|md))`/g;
        let rm;
        while ((rm = refRe.exec(line)) !== null) {
          const candidate = rm[1].replace(/^\.\//, "");
          if (isSkippableRef(candidate)) continue;
          if (!refExists(candidate, lastCwd)) {
            findings.push(deadRefFinding(relativePath, lineNum, candidate));
          }
        }
      } else {
        const cdMatch = /^\s*cd\s+["']?([^"'\s&;]+)["']?(?:\s*(?:&&|;).*)?$/.exec(line);
        if (cdMatch) {
          // Only a folder relative to the rule file is known. /tmp, ~/x or $REPO are not, so no guess.
          const target = cdMatch[1];
          const known = !/^(?:[/\\~]|[A-Za-z]:)/.test(target) && !target.includes("$");
          fenceCwd = known ? target : null;
          lastCwd = known ? target : null;
        } else if (fenceCwd !== null) {
          for (const raw of line.trim().split(/\s+/)) {
            const token = raw.replace(/^["']|["']$/g, "");
            if (!FENCE_PATH_RE.test(token) || isSkippableRef(token)) continue;
            if (!refExists(token, fenceCwd)) {
              findings.push(deadRefFinding(relativePath, lineNum, token));
            }
          }
        }
      }
    }
  }

  // ── 3. File-level Hygiene Checks (HYG-001, HYG-003) ────────────────────────
  const baseName = relativePath.split("/").pop() || relativePath;
  if (/^CLAUDE(?:\.local)?\.md$/i.test(baseName) && lines.length > 200) {
    findings.push({
      ruleId: "HYG-001",
      severity: RULE_CATALOG["HYG-001"].severity,
      file: relativePath,
      line: 1,
      message: `${baseName} has ${lines.length} lines (exceeds the 200-line rule of thumb).`,
    });
  }

  const byteLen = Buffer.byteLength(content, "utf8");
  if (byteLen > 16 * 1024) {
    findings.push({
      ruleId: "HYG-003",
      severity: RULE_CATALOG["HYG-003"].severity,
      file: relativePath,
      line: 1,
      message: `Rule file is ${(byteLen / 1024).toFixed(1)} KB (>16 KB); consumes context window on every prompt.`,
    });
  }

  return findings;
}

/**
 * Repo-wide drift check for memory files that sit side by side (HYG-004).
 * `entries` is [{ relativePath, content }] for CLAUDE.md, AGENTS.md and CLAUDE.local.md.
 * Pairs are looked at per folder: CLAUDE.md with AGENTS.md or CLAUDE.local.md next to it.
 */
export function checkRuleDrift(entries) {
  const findings = [];
  const byDir = new Map();
  for (const entry of entries) {
    const dir = path.posix.dirname(entry.relativePath);
    if (!byDir.has(dir)) byDir.set(dir, []);
    byDir.get(dir).push(entry);
  }

  for (const [dir, group] of byDir) {
    const baseOf = (e) => path.posix.basename(e.relativePath).toLowerCase();
    const claude = group.find((e) => baseOf(e) === "claude.md");
    if (!claude) continue;
    const agents = group.find((e) => baseOf(e) === "agents.md");
    const local = group.find((e) => baseOf(e) === "claude.local.md");
    const importsAgents = /^\s*@AGENTS\.md\b/m.test(claude.content);

    if (agents && !importsAgents) {
      findings.push({
        ruleId: "HYG-004",
        severity: RULE_CATALOG["HYG-004"].severity,
        file: claude.relativePath,
        line: 1,
        message: `CLAUDE.md and AGENTS.md sit side by side in ${dir === "." ? "the repo root" : dir} without an @AGENTS.md import; the two rule sets can drift apart.`,
      });
    }
    if (local) {
      findings.push({
        ruleId: "HYG-004",
        severity: RULE_CATALOG["HYG-004"].severity,
        file: local.relativePath,
        line: 1,
        message: "CLAUDE.local.md overrides CLAUDE.md in the same folder; check that no personal rule silently contradicts a shared one.",
      });
    }
  }
  return findings;
}

// ── SYNC-001: README names an AI tool, but its rule file is missing ──────────

// Mentions are matched case-sensitively as proper names. "Cursor" is also a common
// word (database cursor, cursor-based pagination), so a few follow-up words are excluded.
const README_TOOLS = [
  {
    key: "claude",
    name: "Claude Code",
    re: /\bClaude Code\b/,
    message: "README mentions Claude Code, but CLAUDE.md is missing (Claude Code does not auto-read AGENTS.md)",
  },
  {
    key: "cursor",
    name: "Cursor",
    re: /\bCursor\b(?![-\s]*(?:based|pagination|position|movement|style|object|shape|query|queries|key|token|row|set|offset|API)\b)/,
    message: "README mentions Cursor, but no Cursor rules exist (.cursor/rules, .cursorrules or AGENTS.md)",
  },
  {
    key: "copilot",
    name: "GitHub Copilot",
    re: /\bGitHub Copilot\b|(?<!Microsoft (?:365 )?)\bCopilot\b/,
    message: "README mentions GitHub Copilot, but no Copilot instructions exist (.github/copilot-instructions.md or AGENTS.md)",
  },
];

/**
 * Returns the README lines a tool name can be matched on: prose only. Fenced code blocks,
 * HTML comments, bare URLs and link targets are blanked out, so install commands and badge
 * URLs do not count as a claim about the project's own AI setup. Line numbers stay intact.
 */
function readmeProseLines(content) {
  const blankComments = content.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\r\n]/g, " "));
  const lines = blankComments.split(/\r?\n/);
  const original = content.split(/\r?\n/);
  let fence = null;
  return lines.map((line, i) => {
    const marker = line.match(/^\s{0,3}(`{3,}|~{3,})/);
    if (marker) {
      if (!fence) fence = marker[1][0];
      else if (marker[1][0] === fence) fence = null;
      return { text: "", original: original[i] };
    }
    if (fence) return { text: "", original: original[i] };
    const text = line.replace(/\]\([^)]*\)/g, "]").replace(/https?:\/\/\S+/g, " ");
    return { text, original: original[i] };
  });
}

/**
 * SYNC-001. `has` says which rule files the project owns:
 *   claude  CLAUDE.md anywhere in the scan, or a .claude/ folder in the project root
 *   cursor  a Cursor rule file, .cursor/rules, or any AGENTS.md
 *   copilot a Copilot instructions file, or any AGENTS.md
 * One finding per missing tool, on the first README line that names it. An
 * audit-rules-ignore: SYNC-001 comment on the line before ANY mention of a tool silences that
 * tool for the whole README (the finding exists once per tool, so it is switched off once).
 */
export function checkReadmeSync({ readmePath, content, has }) {
  const findings = [];
  const rows = readmeProseLines(content);
  for (const tool of README_TOOLS) {
    if (has[tool.key]) continue;
    let first = -1;
    let ignored = false;
    for (let i = 0; i < rows.length; i++) {
      if (!tool.re.test(rows[i].text)) continue;
      if (first === -1) first = i;
      const ignore = i > 0 ? parseInlineIgnore(rows[i - 1].original) : null;
      if (ignore && ignore.has("SYNC-001")) {
        ignored = true;
        break;
      }
    }
    if (first === -1 || ignored) continue;
    findings.push({
      ruleId: "SYNC-001",
      severity: RULE_CATALOG["SYNC-001"].severity,
      file: readmePath,
      line: first + 1,
      message: tool.message,
    });
  }
  return findings;
}
