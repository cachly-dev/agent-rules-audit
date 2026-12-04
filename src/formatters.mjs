import { RULE_CATALOG } from "./rules.mjs";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  green: "\x1b[32m",
  cyan: "\x1b[36m",
};

function paint(text, code, enabled) {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

/**
 * Crisp, screenshot-friendly terminal output.
 */
export function formatTerminal(report, { color = true, promo = true } = {}) {
  const lines = [];
  const header = `${report.tool} v${report.version} · scanned ${report.summary.filesScanned} agent file${
    report.summary.filesScanned === 1 ? "" : "s"
  } (0 network calls)`;

  lines.push(paint(header, ANSI.bold, color));
  lines.push("");

  if (report.summary.filesScanned === 0) {
    lines.push(
      paint(
        "  No AI rule files or agent configs found (checked CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules, SKILL.md, .mcp.json, .claude/settings.json, etc.).",
        ANSI.dim,
        color
      )
    );
    lines.push("");
    lines.push(
      paint(`Summary: 0 errors, 0 warnings (${report.summary.durationMs} ms)`, ANSI.green, color)
    );
    return lines.join("\n");
  }

  if (report.findings.length === 0) {
    lines.push(paint("  PASS  No secrets, prompt injections, or hygiene issues found.", ANSI.green, color));
    lines.push("");
    lines.push(
      paint(
        `Summary: 0 errors, 0 warnings (${report.summary.durationMs} ms)`,
        ANSI.bold,
        color
      )
    );
    return lines.join("\n");
  }

  for (const finding of report.findings) {
    const badge =
      finding.severity === "error"
        ? paint("ERROR", ANSI.red, color)
        : finding.severity === "warn"
        ? paint("WARN ", ANSI.yellow, color)
        : paint("INFO ", ANSI.cyan, color);

    const ruleTag = paint(finding.ruleId, ANSI.bold, color);
    const loc = paint(`${finding.file}:${finding.line}`, ANSI.cyan, color);

    lines.push(`  ${badge}  ${ruleTag}  ${loc}`);
    lines.push(`         ${finding.message}`);
  }

  lines.push("");
  const summaryText = `Summary: ${report.summary.errors} error${
    report.summary.errors === 1 ? "" : "s"
  }, ${report.summary.warnings} warning${
    report.summary.warnings === 1 ? "" : "s"
  } (${report.summary.durationMs} ms)`;
  lines.push(paint(summaryText, ANSI.bold, color));

  if (promo && report.findings.length > 0) {
    lines.push(
      paint(
        "cachly shares team rules across Claude Code, Cursor and JetBrains: https://cachly.dev (hide this line with --no-promo)",
        ANSI.dim,
        color
      )
    );
  }

  return lines.join("\n");
}

/**
 * Clean JSON output for scripts and CI pipelines (no promotional footer).
 */
export function formatJson(report) {
  return JSON.stringify(report, null, 2);
}

/**
 * SARIF 2.1.0 output compatible with GitHub Code Scanning (Security tab).
 */
export function formatSarif(report) {
  const sarifLevel = (sev) => (sev === "error" ? "error" : sev === "warn" ? "warning" : "note");

  const rules = Object.values(RULE_CATALOG).map((rule) => ({
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.name },
    fullDescription: { text: rule.description },
    help: { text: rule.help },
    defaultConfiguration: { level: sarifLevel(rule.severity) },
    properties: {
      category: rule.category,
      tags: ["security", "ai-rules", rule.category, rule.cwe],
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: { startLine: f.line || 1 },
        },
      },
    ],
  }));

  const sarifDoc = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: report.tool,
            version: report.version,
            informationUri: "https://github.com/cachly-dev/agent-rules-audit",
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarifDoc, null, 2);
}

/**
 * Markdown summary table ready to post as a GitHub Pull Request comment.
 */
export function formatMarkdown(report) {
  const lines = [];
  const statusIcon =
    report.summary.errors > 0 ? "FAIL" : report.summary.warnings > 0 ? "WARN" : "PASS";

  lines.push(`### AI Rules Security Audit — \`${statusIcon}\``);
  lines.push("");
  lines.push(
    `Scanned **${report.summary.filesScanned}** agent file(s) locally (0 network calls, ${report.summary.durationMs} ms): **${report.summary.errors} error(s)**, **${report.summary.warnings} warning(s)**.`
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("No leaked secrets, prompt injections, invisible Unicode backdoors, or hygiene issues detected.");
    return lines.join("\n");
  }

  lines.push("| Severity | Rule | Location | Detail |");
  lines.push("|---|---|---|---|");

  for (const f of report.findings) {
    const safeMsg = f.message.replace(/\|/g, "\\|");
    lines.push(`| \`${f.severity.toUpperCase()}\` | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${safeMsg} |`);
  }

  return lines.join("\n");
}
