#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { RULE_CATALOG } from "../src/rules.mjs";
import { scanTarget, fixTarget } from "../src/scanner.mjs";
import {
  formatTerminal,
  formatJson,
  formatSarif,
  formatMarkdown,
  formatRatchet,
} from "../src/formatters.mjs";
import { BASELINE_DEFAULT, saveBaseline, loadBaseline, compareToBaseline } from "../src/ratchet.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_PATH = path.resolve(__dirname, "..", "package.json");
const DEMO_DIR = path.resolve(__dirname, "..", "examples", "vulnerable-demo");

function readVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8"));
    return pkg.version || "0.1.0";
  } catch {
    return "0.1.0";
  }
}

function printHelp(version) {
  console.log(`@cachly-dev/audit-rules v${version}
Local zero-network security & hygiene scanner for AI coding rule files
(CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules, SKILL.md, copilot-instructions.md,
Windsurf, Cline, Roo Code, Kiro, JetBrains Junie) and agent configs
(.mcp.json, .cursor/mcp.json, .vscode/mcp.json, .claude/settings.json, ...).

Usage:
  audit-rules [path] [options]

Options:
  --json             Output machine-readable JSON
  --sarif            Output SARIF 2.1.0 (for GitHub Code Scanning / Security tab)
  --markdown         Output Markdown summary table (for GitHub PR comments)
  --strict           Fail (exit 1) on warnings as well as errors
  --include <path>   Scan an additional file path or basename (repeatable)
  --no-dead-refs     Skip dead local file reference checks (REF-001)
  --fix              Remove zero-width characters (U+200B, U+2060, mid-file U+FEFF) and exit
  --dry-run          With --fix: list what would change, write nothing
  --save-baseline [file]
                     Freeze today's findings in a baseline file (default ${BASELINE_DEFAULT}) and exit 0
  --ratchet [file]   Compare with the baseline: exit 0 while no NEW finding appears (and
                     praise cleared old ones), exit 1 as soon as one new finding appears
  --no-color         Disable ANSI colors in terminal output
  --no-promo         Hide the one-line cachly mention at the end of terminal output
  --demo             Run against the bundled synthetic vulnerable-demo fixture
  --list-rules       Print all built-in rules and exit
  -v, --version      Print version and exit
  -h, --help         Print this help and exit

Exit codes:
  0  Clean (or warnings only without --strict)
  1  Warnings found with --strict
  2  Errors found (secrets or prompt injections)
  3  CLI usage or I/O error

With --ratchet the codes change: 0 = no new finding, 1 = at least one new finding
(old findings in the baseline never fail), 3 = usage error or missing/broken baseline.
[file] is read only if it ends in .json; write --ratchet=<file> to be explicit.`);
}

function printRuleList() {
  console.log("Rule ID   Severity  CWE      Name");
  console.log("--------  --------  -------  -------------------------------------------");
  for (const rule of Object.values(RULE_CATALOG)) {
    console.log(
      `${rule.id.padEnd(8)}  ${rule.severity.padEnd(8)}  ${rule.cwe.padEnd(7)}  ${rule.name}`
    );
  }
}

// --save-baseline and --ratchet take an optional file. The next argument counts as that file
// only if it ends in .json; otherwise it stays the scan path ("audit-rules --ratchet ." works).
function baselinePathArg(argv, i, flag) {
  const arg = argv[i];
  if (arg.startsWith(`${flag}=`)) {
    const value = arg.slice(flag.length + 1);
    if (!value) throw new Error(`${flag}= needs a file name.`);
    return [value, i];
  }
  const next = argv[i + 1];
  if (next && !next.startsWith("-") && /\.json$/i.test(next)) return [next, i + 1];
  return [BASELINE_DEFAULT, i];
}

function parseArgs(argv) {
  const opts = {
    target: ".",
    format: "terminal",
    strict: false,
    noColor: Boolean(process.env.NO_COLOR) || !process.stdout.isTTY,
    skipDeadRefs: false,
    promo: true,
    include: [],
    demo: false,
    listRules: false,
    showHelp: false,
    showVersion: false,
    fix: false,
    dryRun: false,
    saveBaseline: null,
    ratchet: null,
  };

  let positionalSet = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.showHelp = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.showVersion = true;
    } else if (arg === "--list-rules") {
      opts.listRules = true;
    } else if (arg === "--demo") {
      opts.demo = true;
    } else if (arg === "--json") {
      opts.format = "json";
    } else if (arg === "--sarif") {
      opts.format = "sarif";
    } else if (arg === "--markdown") {
      opts.format = "markdown";
    } else if (arg === "--strict") {
      opts.strict = true;
    } else if (arg === "--no-color") {
      opts.noColor = true;
    } else if (arg === "--no-promo") {
      opts.promo = false;
    } else if (arg === "--no-dead-refs") {
      opts.skipDeadRefs = true;
    } else if (arg === "--fix") {
      opts.fix = true;
    } else if (arg === "--dry-run") {
      opts.dryRun = true;
    } else if (arg === "--save-baseline" || arg.startsWith("--save-baseline=")) {
      [opts.saveBaseline, i] = baselinePathArg(argv, i, "--save-baseline");
    } else if (arg === "--ratchet" || arg.startsWith("--ratchet=")) {
      [opts.ratchet, i] = baselinePathArg(argv, i, "--ratchet");
    } else if (arg === "--include") {
      const next = argv[++i];
      if (!next) {
        throw new Error("--include requires a file path or basename argument.");
      }
      opts.include.push(next);
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!positionalSet) {
      opts.target = arg;
      positionalSet = true;
    } else {
      throw new Error(`Unexpected extra positional argument: ${arg}`);
    }
  }

  return opts;
}

// --fix: removes only zero-width characters (see src/fix.mjs). --dry-run prints the same list and writes nothing.
function runFix(target, opts) {
  let result;
  try {
    result = fixTarget(target, { dryRun: opts.dryRun, include: opts.include });
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(3);
  }
  const total = result.changes.reduce((sum, c) => sum + c.removed, 0);
  if (result.changes.length === 0) {
    console.log("Nothing to fix: no zero-width characters found.");
  } else {
    const verb = result.dryRun ? "Would remove" : "Removed";
    console.log(`${result.dryRun ? "Dry run, no files written. " : ""}${verb} ${total} zero-width character(s) in ${result.changes.length} file(s):`);
    for (const change of result.changes) {
      console.log(`  ${change.file}: ${change.removed}`);
    }
  }
  process.exit(0);
}

// --save-baseline: freezes today's findings and exits 0. Machine formats keep stdout clean.
function runSaveBaseline(report, opts) {
  let baseline;
  try {
    baseline = saveBaseline(opts.saveBaseline, report);
  } catch (err) {
    console.error(`Error: could not write the baseline: ${err.message}`);
    process.exit(3);
  }
  const out = opts.format === "terminal" ? console.log : console.error;
  out(
    `Baseline saved to ${opts.saveBaseline}: ${baseline.total} finding(s) (${baseline.errors} error(s), ${baseline.warnings} warning(s)).`
  );
  out("Commit this file, then run audit-rules --ratchet in CI: it fails only for findings that are not in it.");
  process.exit(0);
}

// --ratchet: exit 1 for any finding that is not in the baseline, else 0. --strict does not matter here.
function runRatchet(report, opts, version) {
  let result;
  try {
    result = compareToBaseline(report, loadBaseline(opts.ratchet));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(3);
  }

  const verdict = { baseline: opts.ratchet, ...resultForOutput(result) };
  // SARIF and Markdown show only the new findings, so annotations on a pull request stay on new problems.
  const onlyNew = {
    ...report,
    findings: result.newFindings,
    summary: {
      ...report.summary,
      errors: result.newFindings.filter((f) => f.severity === "error").length,
      warnings: result.newFindings.filter((f) => f.severity === "warn").length,
      info: result.newFindings.filter((f) => f.severity === "info").length,
    },
  };

  if (opts.format === "json") {
    console.log(formatJson({ ...report, ratchet: verdict }));
  } else if (opts.format === "sarif") {
    console.log(formatSarif(onlyNew));
    console.error(ratchetLine(result));
  } else if (opts.format === "markdown") {
    console.log(formatMarkdown(onlyNew));
    console.error(ratchetLine(result));
  } else {
    console.log(formatRatchet(result, { report: { ...report, version }, baselinePath: opts.ratchet, color: !opts.noColor }));
  }
  process.exit(result.passed ? 0 : 1);
}

function resultForOutput(result) {
  return {
    passed: result.passed,
    baselineTotal: result.baselineTotal,
    currentTotal: result.currentTotal,
    unchanged: result.unchanged,
    fixedCount: result.fixedCount,
    new: result.newFindings,
    fixed: result.fixed,
  };
}

function ratchetLine(result) {
  return `Ratchet: ${result.newFindings.length} new, ${result.fixedCount} fixed, ${result.unchanged} unchanged (baseline ${result.baselineTotal}, now ${result.currentTotal}).`;
}

function main() {
  const version = readVersion();

  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(3);
  }

  if (opts.showHelp) {
    printHelp(version);
    process.exit(0);
  }

  if (opts.showVersion) {
    console.log(version);
    process.exit(0);
  }

  if (opts.listRules) {
    printRuleList();
    process.exit(0);
  }

  const target = opts.demo ? DEMO_DIR : opts.target;

  if (opts.saveBaseline && opts.ratchet) {
    console.error("Error: --save-baseline and --ratchet cannot be used together. Save first, then ratchet in CI.");
    process.exit(3);
  }

  if (opts.fix && (opts.saveBaseline || opts.ratchet)) {
    console.error("Error: --fix cannot be combined with --save-baseline or --ratchet.");
    process.exit(3);
  }

  if (opts.dryRun && !opts.fix) {
    console.error("Error: --dry-run only works together with --fix.");
    process.exit(3);
  }

  if (opts.fix) {
    // The bundled demo is shipped inside the npm package; a fix must never rewrite it.
    if (opts.demo) {
      console.error("Error: --fix cannot be used with --demo (the shipped sample is read-only).");
      process.exit(3);
    }
    runFix(target, opts);
  }

  let report;
  try {
    report = scanTarget(target, {
      version,
      include: opts.include,
      skipDeadRefs: opts.skipDeadRefs,
    });
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(3);
  }

  if (opts.saveBaseline) runSaveBaseline(report, opts);
  if (opts.ratchet) runRatchet(report, opts, version);

  if (opts.format === "json") {
    console.log(formatJson(report));
  } else if (opts.format === "sarif") {
    console.log(formatSarif(report));
  } else if (opts.format === "markdown") {
    console.log(formatMarkdown(report));
  } else {
    console.log(formatTerminal(report, { color: !opts.noColor, promo: opts.promo }));
  }

  if (report.summary.errors > 0) {
    process.exit(2);
  }
  if (opts.strict && report.summary.warnings > 0) {
    process.exit(1);
  }
  process.exit(0);
}

main();
