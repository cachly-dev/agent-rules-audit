import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

/**
 * Baseline ratchet for CI (--save-baseline, --ratchet).
 *
 * A big repository cannot fix every old finding on day one. The baseline freezes the
 * findings that exist today. A later run fails only for findings that are NOT in it,
 * so the number can go down but never up.
 *
 * Zero network calls. The baseline holds no message text and no secret fragment, only
 * the rule, the file, a short fingerprint and a count.
 */

export const BASELINE_DEFAULT = ".audit-rules-baseline.json";
export const BASELINE_FORMAT = 1;

/** Only errors and warnings count. Info findings never fail a run. */
const counted = (f) => f.severity === "error" || f.severity === "warn";

/**
 * The fingerprint is rule + file + message. The line number is not part of it: moving a
 * finding inside a file is not a new finding. Renaming the file is.
 * Numbers that change on their own are blanked, so "CLAUDE.md has 218 lines" keeps its
 * fingerprint at 219 lines. Other digits stay: `src/gone2.ts` and `src/gone3.ts` are two files.
 */
// Repo-wide findings are reported on whichever rule file the walk meets first. A new rule file that
// sorts earlier would move the anchor and look like a new finding, so their file is ignored here.
const REPO_WIDE_RULES = new Set(["HYG-002"]);
const anchorFile = (f) => (REPO_WIDE_RULES.has(f.ruleId) ? "." : f.file);

const VOLATILE_NUMBERS = [
  [/\bhas \d+ lines\b/, "has # lines"], // HYG-001
  [/\bis \d+(?:\.\d+)? KB\b/, "is # KB"], // HYG-003
  [/\(\d+ chars: [^)]*\)/, "(# chars)"], // INJ-004 and other invisible-character findings
];

export function fingerprint(finding) {
  let message = String(finding.message);
  for (const [pattern, blank] of VOLATILE_NUMBERS) message = message.replace(pattern, blank);
  message = message.replace(/\s+/g, " ").trim();
  return createHash("sha256")
    .update(`${finding.ruleId}\n${anchorFile(finding)}\n${message}`)
    .digest("hex")
    .slice(0, 20);
}

/** Builds the baseline object for a scan report. Sorted, no timestamp, no absolute path. */
export function buildBaseline(report) {
  const byPrint = new Map();
  for (const f of report.findings.filter(counted)) {
    const print = fingerprint(f);
    const entry = byPrint.get(print) || {
      fingerprint: print,
      ruleId: f.ruleId,
      severity: f.severity,
      file: anchorFile(f),
      count: 0,
    };
    entry.count += 1;
    byPrint.set(print, entry);
  }
  const entries = [...byPrint.values()].sort(
    (a, b) =>
      a.ruleId.localeCompare(b.ruleId) ||
      a.file.localeCompare(b.file) ||
      a.fingerprint.localeCompare(b.fingerprint)
  );
  const total = entries.reduce((sum, e) => sum + e.count, 0);
  const sumBy = (sev) => entries.filter((e) => e.severity === sev).reduce((s, e) => s + e.count, 0);
  return {
    tool: report.tool,
    baselineFormat: BASELINE_FORMAT,
    createdWith: report.version,
    total,
    errors: sumBy("error"),
    warnings: sumBy("warn"),
    entries,
  };
}

export function saveBaseline(baselinePath, report) {
  const baseline = buildBaseline(report);
  fs.mkdirSync(path.dirname(path.resolve(baselinePath)), { recursive: true });
  fs.writeFileSync(baselinePath, JSON.stringify(baseline, null, 2) + "\n", "utf8");
  return baseline;
}

/** Reads and checks a baseline file. Throws an Error with a plain message on any problem. */
export function loadBaseline(baselinePath) {
  let raw;
  try {
    raw = fs.readFileSync(baselinePath, "utf8");
  } catch {
    throw new Error(
      `Baseline file not found: ${baselinePath}. Create it first with: audit-rules --save-baseline`
    );
  }
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new Error(`Baseline file is not valid JSON: ${baselinePath}. Create it again with --save-baseline.`);
  }
  if (!data || data.baselineFormat !== BASELINE_FORMAT || !Array.isArray(data.entries)) {
    throw new Error(
      `Baseline file has an unknown format: ${baselinePath} (expected baselineFormat ${BASELINE_FORMAT}). Create it again with --save-baseline.`
    );
  }
  for (const e of data.entries) {
    if (!e || typeof e.fingerprint !== "string" || !Number.isInteger(e.count) || e.count < 1) {
      throw new Error(`Baseline file has a broken entry: ${baselinePath}. Create it again with --save-baseline.`);
    }
  }
  return data;
}

/**
 * Compares a report with a baseline. Counts per fingerprint, so a second finding of the
 * same kind in the same file is new even though its fingerprint is already known.
 */
export function compareToBaseline(report, baseline) {
  const current = new Map();
  for (const f of report.findings.filter(counted)) {
    const print = fingerprint(f);
    if (!current.has(print)) current.set(print, []);
    current.get(print).push(f);
  }
  const allowed = new Map(baseline.entries.map((e) => [e.fingerprint, e.count]));

  const newFindings = [];
  for (const [print, list] of current) {
    const known = allowed.get(print) || 0;
    if (list.length > known) newFindings.push(...list.slice(known));
  }

  const fixed = [];
  for (const entry of baseline.entries) {
    const now = current.get(entry.fingerprint)?.length || 0;
    if (now < entry.count) {
      fixed.push({ ruleId: entry.ruleId, file: entry.file, count: entry.count - now });
    }
  }

  const currentTotal = [...current.values()].reduce((sum, list) => sum + list.length, 0);
  const baselineTotal = baseline.entries.reduce((sum, e) => sum + e.count, 0);
  const fixedCount = fixed.reduce((sum, e) => sum + e.count, 0);

  return {
    passed: newFindings.length === 0,
    baselineTotal,
    currentTotal,
    newFindings,
    fixed,
    fixedCount,
    unchanged: currentTotal - newFindings.length,
  };
}
