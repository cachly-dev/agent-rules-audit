import fs from "node:fs";
import path from "node:path";
import { RULE_CATALOG, checkFileContent } from "./rules.mjs";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".svelte-kit",
  "coverage",
  "vendor",
  "target",
  "__pycache__",
  ".venv",
  "venv",
  ".tox",
  ".gradle",
]);

/**
 * Identifies whether a repo-relative POSIX path is an AI coding rule file
 * and returns its tool family name (or null if not a rule file).
 */
export function classifyRuleFile(relPosixPath) {
  const base = path.posix.basename(relPosixPath);
  const lower = relPosixPath.toLowerCase();
  const baseLower = base.toLowerCase();

  if (baseLower === "claude.md" || baseLower === "claude.local.md") {
    return "Claude Code";
  }
  if (baseLower === "agents.md") {
    return "AGENTS.md / Codex";
  }
  if (baseLower === "skill.md") {
    return "Agent Skill";
  }
  if (baseLower === ".cursorrules" || /^(\.cursor\/rules\/).+\.(?:mdc|md)$/i.test(relPosixPath)) {
    return "Cursor";
  }
  if (
    lower === ".github/copilot-instructions.md" ||
    /^\.github\/instructions\/.+\.instructions\.md$/i.test(relPosixPath)
  ) {
    return "GitHub Copilot";
  }
  if (baseLower === ".windsurfrules" || /^\.windsurf\/rules\/.+\.md$/i.test(relPosixPath)) {
    return "Windsurf";
  }
  if (baseLower === ".clinerules" || /^\.clinerules\/.+\.md$/i.test(relPosixPath)) {
    return "Cline";
  }
  if (baseLower === ".rules") {
    return "Zed / Generic Rules";
  }
  return null;
}

function toPosix(p) {
  return p.split(path.sep).join("/");
}

function walkRuleFiles(rootDir, extraIncludes = []) {
  const found = [];
  const normalizedExtras = extraIncludes.map((item) => toPosix(item).replace(/^\.\//, ""));

  function visit(currentDir) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;

      const absPath = path.join(currentDir, entry.name);
      const relPosix = toPosix(path.relative(rootDir, absPath));

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        visit(absPath);
        continue;
      }

      if (!entry.isFile()) continue;

      const family = classifyRuleFile(relPosix);
      const extraMatch = normalizedExtras.some(
        (inc) => relPosix === inc || path.posix.basename(relPosix) === inc
      );

      if (family || extraMatch) {
        found.push({
          absPath,
          relativePath: relPosix,
          family: family || "Custom Rule",
        });
      }
    }
  }

  const stat = fs.statSync(rootDir);
  if (stat.isFile()) {
    const base = path.basename(rootDir);
    return {
      repoRoot: path.dirname(rootDir),
      files: [
        {
          absPath: rootDir,
          relativePath: base,
          family: classifyRuleFile(base) || "Custom Rule",
        },
      ],
    };
  }

  visit(rootDir);
  return { repoRoot: rootDir, files: found };
}

/**
 * Scans a directory or single rule file and returns a structured audit report.
 * Makes zero network calls.
 */
export function scanTarget(targetPath, options = {}) {
  const startedAt = performance.now();
  const resolvedTarget = path.resolve(targetPath);

  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }

  const { repoRoot, files } = walkRuleFiles(resolvedTarget, options.include || []);

  const existingPathCheck = (relCandidate) => {
    const candidateAbs = path.resolve(repoRoot, relCandidate);
    // Keep checks strictly inside repoRoot
    const relCheck = path.relative(repoRoot, candidateAbs);
    if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) return true;
    return fs.existsSync(candidateAbs);
  };

  const findings = [];
  const toolFamilies = new Set();

  for (const fileInfo of files) {
    if (fileInfo.family !== "Agent Skill" && fileInfo.family !== "Custom Rule") {
      toolFamilies.add(fileInfo.family);
    }

    const content = fs.readFileSync(fileInfo.absPath, "utf8");
    const fileFindings = checkFileContent({
      relativePath: fileInfo.relativePath,
      content,
      existingPathCheck: options.skipDeadRefs ? null : existingPathCheck,
    });
    findings.push(...fileFindings);
  }

  // Repo-wide rule fragmentation check (HYG-002)
  if (toolFamilies.size >= 2) {
    const familyList = Array.from(toolFamilies).sort().join(", ");
    findings.push({
      ruleId: "HYG-002",
      severity: RULE_CATALOG["HYG-002"].severity,
      file: files[0]?.relativePath || ".",
      line: 1,
      message: `Found rule files for ${toolFamilies.size} different tools (${familyList}); rules can drift out of sync across teammates.`,
    });
  }

  // Sort deterministically: errors first, then file, then line, then ruleId
  const severityRank = { error: 0, warn: 1, info: 2 };
  findings.sort((a, b) => {
    const sr = (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9);
    if (sr !== 0) return sr;
    const fr = a.file.localeCompare(b.file);
    if (fr !== 0) return fr;
    const lr = (a.line || 0) - (b.line || 0);
    if (lr !== 0) return lr;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const summary = {
    filesScanned: files.length,
    errors: findings.filter((f) => f.severity === "error").length,
    warnings: findings.filter((f) => f.severity === "warn").length,
    info: findings.filter((f) => f.severity === "info").length,
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    networkCalls: 0,
  };

  return {
    tool: "@cachly-dev/audit-rules",
    version: options.version || "0.1.0",
    target: toPosix(resolvedTarget),
    files: files.map((f) => ({ path: f.relativePath, family: f.family })),
    findings,
    summary,
  };
}
