import fs from "node:fs";
import path from "node:path";
import { RULE_CATALOG, checkFileContent, checkRuleDrift, checkReadmeSync } from "./rules.mjs";
import { CONFIG_FAMILIES, checkConfigFile } from "./config.mjs";
import { removeSafeInvisibles } from "./fix.mjs";
import { TGC_FAMILY, isTgcloudPath, checkTgcloudFile } from "./tgcloud.mjs";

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
  if (baseLower === "gemini.md") {
    return "Gemini CLI";
  }
  if (lower === ".junie/guidelines.md") {
    return "JetBrains Junie";
  }
  // Roo Code: .roo/rules/, mode-specific .roo/rules-<mode>/, and the
  // single-file fallbacks .roorules and .roorules-<mode>.
  if (
    /^\.roorules(?:-[a-z0-9-]+)?$/i.test(relPosixPath) ||
    /^\.roo\/rules(?:-[a-z0-9-]+)?\/.+\.(?:md|txt)$/i.test(relPosixPath)
  ) {
    return "Roo Code";
  }
  if (/^\.kiro\/steering\/.+\.md$/i.test(relPosixPath)) {
    return "Kiro";
  }
  // Agent configuration that is executed, not just read (see src/config.mjs).
  if (
    baseLower === ".mcp.json" ||
    baseLower === "claude_desktop_config.json" ||
    /^\.(?:cursor|vscode|roo)\/mcp\.json$/i.test(relPosixPath) ||
    /^\.kiro\/settings\/mcp\.json$/i.test(relPosixPath) ||
    /^\.gemini\/settings\.json$/i.test(relPosixPath)
  ) {
    return "MCP Config";
  }
  if (/^\.claude\/settings(?:\.local)?\.json$/i.test(relPosixPath)) {
    return "Claude Code Settings";
  }
  if (lower === ".agents/hooks.json") {
    return "Agent Hooks";
  }
  // Telegram Serverless code and config: checked by src/tgcloud.mjs, never as prompt text.
  if (isTgcloudPath(relPosixPath)) {
    return TGC_FAMILY;
  }
  return null;
}

function toPosix(p) {
  return p.split(path.sep).join("/");
}

/**
 * A git worktree has a `.git` FILE whose gitdir points into .../worktrees/<name>, and Claude Code
 * keeps its own worktrees in .claude/worktrees. Scanning them again would report every finding
 * twice in a monorepo. A submodule also has a `.git` file, but its gitdir is .../modules/<name>,
 * so submodules stay in the scan.
 */
function isNestedWorktree(dir, rootDir) {
  const rel = toPosix(path.relative(rootDir, dir));
  if (rel === ".claude/worktrees" || rel.startsWith(".claude/worktrees/")) return true;
  try {
    const gitFile = path.join(dir, ".git");
    if (!fs.statSync(gitFile).isFile()) return false;
    return /gitdir:\s*\S*[\\/]worktrees[\\/]/i.test(fs.readFileSync(gitFile, "utf8"));
  } catch {
    return false;
  }
}

/**
 * SYNC-001 input: finds the README in the scanned folder and says which rule files the
 * project owns. Only a folder scan looks at a README; a single-file scan never reads
 * the parent folder. The README name is matched without regard to case (Linux CI).
 */
function readmeSyncFindings(repoRoot, files) {
  let names;
  try {
    names = fs.readdirSync(repoRoot);
  } catch {
    return [];
  }
  const readmeName = names.includes("README.md") ? "README.md" : names.find((n) => /^readme\.md$/i.test(n));
  if (!readmeName) return [];
  let content;
  try {
    content = fs.readFileSync(path.join(repoRoot, readmeName), "utf8");
  } catch {
    return [];
  }
  const exists = (rel) => fs.existsSync(path.join(repoRoot, rel));
  const hasAgents = files.some((f) => path.posix.basename(f.relativePath).toLowerCase() === "agents.md");
  const hasFamily = (family) => files.some((f) => f.family === family);
  return checkReadmeSync({
    readmePath: readmeName,
    content,
    has: {
      claude: hasFamily("Claude Code") || exists(".claude"),
      cursor: hasFamily("Cursor") || hasAgents || exists(".cursor/rules"),
      copilot: hasFamily("GitHub Copilot") || hasAgents,
    },
  });
}

function walkRuleFiles(rootDir, extraIncludes = []) {
  const found = [];
  const normalizedExtras = extraIncludes.map((item) => toPosix(item).replace(/^\.\//, ""));

  function visit(currentDir) {
    if (currentDir !== rootDir && isNestedWorktree(currentDir, rootDir)) return;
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
  const memoryFiles = []; // CLAUDE.md, AGENTS.md, CLAUDE.local.md for the drift check (HYG-004)

  for (const fileInfo of files) {
    if (fileInfo.family === TGC_FAMILY) {
      // Code, not a prompt: no prose checks, no hygiene limits, not counted as an AI tool family.
      const tgcContent = fs.readFileSync(fileInfo.absPath, "utf8");
      findings.push(...checkTgcloudFile({ relativePath: fileInfo.relativePath, content: tgcContent }));
      continue;
    }

    const isConfig = CONFIG_FAMILIES.has(fileInfo.family);
    if (!isConfig && fileInfo.family !== "Agent Skill" && fileInfo.family !== "Custom Rule") {
      toolFamilies.add(fileInfo.family);
    }

    const content = fs.readFileSync(fileInfo.absPath, "utf8");
    if (/^(?:claude|agents)(?:\.local)?\.md$/i.test(path.posix.basename(fileInfo.relativePath))) {
      memoryFiles.push({ relativePath: fileInfo.relativePath, content });
    }
    let fileFindings = checkFileContent({
      relativePath: fileInfo.relativePath,
      content,
      existingPathCheck: isConfig || options.skipDeadRefs ? null : existingPathCheck,
    });

    if (isConfig) {
      // Size and length limits are about prompt context; config files are not prompts.
      fileFindings = fileFindings.filter((f) => !f.ruleId.startsWith("HYG-"));
      // A provider-specific SEC-* match is more precise than the generic literal-secret check.
      const secretLines = new Set(fileFindings.filter((f) => f.ruleId.startsWith("SEC-")).map((f) => f.line));
      const configFindings = checkConfigFile({
        relativePath: fileInfo.relativePath,
        content,
        family: fileInfo.family,
      }).filter((f) => !((f.ruleId === "MCP-001" || f.ruleId === "CFG-003") && secretLines.has(f.line)));
      // A download-and-execute hook is reported once, as HOOK-001, not again as INJ-006.
      const hookLines = new Set(configFindings.filter((f) => f.ruleId === "HOOK-001").map((f) => f.line));
      fileFindings = fileFindings.filter((f) => !(f.ruleId === "INJ-006" && hookLines.has(f.line)));
      fileFindings.push(...configFindings);
    }

    findings.push(...fileFindings);
  }

  // Repo-wide drift check between memory files in the same folder (HYG-004)
  findings.push(...checkRuleDrift(memoryFiles));

  // README names a tool whose rule file is missing (SYNC-001); folder scans only
  if (fs.statSync(resolvedTarget).isDirectory()) {
    findings.push(...readmeSyncFindings(repoRoot, files));
  }

  // Repo-wide rule fragmentation check (HYG-002)
  if (toolFamilies.size >= 2) {
    const familyList = Array.from(toolFamilies).sort().join(", ");
    findings.push({
      ruleId: "HYG-002",
      severity: RULE_CATALOG["HYG-002"].severity,
      file: files.find((f) => !CONFIG_FAMILIES.has(f.family))?.relativePath || ".",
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

/**
 * Removes unambiguous zero-width characters from every rule file under targetPath.
 * With dryRun, nothing is written; the returned changes are the same either way.
 */
export function fixTarget(targetPath, options = {}) {
  const resolvedTarget = path.resolve(targetPath);
  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }

  const { files } = walkRuleFiles(resolvedTarget, options.include || []);
  const changes = [];

  for (const fileInfo of files) {
    // --fix only changes rule files. tgcloud code is reported, never rewritten.
    if (fileInfo.family === TGC_FAMILY) continue;
    const original = fs.readFileSync(fileInfo.absPath, "utf8");
    const { content, removed } = removeSafeInvisibles(original);
    if (removed === 0) continue;
    changes.push({ file: fileInfo.relativePath, removed });
    if (!options.dryRun) {
      fs.writeFileSync(fileInfo.absPath, content, "utf8");
    }
  }

  return { dryRun: Boolean(options.dryRun), changes };
}
