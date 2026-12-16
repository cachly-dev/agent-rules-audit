/**
 * Checks for Telegram Serverless (tgcloud) code: tgcloud.jsonc and tgcloud/**\/*.{js,mjs,ts,mts}.
 *
 * tgcloud files are program code, not prompts. So they get only the checks that fit code:
 * known secret formats (SEC-*), quoted secret keys (TGC-001), unverified Mini App initData
 * (TGC-002), secrets written to KV, cache or SQL (TGC-003), and invisible Tag or BiDi characters.
 *
 * Pure functions over file content. No network calls, no child processes.
 */
import {
  RULE_CATALOG,
  checkFileContent,
  detectInvisibleUnicode,
  looksLikePlaceholder,
  redactSecret,
  shannonEntropy,
} from "./rules.mjs";

export const TGC_FAMILY = "Telegram Serverless (tgcloud)";

// A "tgcloud" path SEGMENT only: foo-tgcloud/x.ts and tgcloud.json do not count.
const TGC_CODE_RE = /(?:^|\/)tgcloud\/(?:[^/]+\/)*[^/]+\.(?:js|mjs|ts|mts)$/;

/** True for tgcloud.jsonc at any depth and for code files below a tgcloud/ folder. */
export function isTgcloudPath(relPosixPath) {
  const base = relPosixPath.split("/").pop();
  return base === "tgcloud.jsonc" || TGC_CODE_RE.test(relPosixPath);
}

// "botToken": "value", apiKey = 'value', `token`: "value". The key must END in a secret word.
const QUOTED_SECRET_KEY_RE =
  /(["']?)([A-Za-z0-9_]*(?:api_?key|secret|token|password|passwd|authorization))\1[ \t]*[:=][ \t]*(["'`])([^"'`\r\n]+)\3/gi;

// A value counts as a real secret with the same gates as SEC-007: not a placeholder, and
// letters plus digits or high entropy.
function looksLikeRealSecret(value) {
  if (looksLikePlaceholder(value)) return false;
  const hasDigit = /\d/.test(value);
  const hasAlpha = /[A-Za-z]/.test(value);
  return (hasDigit && hasAlpha) || shannonEntropy(value) >= 3.4;
}

const INIT_DATA_RE = /\binitData\w*|\bTelegram\.WebApp\b/;
const INIT_DATA_VERIFY_RE = /crypto\.subtle|\bcreateHmac\b|\bhmac\b|\bverifyTelegramInitData\b/i;

// Writes that persist a value: KV/cache calls and SQL INSERT, REPLACE or UPDATE statements.
const STORE_WRITE_RE =
  /\b(?:kv|cache)\.(?:set|put)\s*\(|\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|UPDATE\s+[\w."`]+\s+SET)\b/i;
const KV_CALL_RE = /\b(?:kv|cache)\.(?:set|put)\s*\(/;

// Names that hold a secret. A suffix like "Count", "Hash" or "_count" means it is not one.
const SENSITIVE_NAME_RE =
  /[A-Za-z0-9_]*(?:api_?key|secret|token|password|passwd|authorization)(?![A-Za-z]|_(?:count|limit|type|used|ttl|expires?|len|length)\b)/gi;
const SAFE_NAME_PREFIX_RE = /^(?:hash|hashed|digest|masked|redacted|sha)/i;

// Text of one statement: up to its closing parenthesis for a KV call, else the next three lines.
function statementFrom(lines, idx, col, balanced) {
  const parts = [];
  let depth = 0;
  let opened = false;
  for (let j = idx; j < lines.length && j < idx + 12; j++) {
    const seg = j === idx ? lines[j].slice(col) : lines[j];
    parts.push(seg);
    for (const ch of seg) {
      if (ch === "(") {
        depth += 1;
        opened = true;
      } else if (ch === ")") {
        depth -= 1;
      }
    }
    const done = balanced && opened ? depth <= 0 : j >= idx + 2;
    if (done) break;
  }
  return parts.join("\n");
}

/**
 * Checks one tgcloud file and returns findings (secrets already redacted).
 * `relativePath` is the repo-relative POSIX path used in the report.
 */
export function checkTgcloudFile({ relativePath, content }) {
  const lines = content.split(/\r?\n/);
  const findings = [];
  const add = (ruleId, line, message) =>
    findings.push({
      ruleId,
      severity: RULE_CATALOG[ruleId].severity,
      file: relativePath,
      line,
      message,
    });

  // 1. Known secret formats and generic assignments: the shared SEC-* rules only.
  const secFindings = checkFileContent({ relativePath, content, existingPathCheck: null }).filter((f) =>
    f.ruleId.startsWith("SEC-")
  );
  findings.push(...secFindings);
  const secLines = new Set(secFindings.map((f) => f.line));

  // 2. Invisible Tag and BiDi characters. Zero-width clusters are skipped: emoji sequences need ZWJ.
  lines.forEach((line, idx) => {
    const uni = detectInvisibleUnicode(line);
    if (uni && !uni.kind.startsWith("Zero-width")) {
      add("INJ-004", idx + 1, `${uni.kind} detected (${uni.count} chars: ${uni.sample}).`);
    }
  });

  // 3. Quoted secret keys (TGC-001). SEC-007 misses them because of the quote before the colon.
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    if (secLines.has(lineNum)) return; // a SEC-* finding on this line already covers it
    for (const m of line.matchAll(QUOTED_SECRET_KEY_RE)) {
      const value = m[4];
      if (!looksLikeRealSecret(value)) continue;
      add("TGC-001", lineNum, `Possible hardcoded secret in "${m[2]}" (redacted: ${redactSecret(value)}).`);
      break;
    }
  });

  // 4. Mini App initData without an HMAC check in the same file (TGC-002).
  if (INIT_DATA_RE.test(content) && !INIT_DATA_VERIFY_RE.test(content)) {
    const idx = lines.findIndex((l) => INIT_DATA_RE.test(l));
    add(
      "TGC-002",
      idx + 1,
      "initData is read or passed on, but this file has no HMAC check (crypto.subtle, createHmac, verifyTelegramInitData)."
    );
  }

  // 5. Secret names written to KV, cache or SQL (TGC-003). One finding per write statement.
  lines.forEach((line, idx) => {
    STORE_WRITE_RE.lastIndex = 0;
    const write = STORE_WRITE_RE.exec(line);
    if (!write) return;
    const balanced = KV_CALL_RE.test(line.slice(write.index));
    const stmt = statementFrom(lines, idx, write.index, balanced);
    for (const name of stmt.matchAll(SENSITIVE_NAME_RE)) {
      if (SAFE_NAME_PREFIX_RE.test(name[0])) continue;
      const target = balanced ? "KV or cache" : "SQL";
      add("TGC-003", idx + 1, `Sensitive name "${name[0]}" is written to ${target} storage in tgcloud code.`);
      break;
    }
  });

  return findings;
}
