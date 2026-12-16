/**
 * Automatic fixes for @cachly-dev/audit-rules. Pure functions, no file access.
 *
 * Only changes that cannot alter meaning are made here. Zero-width spaces and word joiners
 * never carry text. A BOM (U+FEFF) only counts as junk when it is not the first character.
 * ZWJ and ZWNJ (U+200D, U+200C) are NOT touched: emoji sequences and some scripts need them.
 * BiDi controls and Tag Block characters are reported by INJ-004 but never changed here,
 * because removing them can change what a line says.
 */

/** Returns the content without the safe zero-width characters, and how many were removed. */
export function removeSafeInvisibles(content) {
  let out = "";
  let removed = 0;
  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (ch === "\u200B" || ch === "\u2060" || (ch === "\uFEFF" && i > 0)) {
      removed++;
      continue;
    }
    out += ch;
  }
  return { content: out, removed };
}
