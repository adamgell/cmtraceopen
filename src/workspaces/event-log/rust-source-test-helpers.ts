/** Normalize checkout line endings before scanning Rust source imported with Vite's `?raw`. */
function normalizeLineEndings(text: string): string {
  return text.replace(/\r\n/g, "\n");
}

/** The text without whitespace, so reformatting does not matter. */
const squash = (text: string): string => text.replace(/\s+/g, "");

/**
 * The text without whitespace and without `//` line comments, so a reworded comment does not
 * matter either. A `//` inside a string literal is cut too; no item a pin reads has one.
 */
export function squashCode(text: string): string {
  return squash(normalizeLineEndings(text).replace(/\/\/[^\n]*/g, ""));
}

/**
 * The text of the item that starts at `start` (a signature), through the brace that closes its body,
 * with LF line endings. Braces inside string literals and line comments do not count. It throws when
 * the signature is missing or not unique, or the body never closes.
 */
export function itemText(source: string, start: string): string {
  const text = normalizeLineEndings(source);
  const at = text.indexOf(start);
  if (at < 0) throw new Error(`the Rust source no longer has \`${start}\``);
  if (text.indexOf(start, at + 1) >= 0) throw new Error(`\`${start}\` is no longer unique`);
  let depth = 0;
  let opened = false;
  for (let index = at; index < text.length; index += 1) {
    const char = text[index] as string;
    if (char === "/" && text[index + 1] === "/") {
      while (index < text.length && text[index] !== "\n") index += 1;
    } else if (char === '"') {
      index += 1;
      while (index < text.length && text[index] !== '"') {
        if (text[index] === "\\") index += 1;
        index += 1;
      }
    } else if (char === "{") {
      depth += 1;
      opened = true;
    } else if (char === "}") {
      depth -= 1;
      if (opened && depth === 0) return text.slice(at, index + 1);
    }
  }
  throw new Error(`\`${start}\` has no closing brace`);
}
