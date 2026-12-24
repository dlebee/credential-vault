#!/usr/bin/env node
// Fail the build if forbidden APIs, remote URLs, or inline handlers appear.
import { fileURLToPath } from "node:url";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SCAN = ["src"];
const FORBIDDEN = [
  { name: "dangerouslySetInnerHTML", re: /dangerouslySetInnerHTML/ },
  { name: "innerHTML", re: /innerHTML/ },
  { name: "eval", re: /\beval\b/ },
  { name: "new Function", re: /\bnew\s+Function\b/ },
];
const REMOTE = /(?:https?:\/\/|(?<![:\\])\/\/[a-z0-9.-]+\.)(?!127\.0\.0\.1\b)/i;
const INLINE_HANDLER = /\son[a-z]+\s*=/i;
const INLINE_SCRIPT = /<script(?![^>]*\bsrc=)[^>]*>/i;
const INLINE_STYLE_TAG = /<style[\s>]/i;
const STYLE_ATTR = /\sstyle\s*=/i;

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p, out);
    else if (/\.(js|jsx|mjs|css|html)$/.test(name)) out.push(p);
  }
  return out;
}

const hits = [];
for (const rel of SCAN) {
  const dir = join(ROOT, rel);
  for (const file of walk(dir)) {
    const text = readFileSync(file, "utf8");
    const lines = text.split(/\n/);
    const relFile = relative(ROOT, file);
    lines.forEach((line, i) => {
      for (const f of FORBIDDEN) {
        if (f.re.test(line)) hits.push(relFile + ":" + (i + 1) + ": " + f.name);
      }
      if (REMOTE.test(line) && !/127\.0\.0\.1/.test(line)) {
        hits.push(relFile + ":" + (i + 1) + ": remote URL");
      }
    });
    if (file.endsWith(".html")) {
      if (INLINE_HANDLER.test(text)) hits.push(relFile + ": inline handler");
      if (INLINE_SCRIPT.test(text)) hits.push(relFile + ": inline script");
      if (INLINE_STYLE_TAG.test(text)) hits.push(relFile + ": inline style tag");
      if (STYLE_ATTR.test(text)) hits.push(relFile + ": inline style attribute");
    }
  }
}

if (hits.length) {
  console.error("check: forbidden pattern in source:");
  for (const h of hits) console.error("  " + h);
  process.exit(1);
}

console.log(
  "check: ok (" +
    SCAN.join(", ") +
    " scanned; no dangerouslySetInnerHTML, eval, remote URLs, or inline handlers)"
);
