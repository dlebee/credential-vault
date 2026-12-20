#!/usr/bin/env node
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "dist");
mkdirSync(join(dist, "assets"), { recursive: true });

await esbuild.build({
  absWorkingDir: root,
  entryPoints: ["src/main.jsx"],
  bundle: true,
  minify: true,
  format: "iife",
  target: ["safari16"],
  jsx: "automatic",
  jsxImportSource: "preact",
  outfile: join(dist, "app.js"),
  loader: { ".json": "json", ".png": "file" },
  assetNames: "assets/[name]",
  publicPath: ".",
  logLevel: "info",
  define: {
    "process.env.NODE_ENV": '"production"',
    __CV_VERSION__: JSON.stringify(process.env.CV_VERSION || "dev"),
  },
});

const css = [
  readFileSync(join(root, "src/tokens.css"), "utf8"),
  readFileSync(join(root, "src/styles.css"), "utf8"),
  // The terminal's own stylesheet, served with ours (no injected styles).
  readFileSync(join(root, "node_modules/@xterm/xterm/css/xterm.css"), "utf8"),
].join("\n");
writeFileSync(join(dist, "app.css"), css);
writeFileSync(join(dist, "index.html"), readFileSync(join(root, "src/index.html"), "utf8"));
cpSync(join(root, "src/assets"), join(dist, "assets"), { recursive: true });

const html = readFileSync(join(dist, "index.html"), "utf8");
if (/https?:\/\/(?!127\.0\.0\.1)/i.test(html) || /cdn|unpkg|jsdelivr/i.test(html)) {
  console.error("build: dist/index.html must not load a remote URL");
  process.exit(1);
}

console.log("build: wrote dist/index.html, dist/app.js, dist/app.css, dist/assets");
