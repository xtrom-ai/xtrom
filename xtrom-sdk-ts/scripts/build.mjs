// Zero-dependency build: src/**/*.ts → dist/**/*.js using Node's built-in type stripper.
// Node refuses to strip types inside node_modules, so the published package must ship JS.
import { chmodSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

process.removeAllListeners("warning"); // stripTypeScriptTypes is flagged experimental
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "src");
const dist = join(root, "dist");
rmSync(dist, { recursive: true, force: true });

const walk = (d) => readdirSync(d, { withFileTypes: true })
  .flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : e.name.endsWith(".ts") ? [join(d, e.name)] : []));

let n = 0;
for (const file of walk(src)) {
  const js = stripTypeScriptTypes(readFileSync(file, "utf8"), { mode: "strip" })
    // relative specifiers: "./x.ts" → "./x.js" (static and dynamic imports, re-exports)
    .replace(/((?:from|import)\s*\(?\s*["'])(\.{1,2}\/[^"']+)\.ts(["'])/g, "$1$2.js$3");
  const out = join(dist, relative(src, file)).replace(/\.ts$/, ".js");
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, js);
  if (js.startsWith("#!")) chmodSync(out, 0o755);
  n++;
}
console.log(`built ${n} modules → ${relative(process.cwd(), dist) || "dist"}`);
