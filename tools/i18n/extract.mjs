// SENTINEL-AGENTIC-FIM — extraction of the console texts (AST, acorn).
// node tools/i18n/extract.mjs WEB_DIR  →  JSON array of the French strings
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
const require = createRequire(process.env.ACORN_DIR ? path.join(process.env.ACORN_DIR, "x.js") : import.meta.url);
const acorn = require("acorn");
const walk = require("acorn-walk");

const web = process.argv[2];
const files = fs.readdirSync(path.join(web, "js")).filter((f) => f.endsWith(".js") && !f.startsWith("i18n")).map((f) => path.join(web, "js", f));
const out = new Set();
const norm = (s) => s.replace(/\s+/g, " ").trim();
const french = (t) => /[A-Za-zÀ-ÿ]{2}/.test(t) && (/[À-ÿ]/.test(t) || /\b(le|la|les|de|des|du|un|une|et|ou|en|au|aux|par|pour|sur|avec|sans|est|sont|à)\b/.test(t) || /^[A-ZÀ-Ý][a-zà-ÿ]+/.test(t));
const code = /\$\(|=>|===|&&|\|\||[{};"=]|^#|^\.|^\/|^&|^[a-z-]+:|\bvar\(|rgba?\(|\d+px|^[A-Z][a-z]+[A-Z]\w*$|^(Arrow|Ctrl|Enter|Escape)/;
function add(raw) {
  // markup: text between tags and attribute values shown to users; a quasi of
  // a template literal may start inside a tag (tail) or end inside one (head)
  for (const m of raw.matchAll(/(?:placeholder|title|aria-label|alt)="([^"$]+)"/g)) push(m[1]);
  let html = raw.replace(/<(script|style)[\s\S]*?<\/\1>/g, " ");
  const gt = html.indexOf(">"), lt = html.indexOf("<");
  if (gt >= 0 && (lt < 0 || gt < lt)) html = html.slice(gt + 1);
  html = html.replace(/<[^>]*$/, "");
  for (const part of html.split(/<[^>]*>/)) push(part);
}
function push(t) {
  t = norm(t);
  if (t.length < 2 || code.test(t) || !french(t)) return;
  if (/^[a-z0-9_-]+( [a-z0-9_-]+)*$/.test(t) && !/[à-ÿ]/.test(t)) return; // classes, identifiers
  out.add(t);
}
for (const f of files) {
  const ast = acorn.parse(fs.readFileSync(f, "utf8"), { ecmaVersion: "latest", sourceType: "script" });
  walk.full(ast, (n) => {
    if (n.type === "Literal" && typeof n.value === "string") add(n.value);
    if (n.type === "TemplateLiteral") for (const q of n.quasis) add(q.value.cooked ?? q.value.raw);
  });
}
const idx = fs.readFileSync(path.join(web, "index.html"), "utf8");
add(idx);
process.stdout.write(JSON.stringify([...out].sort(), null, 0));
