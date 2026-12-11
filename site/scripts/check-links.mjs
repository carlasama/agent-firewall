// Fails if a page in dist/ links to a page or file on this site that does not
// exist, or to an anchor that is not on the target page. External links are
// not checked (that needs the network and the repo published).
import { readFileSync, readdirSync, existsSync, statSync } from "node:fs";
import { join, relative } from "node:path";

// The same BASE_PATH the build used: every internal link must start with it.
const base = (process.env.BASE_PATH || "").replace(/\/$/, "");
const dist = new URL("../dist/", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");

function* htmlFiles(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* htmlFiles(p);
    else if (e.name.endsWith(".html")) yield p;
  }
}

function targetFile(path) {
  if (base && path !== base && !path.startsWith(base + "/")) return null;
  const clean = decodeURIComponent(path.split("?")[0]).slice(base.length);
  const p = join(dist, clean);
  if (existsSync(p) && statSync(p).isFile()) return p;
  const index = join(p, "index.html");
  return existsSync(index) ? index : null;
}

const ids = new Map();
function idsOf(file) {
  if (!ids.has(file)) {
    const html = readFileSync(file, "utf8");
    ids.set(file, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
  }
  return ids.get(file);
}

let checked = 0;
const broken = [];
for (const file of htmlFiles(dist)) {
  const html = readFileSync(file, "utf8");
  const page = base + "/" + relative(dist, file).replace(/\\/g, "/").replace(/index\.html$/, "");
  for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
    const url = m[1].replace(/&amp;/g, "&");
    if (/^(https?:|mailto:|data:|javascript:)/.test(url) || url.startsWith("//")) continue;
    const [pathPart, hash] = url.split("#");
    const resolved = pathPart === "" ? page : new URL(pathPart, "http://x" + page).pathname;
    const target = targetFile(resolved);
    checked++;
    if (!target) {
      broken.push(`${page}: ${url} (no such page or file)`);
    } else if (hash && target.endsWith(".html") && !idsOf(target).has(decodeURIComponent(hash))) {
      broken.push(`${page}: ${url} (no #${hash} on the target page)`);
    }
  }
}

if (broken.length) {
  console.error(`${broken.length} broken link(s):\n` + broken.join("\n"));
  process.exit(1);
}
console.log(`links ok: ${checked} internal links checked`);
