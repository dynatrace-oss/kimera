// Checks internal links and anchors in the built site, and code fence markers in the source.
import { readdir, readFile, stat } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const docsRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const DEFAULT_DIST = join(docsRoot, "dist");
const DEFAULT_SRC = join(docsRoot, "src", "content", "docs");
const DEFAULT_BASE = "/kimera";
const FENCE_MARKERS = ["illustrative", "executed"];
const EXTERNAL_HREF = /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i;
const FENCE_LINE = /^(\s*)(`{3,}|~{3,})(.*)$/;

const USAGE = `Usage: node docs/scripts/docs-check.mjs [--dist <dir>] [--src <dir>] [--base <path>]

Checks internal links and anchors in the built site and that every code fence
in the source has an "illustrative" or "executed" marker.

Options:
  --dist <dir>   built site (default: docs/dist)
  --src <dir>    markdown source (default: docs/src/content/docs)
  --base <path>  site base path (default: /kimera)
  -h, --help     show this message
`;

export function parseArgs(argv) {
  const opts = { dist: DEFAULT_DIST, src: DEFAULT_SRC, base: DEFAULT_BASE, help: false };
  const keys = { "--dist": "dist", "--src": "src", "--base": "base" };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "-h" || argv[i] === "--help") {
      opts.help = true;
    } else if (keys[argv[i]] && i + 1 < argv.length) {
      opts[keys[argv[i]]] = argv[i + 1];
      i += 1;
    } else {
      throw new Error(`unknown or incomplete option: ${argv[i]}`);
    }
  }
  return opts;
}

async function isFile(path) {
  try {
    return (await stat(path)).isFile();
  } catch {
    return false;
  }
}

async function walk(dir, keep) {
  const found = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...(await walk(full, keep)));
    } else if (keep(entry.name)) {
      found.push(full);
    }
  }
  return found.sort();
}

// Site path of a built page, e.g. dist/kimera/a/index.html -> /kimera/a/ (base prepended later).
function pagePath(distDir, file, base) {
  const rel = relative(distDir, file).split("\\").join("/");
  const url = `${base.replace(/\/$/, "")}/${rel}`;
  return url.endsWith("/index.html") ? url.slice(0, -"index.html".length) : url;
}

export function collectIds(html) {
  const ids = new Set();
  for (const m of html.matchAll(/\sid=(?:"([^"]*)"|'([^']*)')/g)) ids.add(m[1] ?? m[2]);
  for (const m of html.matchAll(/<a\b[^>]*\sname=(?:"([^"]*)"|'([^']*)')/g)) ids.add(m[1] ?? m[2]);
  return ids;
}

export function collectHrefs(html) {
  const hrefs = [];
  for (const m of html.matchAll(/\shref=(?:"([^"]*)"|'([^']*)')/g)) {
    hrefs.push((m[1] ?? m[2]).replaceAll("&amp;", "&"));
  }
  return hrefs;
}

// Maps a site path under the base to a built file, or null when none exists.
async function resolveFile(distDir, rel) {
  const candidates =
    rel === "" || rel.endsWith("/") ? [`${rel}index.html`] : [rel, `${rel}/index.html`];
  for (const candidate of candidates) {
    const full = join(distDir, candidate);
    if (await isFile(full)) return full;
  }
  return null;
}

// Checks every href in the given pages (relative to distDir, default: all .html files).
export async function checkLinks(distDir, base = DEFAULT_BASE, pages = null) {
  const files =
    pages ??
    (await walk(distDir, (name) => name.endsWith(".html"))).map((f) => relative(distDir, f));
  const prefix = base.endsWith("/") ? base : `${base}/`;
  const idCache = new Map();
  const problems = [];

  for (const page of files) {
    const file = join(distDir, page);
    const from = pagePath(distDir, file, base);
    for (const href of collectHrefs(await readFile(file, "utf8"))) {
      if (!href || EXTERNAL_HREF.test(href)) continue;
      const url = new URL(href, `http://site${from}`);
      const path = decodeURIComponent(url.pathname);
      if (!path.startsWith(prefix) && path !== prefix.slice(0, -1)) {
        problems.push(`${page}: link outside base ${base}: ${href}`);
        continue;
      }
      const target = await resolveFile(distDir, path.slice(prefix.length));
      if (!target) {
        problems.push(`${page}: broken link ${href}`);
        continue;
      }
      const hash = decodeURIComponent(url.hash.slice(1));
      if (hash && target.endsWith(".html")) {
        if (!idCache.has(target)) {
          idCache.set(target, collectIds(await readFile(target, "utf8")));
        }
        if (!idCache.get(target).has(hash)) {
          const targetName = relative(distDir, target);
          problems.push(`${page}: broken anchor ${href}: no id "${hash}" in ${targetName}`);
        }
      }
    }
  }
  return problems;
}

// Returns { line, info } for each fenced block whose info string has no marker.
export function findUnmarkedFences(text) {
  const unmarked = [];
  let open = null;
  const lines = text.split("\n");
  for (let idx = 0; idx < lines.length; idx += 1) {
    const m = FENCE_LINE.exec(lines[idx]);
    if (!m) continue;
    const [, , fence, rawInfo] = m;
    const info = rawInfo.trim();
    if (open) {
      if (fence[0] === open.char && fence.length >= open.length && info === "") open = null;
      continue;
    }
    open = { char: fence[0], length: fence.length };
    const tokens = info.split(/\s+/);
    if (!tokens.some((token) => FENCE_MARKERS.includes(token))) {
      unmarked.push({ line: idx + 1, info });
    }
  }
  return unmarked;
}

export async function checkFenceMarkers(srcDir) {
  const files = await walk(srcDir, (name) => /\.mdx?$/.test(name));
  const problems = [];
  for (const file of files) {
    for (const { line } of findUnmarkedFences(await readFile(file, "utf8"))) {
      const shown = relative(process.cwd(), file);
      problems.push(`${shown}:${line}: code fence lacks an "illustrative" or "executed" marker`);
    }
  }
  return problems;
}

export async function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`docs-check: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    console.log(USAGE);
    return 0;
  }
  let problems;
  try {
    problems = [
      ...(await checkLinks(opts.dist, opts.base)),
      ...(await checkFenceMarkers(opts.src)),
    ];
  } catch (err) {
    console.error(`docs-check: ${err.message}`);
    return 2;
  }
  if (problems.length > 0) {
    for (const problem of problems) console.error(problem);
    console.error(`docs-check: ${problems.length} problem(s)`);
    return 1;
  }
  console.log("docs-check: links, anchors and fence markers ok");
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main(process.argv.slice(2));
}
