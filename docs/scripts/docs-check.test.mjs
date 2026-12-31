import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { checkFenceMarkers, checkLinks, findUnmarkedFences, main } from "./docs-check.mjs";

const testdata = join(dirname(fileURLToPath(import.meta.url)), "testdata");

test("ok.html passes the link and anchor check", async () => {
  assert.deepEqual(await checkLinks(testdata, "/", ["ok.html"]), []);
});

test("broken-anchor.html fails and names the missing anchor", async () => {
  const problems = await checkLinks(testdata, "/", ["broken-anchor.html"]);
  assert.equal(problems.length, 1);
  assert.match(problems[0], /missing-section/);
});

test("page discovery finds the broken fixture and only that one", async () => {
  const problems = await checkLinks(testdata, "/");
  assert.equal(problems.length, 1);
  assert.match(problems[0], /^broken-anchor\.html: /);
});

test("fence without a marker is reported with its line", () => {
  const text = "```bash\necho hi\n```\n\n```bash executed\necho ok\n```\n";
  assert.deepEqual(findUnmarkedFences(text), [{ line: 1, info: "bash" }]);
});

test("source scan fails on a fence without a marker", async () => {
  const dir = await mkdtemp(join(tmpdir(), "docs-check-"));
  try {
    await writeFile(join(dir, "page.md"), "```text\nplain\n```\n");
    const problems = await checkFenceMarkers(dir);
    assert.equal(problems.length, 1);
    assert.match(problems[0], /page\.md:1:/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("--help exits 0", async () => {
  assert.equal(await main(["--help"]), 0);
});
