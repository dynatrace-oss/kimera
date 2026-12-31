import { copyFile, mkdir, readdir, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const docsRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const groups = ["architecture", "security"];

for (const group of groups) {
  const sourceDir = join(docsRoot, group);
  const targetDir = join(docsRoot, "public", "generated", group);
  await rm(targetDir, { recursive: true, force: true });
  await mkdir(targetDir, { recursive: true });

  const files = (await readdir(sourceDir, { withFileTypes: true }))
    .filter((entry) => entry.isFile() && entry.name.endsWith(".md"))
    .map((entry) => entry.name)
    .sort();

  for (const file of files) {
    await copyFile(join(sourceDir, file), join(targetDir, file));
  }
}
