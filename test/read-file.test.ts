import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createReadFileTool, READ_LIMIT_BYTES } from "../src/tools.js";
import { makeTempDir } from "./helpers.js";

async function readThrough(tool: ReturnType<typeof createReadFileTool>, params: Parameters<typeof tool.execute>[1]) {
  const result = await tool.execute("call", params);
  const [block] = result.content;
  return { isError: result.isError === true, text: block?.type === "text" ? block.text : "" };
}

async function makeRoot(t: TestContext) {
  const base = await makeTempDir(t);
  const root = join(base, "etc");
  await mkdir(root);
  return { base, root, tool: createReadFileTool({ roots: [root] }) };
}

test("read_file refuses /proc/self/environ", async () => {
  const result = await readThrough(createReadFileTool(), { path: "/proc/self/environ" });
  assert.equal(result.isError, true);
  assert.equal(result.text, "Only files under /etc or /usr/lib/systemd are read.");
});

test("read_file refuses a symlink inside a root that points outside it", async (t) => {
  const { base, root, tool } = await makeRoot(t);
  await writeFile(join(base, "outside.conf"), "outside content\n");
  await symlink(join(base, "outside.conf"), join(root, "inside.conf"));
  const result = await readThrough(tool, { path: join(root, "inside.conf") });
  assert.equal(result.isError, true);
  assert.doesNotMatch(result.text, /outside content/);
});

test("read_file refuses a sibling directory whose name only starts with the root's name", async (t) => {
  const { root, tool } = await makeRoot(t);
  await mkdir(`${root}foo`);
  await writeFile(join(`${root}foo`, "app.conf"), "sibling content\n");
  const result = await readThrough(tool, { path: join(`${root}foo`, "app.conf") });
  assert.equal(result.isError, true);
  assert.doesNotMatch(result.text, /sibling content/);
});

test("read_file refuses a FIFO inside a root and returns at once", async (t) => {
  const { root, tool } = await makeRoot(t);
  execFileSync("mkfifo", [join(root, "pipe")]);
  const result = await Promise.race([readThrough(tool, { path: join(root, "pipe") }), delay(2000, "hung", { ref: false })]);
  assert.deepEqual(result, { isError: true, text: "Only regular files are read." });
});

test("read_file refuses files whose names suggest credentials", async (t) => {
  const { root, tool } = await makeRoot(t);
  for (const name of ["id_ed25519", "server.key", "site.pem", ".env", "prod.env", ".pgpass", "htpasswd", "shadow", "api-token"]) {
    await writeFile(join(root, name), "PRIVATE MATERIAL\n");
    const result = await readThrough(tool, { path: join(root, name) });
    assert.deepEqual(result, { isError: true, text: "This file may hold credentials and is not read." }, name);
  }
});

test("read_file reads a normal file inside a root with secret values redacted", async (t) => {
  const { root, tool } = await makeRoot(t);
  await writeFile(join(root, "app.conf"), "listen = 127.0.0.1:8080\ndb_password = fake pass\nworkers = 4\n");
  const result = await readThrough(tool, { path: join(root, "app.conf") });
  assert.deepEqual(result, { isError: false, text: "listen = 127.0.0.1:8080\ndb_password = [redacted]\nworkers = 4\n" });
});

test("read_file reads only the first part of a file larger than the read bound and says so", async (t) => {
  const { root, tool } = await makeRoot(t);
  const lineCount = Math.ceil((READ_LIMIT_BYTES * 1.5) / 12);
  const lines = Array.from({ length: lineCount }, (_, index) => `line ${String(index + 1).padStart(6, "0")}`);
  await writeFile(join(root, "big.conf"), `${lines.join("\n")}\n`);
  const result = await readThrough(tool, { path: join(root, "big.conf"), startLine: lineCount, maxLines: 1 });
  assert.equal(result.isError, false);
  assert.doesNotMatch(result.text, new RegExp(lines.at(-1) ?? "missing"));
  assert.match(result.text, /the file is larger than 256 KiB; only its first 256 KiB were read/);
});
