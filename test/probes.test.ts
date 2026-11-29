import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { READ_ONLY_PROBES, runProbe, type Probe } from "../src/probes.js";
import { createProbeTool } from "../src/tools.js";
import { isGoneWithin, makeTempDir } from "./helpers.js";

test("the probe tool hides secret values in probe output", async () => {
  const probe: Probe = { name: "env_line", description: "Prints a line with a key.", argv: ["echo", "0 3 * * * API_KEY=fake-key /usr/bin/sync"] };
  const result = await createProbeTool([probe]).execute("call", { name: "env_line" });
  assert.deepEqual(result.content, [{ type: "text", text: "[exit code: 0]\n0 3 * * * API_KEY=[redacted] /usr/bin/sync\n" }]);
});

test("a probe that outlives its timeout is killed together with its children", async (t) => {
  const pidFile = join(await makeTempDir(t), "pids");
  const probe: Probe = {
    name: "sleeper",
    description: "Starts a child and waits.",
    argv: ["sh", "-c", 'sleep 30 & echo "$$ $!" > "$1"; wait', "sh", pidFile],
  };
  const started = Date.now();
  const output = await runProbe(probe, { timeoutMs: 500 });

  assert.equal(output.timedOut, true);
  assert.ok(Date.now() - started < 3000);
  const pids = (await readFile(pidFile, "utf8")).trim().split(" ").map(Number);
  assert.equal(pids.length, 2);
  for (const pid of pids) assert.equal(await isGoneWithin(pid, 2000), true, `process ${pid} is still running`);
});

test("a probe resolves as timed out even when an escaped process keeps its output open", async (t) => {
  const pidFile = join(await makeTempDir(t), "pid");
  const probe: Probe = {
    name: "escaper",
    description: "Leaves a process in its own session holding stdout.",
    argv: ["sh", "-c", `setsid sh -c 'echo $$ > "$1"; exec sleep 30' sh "$1" &`, "sh", pidFile],
  };
  const started = Date.now();
  const output = await runProbe(probe, { timeoutMs: 100 });
  const elapsed = Date.now() - started;
  process.kill(Number(await readFile(pidFile, "utf8")), "SIGKILL");

  assert.equal(output.timedOut, true);
  assert.ok(elapsed >= 7000 && elapsed < 9000, `resolved after ${elapsed} ms`);
});

test("the authorized key options probe keeps options and comments and hides each key", async (t) => {
  const file = join(await makeTempDir(t), "authorized_keys");
  await writeFile(
    file,
    [
      'command="/usr/bin/rrsync -ro /srv",restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeEd25519KeyForTests0123456789abcdef me@host',
      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQFakeRsaKey+/forTests== work laptop key",
      'from="192.0.2.0/24",command="echo \\"ssh-rsa AAAA\\"" ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYFake= ops',
      "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tFake yubikey",
      "",
    ].join("\n"),
  );
  const probe = READ_ONLY_PROBES.find((candidate) => candidate.name === "authorized_key_options");
  assert.ok(probe);
  const [command, ...args] = probe.argv.slice(probe.argv.indexOf("-exec") + 1, probe.argv.indexOf("{}"));
  assert.equal(command, "sed");

  const output = execFileSync(command, [...args, file], { encoding: "utf8" });

  assert.deepEqual(output.split("\n"), [
    file,
    'command="/usr/bin/rrsync -ro /srv",restrict ssh-ed25519 <key> me@host',
    "ssh-rsa <key> work laptop key",
    'from="192.0.2.0/24",command="echo \\"ssh-rsa AAAA\\"" ecdsa-sha2-nistp256 <key> ops',
    "sk-ssh-ed25519@openssh.com <key> yubikey",
    "",
  ]);
});
