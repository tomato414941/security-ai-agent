import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { runProbe, type Probe } from "../src/probes.js";
import { isGoneWithin, makeTempDir } from "./helpers.js";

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
