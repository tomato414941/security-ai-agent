import assert from "node:assert/strict";
import { access, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createModels, fauxAssistantMessage, fauxProvider, fauxToolCall, type FauxResponseStep } from "@earendil-works/pi-ai";
import { runCli } from "../src/cli.js";
import { createJsonlTraceSink, runAgent, type TraceRecord } from "../src/harness.js";
import type { Probe } from "../src/probes.js";
import { createProbeTool, createReadFileTool } from "../src/tools.js";
import { makeTempDir } from "./helpers.js";

const ECHO_PROBE: Probe = { name: "echo_test", description: "Prints a fixed line.", argv: ["echo", "PermitRootLogin yes"] };

function setup(responses: FauxResponseStep[]) {
  const faux = fauxProvider();
  faux.setResponses(responses);
  const models = createModels();
  models.setProvider(faux.provider);
  const model = faux.getModel();
  return {
    faux,
    model,
    models,
    spec: `${model.provider}/${model.id}`,
    streamFn: (...args: Parameters<typeof models.streamSimple>) => models.streamSimple(...args),
  };
}

const FINDING = { severity: "high", title: "Root can log in over SSH", evidence: "echo_test: PermitRootLogin yes" };

function markerProbe(name: string, marker: string): Probe {
  return { name, description: "Leaves a marker file when it runs.", argv: ["touch", marker] };
}

async function exists(path: string): Promise<boolean> {
  return access(path).then(
    () => true,
    () => false,
  );
}

test("runs probes, records findings and traces every step until the model finishes", async () => {
  const { model, streamFn } = setup([
    fauxAssistantMessage(fauxToolCall("run_probe", { name: "echo_test" })),
    fauxAssistantMessage(fauxToolCall("report_finding", FINDING)),
    fauxAssistantMessage("Checked SSH. One issue."),
  ]);
  const records: TraceRecord[] = [];
  let streamed = "";
  const result = await runAgent({
    prompt: "inspect",
    model,
    streamFn,
    tools: [createProbeTool([ECHO_PROBE])],
    trace: (record) => records.push(record),
    onText: (delta) => (streamed += delta),
  });

  assert.deepEqual(result.outcome, { kind: "completed", finalText: "Checked SSH. One issue." });
  assert.deepEqual(result.findings, [FINDING]);
  assert.equal(result.turns, 3);
  assert.equal(streamed, "Checked SSH. One issue.");
  const probeEnd = records.find((record) => record.kind === "tool_end" && record.toolName === "run_probe");
  assert.ok(probeEnd?.kind === "tool_end" && probeEnd.output.includes("PermitRootLogin yes"));
  assert.deepEqual(
    [...new Set(records.map((record) => record.kind))],
    ["run_start", "tool_start", "tool_end", "turn_end", "finding", "run_end"],
  );
});

test("stops at the turn limit without running the tools the last allowed turn asks for", async (t) => {
  const dir = await makeTempDir(t);
  const probes = [markerProbe("first", join(dir, "first")), markerProbe("second", join(dir, "second"))];
  const { faux, model, streamFn } = setup([
    fauxAssistantMessage(fauxToolCall("run_probe", { name: "first" })),
    fauxAssistantMessage(fauxToolCall("run_probe", { name: "second" })),
    fauxAssistantMessage("never requested"),
  ]);
  const result = await runAgent({ prompt: "inspect", model, streamFn, tools: [createProbeTool(probes)], maxTurns: 2 });

  assert.deepEqual(result.outcome, { kind: "max_turns", turns: 2 });
  assert.equal(await exists(join(dir, "first")), true);
  assert.equal(await exists(join(dir, "second")), false);
  assert.equal(faux.state.callCount, 2);
});

test("still records a finding reported in the last allowed turn", async () => {
  const { model, streamFn } = setup([fauxAssistantMessage(fauxToolCall("report_finding", FINDING))]);
  const result = await runAgent({ prompt: "inspect", model, streamFn, tools: [], maxTurns: 1 });
  assert.deepEqual(result.outcome, { kind: "max_turns", turns: 1 });
  assert.deepEqual(result.findings, [FINDING]);
});

test("returns aborted without calling the model or a tool when the signal is already aborted", async (t) => {
  const marker = join(await makeTempDir(t), "ran");
  const { faux, model, streamFn } = setup([fauxAssistantMessage(fauxToolCall("run_probe", { name: "marker" }))]);
  const controller = new AbortController();
  controller.abort();
  const result = await runAgent({
    prompt: "inspect",
    model,
    streamFn,
    tools: [createProbeTool([markerProbe("marker", marker)])],
    signal: controller.signal,
  });

  assert.deepEqual(result.outcome, { kind: "aborted", reason: "signal" });
  assert.equal(faux.state.callCount, 0);
  assert.equal(await exists(marker), false);
});

test("finishes normally when the last allowed turn needs no more tools", async () => {
  const { model, streamFn } = setup([
    fauxAssistantMessage(fauxToolCall("run_probe", { name: "echo_test" })),
    fauxAssistantMessage("Done."),
  ]);
  const result = await runAgent({ prompt: "inspect", model, streamFn, tools: [createProbeTool([ECHO_PROBE])], maxTurns: 2 });
  assert.deepEqual(result.outcome, { kind: "completed", finalText: "Done." });
});

test("reports a provider error as an error outcome", async () => {
  const { model, streamFn } = setup([fauxAssistantMessage("", { stopReason: "error", errorMessage: "rate limit" })]);
  const result = await runAgent({ prompt: "inspect", model, streamFn, tools: [] });
  assert.deepEqual(result.outcome, { kind: "error", message: "rate limit" });
});

test("reports a final response cut off at the output token limit as an error", async () => {
  const { model, streamFn } = setup([fauxAssistantMessage("Summary of what I chec", { stopReason: "length" })]);
  const result = await runAgent({ prompt: "inspect", model, streamFn, tools: [] });
  assert.deepEqual(result.outcome, { kind: "error", message: "the response was cut off at the output token limit" });
});

test("reports a response the provider aborted on its own as an error", async () => {
  const { model, streamFn } = setup([fauxAssistantMessage("", { stopReason: "aborted", errorMessage: "stream closed" })]);
  const result = await runAgent({ prompt: "inspect", model, streamFn, tools: [] });
  assert.deepEqual(result.outcome, { kind: "error", message: "stream closed" });
});

test("aborts a slow probe when the run times out", async () => {
  const slow: Probe = { name: "slow", description: "Sleeps.", argv: ["sleep", "10"] };
  const { model, streamFn } = setup([fauxAssistantMessage(fauxToolCall("run_probe", { name: "slow" })), fauxAssistantMessage("x")]);
  const started = Date.now();
  const result = await runAgent({ prompt: "inspect", model, streamFn, tools: [createProbeTool([slow])], timeoutMs: 300 });
  assert.deepEqual(result.outcome, { kind: "aborted", reason: "timeout" });
  assert.ok(Date.now() - started < 3000);
});

test("refuses to read files that may hold credentials and reads other files by line range", async (t) => {
  const dir = await makeTempDir(t);
  await writeFile(join(dir, "id_ed25519"), "PRIVATE");
  await writeFile(join(dir, "sshd.conf"), "a\nb\nc\n");
  const { model, streamFn } = setup([
    fauxAssistantMessage(fauxToolCall("read_file", { path: join(dir, "id_ed25519") })),
    fauxAssistantMessage(fauxToolCall("read_file", { path: join(dir, "sshd.conf"), startLine: 2, maxLines: 1 })),
    fauxAssistantMessage("ok"),
  ]);
  const records: TraceRecord[] = [];
  await runAgent({ prompt: "read", model, streamFn, tools: [createReadFileTool({ roots: [dir] })], trace: (record) => records.push(record) });
  const reads = records.filter((record) => record.kind === "tool_end");
  assert.ok(reads[0]?.kind === "tool_end" && reads[0].isError && !reads[0].output.includes("PRIVATE"));
  assert.ok(reads[1]?.kind === "tool_end" && !reads[1].isError && reads[1].output === "b");
});

test("the CLI writes a JSONL trace and exits with the outcome's code", async () => {
  const dir = await mkdtemp(join(tmpdir(), "security-ai-agent-"));
  const tracePath = join(dir, "trace.jsonl");
  const { models, spec } = setup([fauxAssistantMessage("Nothing to report.")]);
  let out = "";
  const code = await runCli(["run", "--model", spec, "--trace", tracePath, "--json", "check"], {
    stdout: (text) => (out += text),
    stderr: () => {},
    models,
  });
  assert.equal(code, 0);
  assert.equal(JSON.parse(out).outcome.kind, "completed");
  const kinds = (await readFile(tracePath, "utf8")).trim().split("\n").map((line) => JSON.parse(line).kind);
  assert.deepEqual(kinds, ["run_start", "turn_end", "run_end"]);
});

test("the CLI rejects an unknown model and a malformed flag", async () => {
  const { models } = setup([]);
  let err = "";
  const io = { stdout: () => {}, stderr: (text: string) => (err += text), models };
  assert.equal(await runCli(["run", "--model", "nobody/none"], io), 1);
  assert.match(err, /Unknown model/);
  assert.equal(await runCli(["run", "--max-turns", "0"], io), 1);
  assert.match(err, /--max-turns must be a positive integer/);
});

test("the JSONL sink appends records in order", async () => {
  const dir = await mkdtemp(join(tmpdir(), "security-ai-agent-"));
  const sink = createJsonlTraceSink(join(dir, "nested", "t.jsonl"));
  for (let turn = 1; turn <= 3; turn += 1) sink({ ts: "t", runId: "r", kind: "turn_end", turn, stopReason: "stop", text: "" });
  await sink.flush();
  const turns = (await readFile(join(dir, "nested", "t.jsonl"), "utf8")).trim().split("\n").map((line) => JSON.parse(line).turn);
  assert.deepEqual(turns, [1, 2, 3]);
});
