#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import type { ThinkingLevel } from "@earendil-works/pi-agent-core";
import type { Models } from "@earendil-works/pi-ai";
import { builtinModels } from "@earendil-works/pi-ai/providers/all";
import { openJsonlTraceSink, runAgent, type JsonlTraceSink, type RunOutcome } from "./harness.js";
import { READ_ONLY_PROBES } from "./probes.js";
import { createProbeTool, createReadFileTool } from "./tools.js";

export const DEFAULT_MODEL = "anthropic/claude-opus-5-5";
export const DEFAULT_PROMPT =
  "Inspect this machine for security problems: what is exposed to the network, who can log in and with what privileges, " +
  "whether security updates are applied, and anything that looks out of place. Report each confirmed issue.";

const THINKING_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"] as const satisfies readonly ThinkingLevel[];
const MAX_TURNS_LIMIT = 200;
const TIMEOUT_MS_LIMIT = 3_600_000;

const USAGE = `Usage: security-ai-agent run [options] [prompt]

Runs the security agent on this machine with read-only tools.

Options:
  --model <provider/id>   Model to use (default: ${DEFAULT_MODEL})
  --max-turns <n>         Stop after this many model turns, at most ${MAX_TURNS_LIMIT} (default: 20)
  --timeout-ms <n>        Stop after this many milliseconds, at most ${TIMEOUT_MS_LIMIT} (default: 600000)
  --thinking <level>      ${THINKING_LEVELS.join(", ")} (default: medium)
  --trace <file>          Append a JSON line per event to this file
  --json                  Print the result as JSON instead of text
  -h, --help              Show this help

Exit codes:
  0    The agent finished.
  1    Error: invalid options, no credentials, a model error, or the trace file cannot be written.
  2    Stopped at --max-turns.
  3    Stopped at --timeout-ms.
  130  Interrupted by Ctrl+C or SIGTERM.

Credentials come from the provider's environment variable, such as ANTHROPIC_API_KEY.`;

export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly models?: Models;
  readonly signal?: AbortSignal;
}

function exitCodeOf(outcome: RunOutcome): number {
  switch (outcome.kind) {
    case "completed":
      return 0;
    case "error":
      return 1;
    case "max_turns":
      return 2;
    case "aborted":
      return outcome.reason === "timeout" ? 3 : 130;
  }
}

function integerFromOneTo(max: number, value: string | undefined, flag: string): number | undefined {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > max) throw new Error(`${flag} must be an integer from 1 to ${max}`);
  return parsed;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isThinkingLevel(value: string): value is ThinkingLevel {
  return THINKING_LEVELS.some((level) => level === value);
}

export async function runCli(argv: readonly string[], io: CliIo): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      options: {
        model: { type: "string" },
        "max-turns": { type: "string" },
        "timeout-ms": { type: "string" },
        thinking: { type: "string" },
        trace: { type: "string" },
        json: { type: "boolean" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (error) {
    io.stderr(`${errorMessage(error)}\n\n${USAGE}\n`);
    return 1;
  }
  const { values, positionals } = parsed;
  const [command, ...promptWords] = positionals;
  if (values.help || command === undefined) {
    (values.help ? io.stdout : io.stderr)(`${USAGE}\n`);
    return values.help ? 0 : 1;
  }
  if (command !== "run") {
    io.stderr(`Unknown command: ${command}\n\n${USAGE}\n`);
    return 1;
  }

  let maxTurns: number | undefined;
  let timeoutMs: number | undefined;
  try {
    maxTurns = integerFromOneTo(MAX_TURNS_LIMIT, values["max-turns"], "--max-turns");
    timeoutMs = integerFromOneTo(TIMEOUT_MS_LIMIT, values["timeout-ms"], "--timeout-ms");
  } catch (error) {
    io.stderr(`${errorMessage(error)}\n`);
    return 1;
  }
  const thinking = values.thinking ?? "medium";
  if (!isThinkingLevel(thinking)) {
    io.stderr(`--thinking must be one of: ${THINKING_LEVELS.join(", ")}\n`);
    return 1;
  }
  const spec = values.model ?? DEFAULT_MODEL;
  const slash = spec.indexOf("/");
  if (slash <= 0 || slash === spec.length - 1) {
    io.stderr(`--model must look like provider/model-id\n`);
    return 1;
  }
  const models = io.models ?? builtinModels();
  const provider = spec.slice(0, slash);
  const model = models.getModel(provider, spec.slice(slash + 1));
  if (!model) {
    io.stderr(`Unknown model: ${spec}\n`);
    return 1;
  }
  if (!(await models.checkAuth(provider))) {
    io.stderr(`No credentials for ${provider}. Set the provider's API key, for example ANTHROPIC_API_KEY.\n`);
    return 1;
  }

  let trace: JsonlTraceSink | undefined;
  if (values.trace !== undefined) {
    try {
      trace = await openJsonlTraceSink(values.trace);
    } catch (error) {
      io.stderr(`Cannot open the trace file: ${errorMessage(error)}\n`);
      return 1;
    }
  }
  const result = await runAgent({
    prompt: promptWords.join(" ") || DEFAULT_PROMPT,
    model,
    streamFn: (streamModel, context, options) => models.streamSimple(streamModel, context, options),
    tools: [createProbeTool(READ_ONLY_PROBES), createReadFileTool()],
    thinkingLevel: thinking,
    ...(maxTurns === undefined ? {} : { maxTurns }),
    ...(timeoutMs === undefined ? {} : { timeoutMs }),
    ...(io.signal ? { signal: io.signal } : {}),
    ...(trace ? { trace: trace.write } : {}),
    ...(values.json ? {} : { onText: io.stdout }),
  });
  let traceError: string | undefined;
  try {
    await trace?.close();
  } catch (error) {
    traceError = errorMessage(error);
  }

  if (values.json) {
    io.stdout(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const lines = [
      "",
      `--- ${result.outcome.kind} after ${result.turns} turns, ${result.findings.length} findings, ` +
        `${result.usage.input + result.usage.cacheRead + result.usage.cacheWrite} input / ${result.usage.output} output tokens, $${result.usage.costTotal.toFixed(4)}`,
      ...result.findings.map((finding) => `[${finding.severity}] ${finding.title}`),
      ...(result.outcome.kind === "error" ? [`error: ${result.outcome.message}`] : []),
    ];
    io.stdout(`${lines.join("\n")}\n`);
  }
  if (traceError !== undefined) {
    io.stderr(`Writing the trace file failed, so the trace is incomplete: ${traceError}\n`);
    return 1;
  }
  return exitCodeOf(result.outcome);
}

function isEntrypoint(): boolean {
  const invoked = process.argv[1];
  if (invoked === undefined) return false;
  try {
    return realpathSync(invoked) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntrypoint()) {
  const controller = new AbortController();
  process.once("SIGINT", () => controller.abort());
  process.once("SIGTERM", () => controller.abort());
  const code = await runCli(process.argv.slice(2), {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    signal: controller.signal,
  });
  process.exitCode = code;
}
