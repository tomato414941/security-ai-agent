import { readFile } from "node:fs/promises";
import { basename, isAbsolute } from "node:path";
import type { AgentTool, AgentToolResult } from "@earendil-works/pi-agent-core";
import { int, obj, oneOf, opt, str, type Static } from "@earendil-works/pi-schema";
import { runProbe, type Probe } from "./probes.js";

export const FindingSchema = obj({
  severity: oneOf(["info", "low", "medium", "high", "critical"], { description: "How serious the issue is." }),
  title: str({ description: "One-line summary of the issue.", minLength: 1 }),
  evidence: str({ description: "Concrete evidence: probe names, paths and the relevant output lines.", minLength: 1 }),
  recommendation: opt(str({ description: "The smallest change that fixes it." })),
});

export type Finding = Static<typeof FindingSchema>;

function text(content: string, isError = false): AgentToolResult<undefined> {
  return { content: [{ type: "text", text: content }], details: undefined, isError };
}

export function createProbeTool(probes: readonly Probe[], options: { timeoutMs?: number; maxBytes?: number } = {}) {
  const names = probes.map((probe) => probe.name);
  const parameters = obj({ name: oneOf(names, { description: "The probe to run." }) });
  const tool: AgentTool<typeof parameters, undefined> = {
    name: "run_probe",
    label: "Run probe",
    description:
      "Run one fixed, read-only inspection command on this machine and return its output.\n" +
      probes.map((probe) => `- ${probe.name}: ${probe.description}`).join("\n"),
    parameters,
    executionMode: "sequential",
    execute: async (_toolCallId, params, signal) => {
      const probe = probes.find((candidate) => candidate.name === params.name);
      if (!probe) return text(`Unknown probe: ${params.name}`, true);
      const output = await runProbe(probe, { ...options, ...(signal ? { signal } : {}) });
      const notes = [
        `exit code: ${output.exitCode ?? "none"}`,
        ...(output.timedOut ? ["the probe timed out"] : []),
        ...(output.truncated ? ["output was truncated"] : []),
      ];
      const body = [`[${notes.join("; ")}]`, output.stdout, output.stderr ? `[stderr]\n${output.stderr}` : ""];
      return text(body.filter(Boolean).join("\n"), output.timedOut || output.exitCode === null);
    },
  };
  return tool;
}

// Files whose contents are credentials. The agent sends what it reads to the model provider.
const SECRET_FILE = /(^id_[^.]*$|\.pem$|\.key$|^\.env|\.env$|credential|secret|token|^shadow-?$|^gshadow-?$|^auth\.json$|^identity\.json$)/i;

export function createReadFileTool(options: { maxBytes?: number } = {}) {
  const { maxBytes = 16_384 } = options;
  const parameters = obj({
    path: str({ description: "Absolute path of a text file to read.", minLength: 1 }),
    startLine: opt(int({ description: "First line to return, starting at 1.", minimum: 1 })),
    maxLines: opt(int({ description: "Number of lines to return.", minimum: 1, maximum: 500 })),
  });
  const tool: AgentTool<typeof parameters, undefined> = {
    name: "read_file",
    label: "Read file",
    description:
      "Read a text file on this machine, such as a configuration file or unit file. " +
      "Files that hold credentials (private keys, .env files, tokens) are refused.",
    parameters,
    execute: async (_toolCallId, params) => {
      if (!isAbsolute(params.path)) return text("The path must be absolute.", true);
      if (SECRET_FILE.test(basename(params.path))) return text("This file may hold credentials and is not read.", true);
      let content: string;
      try {
        content = await readFile(params.path, "utf8");
      } catch (error) {
        return text(`Cannot read the file: ${error instanceof Error ? error.message : String(error)}`, true);
      }
      const start = (params.startLine ?? 1) - 1;
      const lines = content.split("\n").slice(start, start + (params.maxLines ?? 500));
      const selected = lines.join("\n");
      const bytes = Buffer.from(selected, "utf8");
      return bytes.length > maxBytes
        ? text(`${bytes.subarray(0, maxBytes).toString("utf8")}\n[output was truncated]`)
        : text(selected);
    },
  };
  return tool;
}

export function createReportFindingTool(onFinding: (finding: Finding) => void) {
  const tool: AgentTool<typeof FindingSchema, undefined> = {
    name: "report_finding",
    label: "Report finding",
    description: "Record one concrete security issue you have confirmed with evidence.",
    parameters: FindingSchema,
    execute: async (_toolCallId, finding) => {
      onFinding(finding);
      return text(`Recorded: ${finding.title}`);
    },
  };
  return tool;
}
