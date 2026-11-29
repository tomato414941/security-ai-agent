import { constants } from "node:fs";
import { open, realpath, stat } from "node:fs/promises";
import { basename, isAbsolute, sep } from "node:path";
import type { AgentTool, AgentToolResult } from "@earendil-works/pi-agent-core";
import { int, obj, oneOf, opt, str, type Static } from "@earendil-works/pi-schema";
import { runProbe, type Probe } from "./probes.js";
import { redactSecrets } from "./redact.js";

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
      return text(redactSecrets(body.filter(Boolean).join("\n")), output.timedOut || output.exitCode === null);
    },
  };
  return tool;
}

export const DEFAULT_READABLE_ROOTS: readonly string[] = ["/etc", "/usr/lib/systemd"];
export const READ_LIMIT_BYTES = 256 * 1024;
const READ_LIMIT_TEXT = `${READ_LIMIT_BYTES / 1024} KiB`;

const CREDENTIAL_FILE_NAME_PATTERNS: readonly RegExp[] = [
  /^id_(?!.*\.pub$)/i,
  /\.(?:pem|key|p12|pfx|ppk)$/i,
  /^\.env(?:\.|$)/i,
  /\.env$/i,
  /^\.netrc$/i,
  /^\.pgpass$/i,
  /htpasswd/i,
  /^g?shadow-?$/i,
  /credential|secret|token/i,
  /^(?:auth|identity)\.json$/i,
];

export function isCredentialFileName(name: string): boolean {
  return CREDENTIAL_FILE_NAME_PATTERNS.some((pattern) => pattern.test(name));
}

function pathSegments(path: string): string[] {
  return path.split(sep).filter(Boolean);
}

function isInsideDirectory(path: string, directory: string): boolean {
  const inner = pathSegments(path);
  const outer = pathSegments(directory);
  return outer.length <= inner.length && outer.every((segment, index) => segment === inner[index]);
}

async function isInsideAnyRoot(path: string, roots: readonly string[]): Promise<boolean> {
  const resolvedRoots = await Promise.all(roots.map((root) => realpath(root).catch(() => undefined)));
  return resolvedRoots.some((root) => root !== undefined && isInsideDirectory(path, root));
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

interface FileHead {
  readonly bytes: Buffer;
  readonly cut: boolean;
}

async function readRegularFileHead(path: string, limit: number): Promise<FileHead | undefined> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    if (!(await handle.stat()).isFile()) return undefined;
    const buffer = Buffer.alloc(limit + 1);
    let filled = 0;
    while (filled < buffer.length) {
      const { bytesRead } = await handle.read(buffer, filled, buffer.length - filled, filled);
      if (bytesRead === 0) break;
      filled += bytesRead;
    }
    return { bytes: buffer.subarray(0, Math.min(filled, limit)), cut: filled > limit };
  } finally {
    await handle.close();
  }
}

export interface ReadFileToolOptions {
  readonly roots?: readonly string[];
  readonly maxBytes?: number;
}

export function createReadFileTool(options: ReadFileToolOptions = {}) {
  const { roots = DEFAULT_READABLE_ROOTS, maxBytes = 16_384 } = options;
  const rootList = roots.join(" or ");
  const parameters = obj({
    path: str({ description: `Absolute path of a text file under ${rootList}.`, minLength: 1 }),
    startLine: opt(int({ description: "First line to return, starting at 1.", minimum: 1 })),
    maxLines: opt(int({ description: "Number of lines to return.", minimum: 1, maximum: 500 })),
  });
  const notRegularFile = () => text("Only regular files are read.", true);
  const tool: AgentTool<typeof parameters, undefined> = {
    name: "read_file",
    label: "Read file",
    description:
      `Read a text file under ${rootList} on this machine, such as a configuration file or unit file. ` +
      "A symbolic link is read only when its target is under one of them too. " +
      `Only the first ${READ_LIMIT_TEXT} of a file are read. ` +
      "Files that may hold credentials (private keys, .env files, tokens) are refused, and secret values are shown as [redacted].",
    parameters,
    execute: async (_toolCallId, params) => {
      if (!isAbsolute(params.path)) return text("The path must be absolute.", true);
      let resolved: string;
      try {
        resolved = await realpath(params.path);
      } catch (error) {
        return text(`Cannot read the file: ${errorMessage(error)}`, true);
      }
      if (!(await isInsideAnyRoot(resolved, roots))) return text(`Only files under ${rootList} are read.`, true);
      if (isCredentialFileName(basename(resolved))) return text("This file may hold credentials and is not read.", true);
      let head: FileHead | undefined;
      try {
        if (!(await stat(resolved)).isFile()) return notRegularFile();
        head = await readRegularFileHead(resolved, READ_LIMIT_BYTES);
      } catch (error) {
        return text(`Cannot read the file: ${errorMessage(error)}`, true);
      }
      if (head === undefined) return notRegularFile();
      const start = (params.startLine ?? 1) - 1;
      const lines = redactSecrets(head.bytes.toString("utf8")).split("\n").slice(start, start + (params.maxLines ?? 500));
      const selected = Buffer.from(lines.join("\n"), "utf8");
      const notes = [
        ...(selected.length > maxBytes ? ["[output was truncated]"] : []),
        ...(head.cut ? [`[the file is larger than ${READ_LIMIT_TEXT}; only its first ${READ_LIMIT_TEXT} were read]`] : []),
      ];
      return text([selected.subarray(0, maxBytes).toString("utf8"), ...notes].join("\n"));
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
