import { spawn } from "node:child_process";

export interface Probe {
  readonly name: string;
  readonly description: string;
  readonly argv: readonly [string, ...string[]];
  readonly root?: boolean;
}

export interface ProbeOutput {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
  readonly timedOut: boolean;
}

export interface RunProbeOptions {
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly signal?: AbortSignal;
}

export const AUTHORIZED_KEY_BLOB_MASK =
  String.raw`s#^([[:space:]]*(([^[:space:]"]|"([^"\\]|\\.)*")+[[:space:]]+)?(sk-)?(ssh|ecdsa)-[^[:space:]]+[[:space:]]+)[A-Za-z0-9+/]+=*#\1<key>#`;

const SECRET_LIKE_NAMES = ["*.env", ".env*", "*.pem", "*.key", "id_*", "*credentials*"].flatMap(
  (name, index) => (index === 0 ? ["-name", name] : ["-o", "-name", name]),
);

export const READ_ONLY_PROBES: readonly Probe[] = [
  { name: "os_release", description: "Distribution and version.", argv: ["cat", "/etc/os-release"] },
  { name: "kernel", description: "Running kernel.", argv: ["uname", "-srvm"] },
  { name: "uptime", description: "Uptime and load.", argv: ["uptime"] },
  { name: "reboot_required", description: "Packages waiting for a reboot.", argv: ["cat", "/var/run/reboot-required.pkgs"] },
  {
    name: "running_services",
    description: "Running systemd services.",
    argv: ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--plain", "--no-legend"],
  },
  {
    name: "enabled_units",
    description: "Enabled systemd unit files.",
    argv: ["systemctl", "list-unit-files", "--state=enabled", "--no-pager", "--plain", "--no-legend"],
  },
  { name: "timers", description: "systemd timers.", argv: ["systemctl", "list-timers", "--all", "--no-pager", "--plain"] },
  { name: "processes", description: "Processes (user, pid, parent, command name; no arguments).", argv: ["ps", "-eo", "user,pid,ppid,comm", "--sort=user"] },
  {
    name: "containers",
    description: "Docker containers: name, image, status and published ports (tab-separated).",
    argv: ["docker", "ps", "--all", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"],
    root: true,
  },
  { name: "tailscale_status", description: "Tailscale peers.", argv: ["tailscale", "status"] },
  { name: "tailscale_serve", description: "Services shared with Tailscale serve.", argv: ["tailscale", "serve", "status"] },
  { name: "tailscale_funnel", description: "Services exposed to the internet with Tailscale funnel.", argv: ["tailscale", "funnel", "status"] },
  { name: "listening_sockets", description: "Listening TCP and UDP sockets with processes.", argv: ["ss", "-tulpnH"], root: true },
  { name: "recent_logins", description: "Recent logins.", argv: ["last", "-n", "30", "-w", "-F"] },
  { name: "failed_logins", description: "Recent failed logins.", argv: ["lastb", "-n", "30", "-w", "-F"], root: true },
  {
    name: "ssh_journal",
    description: "SSH server log for the last 7 days, newest first.",
    argv: ["journalctl", "-u", "ssh", "--since", "-7d", "-n", "2000", "-r", "--no-pager", "-q", "-o", "short-iso"],
    root: true,
  },
  { name: "sshd_effective_config", description: "Effective SSH server configuration.", argv: ["sshd", "-T"], root: true },
  { name: "ufw_status", description: "UFW firewall status and rules.", argv: ["ufw", "status", "verbose"], root: true },
  { name: "nft_ruleset", description: "Full nftables ruleset.", argv: ["nft", "list", "ruleset"], root: true },
  { name: "accounts", description: "Local accounts (no password hashes).", argv: ["getent", "passwd"] },
  { name: "privileged_groups", description: "Members of sudo, admin, docker and lxd.", argv: ["getent", "group", "sudo", "admin", "docker", "lxd"] },
  {
    name: "sudoers",
    description: "sudoers rules without comments.",
    argv: ["grep", "-rhv", "-e", "^#", "-e", "^$", "/etc/sudoers", "/etc/sudoers.d"],
    root: true,
  },
  {
    name: "authorized_keys",
    description: "authorized_keys files with key fingerprints and comments.",
    argv: ["find", "/root/.ssh", "/home", "-maxdepth", "3", "-type", "f", "-name", "authorized_keys*",
      "-printf", "%m %u %p\n", "-exec", "ssh-keygen", "-lf", "{}", ";"],
    root: true,
  },
  {
    name: "authorized_key_options",
    description: "Each authorized_keys file name followed by its lines, with the key itself shown as <key>.",
    argv: ["find", "/root/.ssh", "/home", "-maxdepth", "3", "-type", "f", "-name", "authorized_keys", "-exec",
      "sed", "-s", "-E", "-e", "1F", "-e", AUTHORIZED_KEY_BLOB_MASK, "{}", "+"],
    root: true,
  },
  {
    name: "home_permissions",
    description: "Permissions of home and .ssh directories.",
    argv: ["find", "/home", "/root", "-maxdepth", "2", "-type", "d", "(", "-name", ".ssh", "-o",
      "-path", "/home/*", "!", "-path", "/home/*/*", "-o", "-path", "/root", ")", "-printf", "%m %u %p\n"],
    root: true,
  },
  {
    name: "secret_like_files_readable_by_others",
    description: "Secret-like files under /home and /root that other users may read (paths only).",
    argv: ["find", "/home", "/root", "-maxdepth", "4", "-type", "f", "(", ...SECRET_LIKE_NAMES, ")",
      "-perm", "/o=r", "-printf", "%m %u %p\n"],
    root: true,
  },
  {
    name: "cron_entries",
    description: "System and user crontab entries without comments.",
    argv: ["grep", "-rhv", "-e", "^#", "-e", "^$", "/etc/crontab", "/etc/cron.d", "/var/spool/cron/crontabs"],
    root: true,
  },
  { name: "auto_upgrades_config", description: "Unattended upgrades schedule.", argv: ["cat", "/etc/apt/apt.conf.d/20auto-upgrades"] },
  {
    name: "auto_upgrades_log",
    description: "Recent unattended upgrades log.",
    argv: ["tail", "-n", "40", "/var/log/unattended-upgrades/unattended-upgrades.log"],
    root: true,
  },
  { name: "upgradable_packages", description: "Packages with pending upgrades.", argv: ["apt", "list", "--upgradable"] },
  { name: "security_status", description: "Ubuntu security status summary.", argv: ["pro", "security-status", "--format", "json"] },
  { name: "restart_needed", description: "Kernel and services waiting for a restart.", argv: ["needrestart", "-b", "-r", "l"], root: true },
];

const PROBE_ENV = { PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL: "C" };
const ROOT_KILL_AFTER_SECONDS = 5;
const UNRESPONSIVE_PROBE_GRACE_MS = 7_000;

function commandLine(probe: Probe, timeoutMs: number): readonly [string, ...string[]] {
  if (!probe.root) return probe.argv;
  const seconds = Math.max(1, Math.ceil(timeoutMs / 1000));
  return ["sudo", "-n", "--", "timeout", `--kill-after=${ROOT_KILL_AFTER_SECONDS}s`, `${seconds}s`, ...probe.argv];
}

function isNoSuchProcess(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "ESRCH";
}

function killProcessGroup(pid: number): void {
  try {
    process.kill(-pid, "SIGKILL");
  } catch (error) {
    if (!isNoSuchProcess(error)) throw error;
  }
}

export function runProbe(probe: Probe, options: RunProbeOptions = {}): Promise<ProbeOutput> {
  const { timeoutMs = 30_000, maxBytes = 16_384, signal } = options;
  if (signal?.aborted) {
    return Promise.resolve({ exitCode: null, stdout: "", stderr: "the run was aborted before the probe started", truncated: false, timedOut: false });
  }
  const [command, ...args] = commandLine(probe, timeoutMs);
  return new Promise((resolve) => {
    const child = spawn(command, args, { env: PROBE_ENV, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    const chunks: Record<"stdout" | "stderr", Buffer[]> = { stdout: [], stderr: [] };
    const sizes = { stdout: 0, stderr: 0 };
    let truncated = false;
    let timedOut = false;
    let settled = false;
    const collect = (stream: "stdout" | "stderr") => (chunk: Buffer) => {
      const room = maxBytes - sizes[stream];
      if (room <= 0) {
        truncated = true;
        return;
      }
      if (chunk.length > room) truncated = true;
      const kept = chunk.subarray(0, room);
      chunks[stream].push(kept);
      sizes[stream] += kept.length;
    };
    child.stdout.on("data", collect("stdout"));
    child.stderr.on("data", collect("stderr"));
    const killUnprivilegedGroup = () => {
      if (!probe.root && child.pid !== undefined) killProcessGroup(child.pid);
    };
    const abandon = () => {
      child.stdout.destroy();
      child.stderr.destroy();
      child.unref();
      finish(null);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      killUnprivilegedGroup();
    }, timeoutMs);
    const backstop = setTimeout(() => {
      timedOut = true;
      abandon();
    }, timeoutMs + UNRESPONSIVE_PROBE_GRACE_MS);
    const onAbort = () => (probe.root ? abandon() : killUnprivilegedGroup());
    signal?.addEventListener("abort", onAbort, { once: true });
    const finish = (exitCode: number | null, error?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(backstop);
      signal?.removeEventListener("abort", onAbort);
      resolve({
        exitCode,
        stdout: Buffer.concat(chunks.stdout).toString("utf8"),
        stderr: error ? error.message : Buffer.concat(chunks.stderr).toString("utf8"),
        truncated,
        timedOut,
      });
    };
    child.on("error", (error) => finish(null, error));
    child.on("close", (code) => finish(code));
  });
}
