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

const SECRET_LIKE_NAMES = ["*.env", ".env*", "*.pem", "*.key", "id_*", "*credentials*"].flatMap(
  (name, index) => (index === 0 ? ["-name", name] : ["-o", "-name", name]),
);

// Every probe only reads state. Commands that take a "list only" flag pass it explicitly.
export const LOCAL_PROBES: readonly Probe[] = [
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
    description: "Docker containers and published ports.",
    argv: ["docker", "ps", "--all", "--no-trunc", "--format", "{{json .}}"],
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
    description: "SSH server log for the last 7 days.",
    argv: ["journalctl", "-u", "ssh", "--since", "-7d", "-n", "2000", "--no-pager", "-q", "-o", "short-iso"],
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
    description: "Options and comments of each authorized key (no key material).",
    argv: ["find", "/root/.ssh", "/home", "-maxdepth", "3", "-type", "f", "-name", "authorized_keys", "-exec",
      "awk", "!/^(#|$)/ { for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) " +
      "{ print FILENAME \": options=[\" (i > 1 ? $1 : \"\") \"] comment=\" $(i + 2); break } }", "{}", "+"],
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

export function runProbe(probe: Probe, options: RunProbeOptions = {}): Promise<ProbeOutput> {
  const { timeoutMs = 30_000, maxBytes = 16_384, signal } = options;
  const [command, ...args]: readonly [string, ...string[]] = probe.root ? ["sudo", "-n", "--", ...probe.argv] : probe.argv;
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
    const kill = () => {
      if (child.pid === undefined) return;
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        // The process group has already exited.
      }
    };
    const timer = setTimeout(() => {
      timedOut = true;
      kill();
    }, timeoutMs);
    signal?.addEventListener("abort", kill, { once: true });
    const finish = (exitCode: number | null, error?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", kill);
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
