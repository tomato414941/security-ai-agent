"""Exchange text messages between existing Codex sessions over Taildrop."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import time
import uuid
from datetime import datetime, timedelta, timezone


MAX_BYTES = 16384
MAX_BODY = 8192


class LinkError(ValueError):
    pass


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise LinkError("a timezone is required")
    return parsed.astimezone(timezone.utc)


def read_json(path):
    data = Path(path).read_bytes()
    if len(data) > MAX_BYTES:
        raise LinkError("file exceeds the size limit")
    return json.loads(data)


def private_write(path, data):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(data)


def validate_config(config, now=None):
    now = now or datetime.now(timezone.utc)
    uuid.UUID(config["channel_id"])
    if config["self_role"] not in ("development", "windows"):
        raise LinkError("unknown local role")
    if config["peer_role"] not in ("development", "windows"):
        raise LinkError("unknown peer role")
    if config["peer_role"] == config["self_role"]:
        raise LinkError("the peer must have a different role")
    if utc(config["expires_at"]) <= now:
        raise LinkError("channel has expired")


def make_packet(config, body, reply_to=None, now=None):
    now = now or datetime.now(timezone.utc)
    validate_config(config, now)
    if not isinstance(body, str) or not body.strip() or len(body) > MAX_BODY:
        raise LinkError("message must contain 1 to 8192 characters")
    if reply_to is not None:
        uuid.UUID(reply_to)
    packet = {
        "version": 1,
        "channel_id": config["channel_id"],
        "message_id": str(uuid.uuid4()),
        "sender": config["self_role"],
        "recipient": config["peer_role"],
        "created_at": now.isoformat(),
        "expires_at": min(now + timedelta(hours=1), utc(config["expires_at"])).isoformat(),
        "reply_to": reply_to,
        "body": body,
    }
    if len(json.dumps(packet, ensure_ascii=False).encode()) > MAX_BYTES:
        raise LinkError("message exceeds the size limit")
    return packet


def filename(packet):
    return f"codex-link-{packet['channel_id']}-{packet['message_id']}.json"


def decode_packet(raw, config, name, now=None):
    now = now or datetime.now(timezone.utc)
    validate_config(config, now)
    if len(raw) > MAX_BYTES:
        raise LinkError("message exceeds the size limit")
    packet = json.loads(raw)
    if packet.get("version") != 1 or packet.get("channel_id") != config["channel_id"]:
        raise LinkError("message belongs to another channel")
    uuid.UUID(packet["message_id"])
    if filename(packet) != name:
        raise LinkError("message identifier does not match its filename")
    if (packet.get("sender"), packet.get("recipient")) != (config["peer_role"], config["self_role"]):
        raise LinkError("message has another sender or recipient")
    if utc(packet["expires_at"]) <= now or utc(packet["created_at"]) > now + timedelta(minutes=5):
        raise LinkError("message is outside its time window")
    if not isinstance(packet.get("body"), str) or not packet["body"].strip() or len(packet["body"]) > MAX_BODY:
        raise LinkError("message body is invalid")
    if packet.get("reply_to") is not None:
        uuid.UUID(packet["reply_to"])
    return packet


def run(command, timeout=15):
    result = subprocess.run(command, capture_output=True, timeout=timeout)
    if result.returncode:
        raise LinkError(result.stderr.decode("utf-8", "replace").strip() or "command failed")
    return result.stdout


def verify_peer(config):
    status = json.loads(run(["tailscale", "status", "--json"]))
    if status.get("BackendState") != "Running" or status.get("Self", {}).get("ID") != config["self_node_id"]:
        raise LinkError("unexpected local VPN identity")
    peers = [peer for peer in status.get("Peer", {}).values() if peer.get("ID") == config["peer_node_id"]]
    if len(peers) != 1 or config["peer_address"] not in peers[0].get("TailscaleIPs", []):
        raise LinkError("unexpected peer VPN identity")
    if peers[0].get("UserID") != status["Self"].get("UserID"):
        raise LinkError("Taildrop requires devices belonging to the same user")


class Taildrop:
    def api(self, value):
        return run(["sudo", "-n", "tailscale", "debug", "--file", value])

    def waiting(self):
        return json.loads(self.api("get")) or []

    def read(self, name):
        return self.api(name)

    def remove(self, name):
        self.api("delete:" + name)


def receive_once(config, directory, transport, deliver=None):
    validate_config(config)
    directory = Path(directory)
    prefix = f"codex-link-{config['channel_id']}-"
    received = []
    for entry in transport.waiting():
        name = entry["Name"]
        if not name.startswith(prefix) or not name.endswith(".json"):
            continue
        if "/" in name or "\\" in name or entry.get("Size", MAX_BYTES + 1) > MAX_BYTES:
            continue
        packet = decode_packet(transport.read(name), config, name)
        destination = directory / name
        if not destination.exists():
            private_write(destination, json.dumps(packet, ensure_ascii=False).encode())
        marker = directory / (name + ".queued")
        if deliver and not marker.exists():
            deliver(packet)
            private_write(marker, b"queued\n")
        transport.remove(name)
        received.append(packet)
    return received


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    send = commands.add_parser("send")
    send.add_argument("--body-file", required=True, type=Path)
    send.add_argument("--reply-to")
    receive = commands.add_parser("receive")
    receive.add_argument("--wait-seconds", type=int, default=0)
    receive.add_argument("--deliver", action="store_true")
    args = parser.parse_args()
    config = read_json(args.config)
    validate_config(config)
    verify_peer(config)
    directory = args.config.parent / "received"
    if args.command == "send":
        packet = make_packet(config, args.body_file.read_text(encoding="utf-8"), args.reply_to)
        path = args.config.parent / "sent" / filename(packet)
        private_write(path, json.dumps(packet, ensure_ascii=False).encode())
        run(["sudo", "-n", "tailscale", "file", "cp", "--update-interval=0", str(path), config["peer_address"] + ":"], timeout=45)
        print(json.dumps({"event": "transferred", "message_id": packet["message_id"]}), flush=True)
        return
    if not 0 <= args.wait_seconds <= 3600:
        raise LinkError("wait must be between 0 and 3600 seconds")

    def deliver(packet):
        uuid.UUID(config["thread_id"])
        text = f"[{packet['sender']} Codex; message {packet['message_id']}] {packet['body']}"
        run([config["codex_path"], "queue", "--thread", config["thread_id"], "--message", text])

    end = time.monotonic() + args.wait_seconds
    transport = Taildrop()
    while True:
        for packet in receive_once(config, directory, transport, deliver if args.deliver else None):
            print(json.dumps({"event": "received", "packet": packet}, ensure_ascii=False), flush=True)
        if time.monotonic() >= end:
            break
        time.sleep(2)


if __name__ == "__main__":
    try:
        main()
    except (LinkError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error))
