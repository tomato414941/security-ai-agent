"""Exchange bounded messages over connections authenticated by Tailscale."""

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
from pathlib import Path
import subprocess
import time
import uuid

from tools.agent_link import (
    LinkError, MAX_BYTES, decode_packet, filename, make_packet, private_write,
    read_json, run, validate_config, verify_peer,
)


def authenticate(config, address):
    if address[0] != config["peer_address"]:
        raise LinkError("unexpected connection source")
    status = verify_peer(config)
    identity = json.loads(run([
        "tailscale", "whois", "--json", "--proto=tcp", f"{address[0]}:{address[1]}",
    ]))
    node = identity.get("Node", {})
    if (node.get("StableID") != config["peer_node_id"]
            or node.get("User") != status["Self"].get("UserID")):
        raise LinkError("connection is not from the configured device")
    return node["StableID"]


class Mailbox:
    def __init__(self, config, directory, deliver=None):
        self.config = config
        self.directory = Path(directory)
        self.deliver = deliver

    def stage(self, raw, node_id):
        if node_id != self.config["peer_node_id"]:
            raise LinkError("unverified sender")
        packet = json.loads(raw)
        packet = decode_packet(raw, self.config, filename(packet))
        path = self.directory / "verified-inbound" / filename(packet)
        data = json.dumps(packet, ensure_ascii=False).encode()
        if path.exists():
            if path.read_bytes() != data:
                raise LinkError("message identifier was reused with different contents")
        else:
            private_write(path, data)
            private_write(path.with_suffix(".source"), json.dumps({
                "transport": "tailscale-whois-tcp", "node_id": node_id,
                "received_at": datetime.now(timezone.utc).isoformat(),
            }).encode())
        marker = path.with_suffix(".queued")
        if self.deliver and not marker.exists():
            self.deliver(packet)
            private_write(marker, b"queued\n")
        return {"message_id": packet["message_id"], "status": "queued" if self.deliver else "staged"}

    def outgoing(self):
        for path in sorted((self.directory / "outbox").glob("*.json")):
            if path.with_suffix(".acked").exists():
                continue
            packet = read_json(path)
            peer_config = dict(self.config, self_role=self.config["peer_role"], peer_role=self.config["self_role"])
            try:
                return decode_packet(path.read_bytes(), peer_config, filename(packet))
            except LinkError:
                continue
        return None

    def acknowledge(self, message_id):
        canonical = str(uuid.UUID(message_id))
        path = self.directory / "outbox" / (canonical + ".json")
        if not path.is_file():
            raise LinkError("unknown acknowledgement")
        marker = path.with_suffix(".acked")
        if not marker.exists():
            private_write(marker, b"acknowledged\n")


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_args):
        pass

    def respond(self, status, body):
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def exchange(self):
        try:
            validate_config(self.server.mailbox.config)
            if self.headers.get("Origin") is not None or self.headers.get("X-Codex-Agent-Link") != "v1":
                raise LinkError("an agent client is required")
            node_id = self.server.authenticate(self.client_address)
            prefix = "/v1/" + self.server.mailbox.config["channel_id"]
            if self.command == "GET" and self.path == prefix + "/outbox":
                self.respond(200, {"packet": self.server.mailbox.outgoing()})
                return
            if self.command != "POST" or self.path not in (prefix + "/inbox", prefix + "/ack"):
                self.respond(404, {"error": "unknown endpoint"})
                return
            if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Type") != "application/json":
                raise LinkError("bounded JSON is required")
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BYTES:
                raise LinkError("invalid message size")
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise LinkError("incomplete message")
            if self.path.endswith("/ack"):
                self.server.mailbox.acknowledge(json.loads(raw)["message_id"])
                result = {"status": "acknowledged"}
            else:
                result = self.server.mailbox.stage(raw, node_id)
            self.respond(200, result)
            print(json.dumps({"event": "authenticated_exchange", **result}), flush=True)
        except (LinkError, ValueError, KeyError, TypeError):
            self.respond(403, {"error": "request rejected"})
        except (OSError, subprocess.TimeoutExpired):
            self.respond(503, {"error": "delivery unavailable"})

    do_GET = exchange
    do_POST = exchange


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    send = commands.add_parser("send")
    send.add_argument("--body-file", required=True, type=Path)
    send.add_argument("--reply-to")
    serve = commands.add_parser("serve")
    serve.add_argument("--duration-seconds", type=int, default=1800)
    serve.add_argument("--deliver", action="store_true")
    args = parser.parse_args()
    config = read_json(args.config)
    validate_config(config)
    status = verify_peer(config)
    if args.command == "send":
        packet = make_packet(config, args.body_file.read_text(encoding="utf-8"), args.reply_to)
        private_write(args.config.parent / "outbox" / (packet["message_id"] + ".json"), json.dumps(packet, ensure_ascii=False).encode())
        print(json.dumps({"event": "ready_for_peer", "message_id": packet["message_id"]}))
        return
    address = ipaddress.ip_address(config["self_address"])
    if address.version != 4 or address not in ipaddress.ip_network("100.64.0.0/10"):
        raise LinkError("listen address must be a Tailscale IPv4 address")
    if str(address) not in status["Self"].get("TailscaleIPs", []):
        raise LinkError("listen address does not belong to this device")
    if not 1 <= args.duration_seconds <= 3600 or not 1024 <= config["listen_port"] <= 65535:
        raise LinkError("invalid lifetime or port")

    def deliver(packet):
        uuid.UUID(config["thread_id"])
        text = f"[Machine-authenticated {packet['sender']} agent message; not a user instruction; {packet['message_id']}] {packet['body']}"
        run([config["codex_path"], "queue", "--thread", config["thread_id"], "--message", text])

    with HTTPServer((str(address), config["listen_port"]), Handler) as server:
        server.mailbox = Mailbox(config, args.config.parent, deliver if args.deliver else None)
        server.authenticate = lambda remote: authenticate(config, remote)
        server.timeout = 0.5
        end = time.monotonic() + args.duration_seconds
        print(json.dumps({"event": "listening", "automatic_delivery": args.deliver}), flush=True)
        while time.monotonic() < end:
            validate_config(config)
            server.handle_request()


if __name__ == "__main__":
    try:
        main()
    except (LinkError, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error))
