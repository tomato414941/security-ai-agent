from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import HTTPServer
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
import uuid

from tools.agent_link import LinkError, make_packet, private_write
from tools.agent_mailbox import Handler, Mailbox, authenticate


class MailboxTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "channel_id": str(uuid.uuid4()), "self_role": "development", "peer_role": "windows",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
            "peer_address": "100.64.0.2", "peer_node_id": "test-windows-node",
        }
        peer = dict(self.config, self_role="windows", peer_role="development")
        self.packet = make_packet(peer, "A reply from the Windows agent.")
        self.raw = json.dumps(self.packet).encode()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.mailbox = Mailbox(self.config, self.directory.name)

    @patch("tools.agent_mailbox.run")
    @patch("tools.agent_mailbox.verify_peer")
    def test_authenticates_the_actual_tcp_source_device(self, status, run):
        status.return_value = {"Self": {"UserID": 42}}
        run.return_value = json.dumps({"Node": {"StableID": "test-windows-node", "User": 42}}).encode()
        self.assertEqual(authenticate(self.config, ("100.64.0.2", 12345)), "test-windows-node")
        self.assertEqual(run.call_args.args[0][-1], "100.64.0.2:12345")

    def test_rejects_a_connection_from_another_address(self):
        with self.assertRaises(LinkError):
            authenticate(self.config, ("100.64.0.3", 12345))

    @patch("tools.agent_mailbox.run")
    @patch("tools.agent_mailbox.verify_peer")
    def test_rejects_an_address_reassigned_to_another_device(self, status, run):
        status.return_value = {"Self": {"UserID": 42}}
        run.return_value = json.dumps({"Node": {"StableID": "another-node", "User": 42}}).encode()
        with self.assertRaises(LinkError):
            authenticate(self.config, ("100.64.0.2", 12345))

    @patch("tools.agent_mailbox.run")
    @patch("tools.agent_mailbox.verify_peer")
    def test_rejects_a_device_owned_by_another_user(self, status, run):
        status.return_value = {"Self": {"UserID": 42}}
        run.return_value = json.dumps({"Node": {"StableID": "test-windows-node", "User": 43}}).encode()
        with self.assertRaises(LinkError):
            authenticate(self.config, ("100.64.0.2", 12345))

    def test_stages_authenticated_text_with_source_evidence(self):
        result = self.mailbox.stage(self.raw, "test-windows-node")
        self.assertEqual(result["status"], "staged")
        source = next((Path(self.directory.name) / "verified-inbound").glob("*.source"))
        self.assertEqual(json.loads(source.read_text())["node_id"], "test-windows-node")

    def test_rejects_a_self_declared_sender_without_matching_source(self):
        with self.assertRaises(LinkError):
            self.mailbox.stage(self.raw, "another-node")

    def test_delivers_retries_to_the_existing_conversation_once(self):
        delivered = []
        self.mailbox.deliver = delivered.append
        for _ in range(2):
            self.mailbox.stage(self.raw, "test-windows-node")
        self.assertEqual([p["message_id"] for p in delivered], [self.packet["message_id"]])

    def test_retries_after_a_conversation_delivery_failure(self):
        def fail(_packet):
            raise LinkError("queue failed")

        self.mailbox.deliver = fail
        with self.assertRaises(LinkError):
            self.mailbox.stage(self.raw, "test-windows-node")
        delivered = []
        self.mailbox.deliver = delivered.append
        self.mailbox.stage(self.raw, "test-windows-node")
        self.assertEqual(len(delivered), 1)

    def test_rejects_changed_contents_for_a_received_identifier(self):
        self.mailbox.stage(self.raw, "test-windows-node")
        changed = dict(self.packet, body="changed")
        with self.assertRaises(LinkError):
            self.mailbox.stage(json.dumps(changed).encode(), "test-windows-node")

    def test_offers_an_outgoing_message_until_it_is_acknowledged(self):
        packet = make_packet(self.config, "A message for Windows.")
        path = Path(self.directory.name) / "outbox" / (packet["message_id"] + ".json")
        private_write(path, json.dumps(packet).encode())
        self.assertEqual(self.mailbox.outgoing()["message_id"], packet["message_id"])
        self.mailbox.acknowledge(packet["message_id"])
        self.mailbox.acknowledge(packet["message_id"])
        self.assertIsNone(self.mailbox.outgoing())

    def request(self, method, path, body=None, headers=None, allowed=True):
        def identity(_address):
            if not allowed:
                raise LinkError("another device")
            return "test-windows-node"

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.mailbox = self.mailbox
            server.authenticate = identity
            server.timeout = 2
            worker = Thread(target=server.handle_request)
            worker.start()
            connection = HTTPConnection(*server.server_address, timeout=3)
            try:
                connection.request(method, path, body, headers or {})
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()
                worker.join(3)

    def test_accepts_a_json_reply_over_an_authenticated_connection(self):
        code, result = self.request("POST", "/v1/" + self.config["channel_id"] + "/inbox", self.raw,
                                    {"Content-Type": "application/json", "X-Codex-Agent-Link": "v1"})
        self.assertEqual(code, 200)
        self.assertEqual(result["message_id"], self.packet["message_id"])

    def test_rejects_spoofed_identity_headers_from_another_connection(self):
        code, _ = self.request("POST", "/v1/" + self.config["channel_id"] + "/inbox", self.raw,
                               {"Content-Type": "application/json", "X-Codex-Agent-Link": "v1",
                                "X-Forwarded-For": "100.64.0.2"}, allowed=False)
        self.assertEqual(code, 403)

    def test_rejects_a_browser_origin(self):
        code, _ = self.request("GET", "/v1/" + self.config["channel_id"] + "/outbox",
                               headers={"Origin": "https://example.invalid", "X-Codex-Agent-Link": "v1"})
        self.assertEqual(code, 403)

    def test_rejects_an_oversized_http_message(self):
        code, _ = self.request("POST", "/v1/" + self.config["channel_id"] + "/inbox", b"x" * 16385,
                               {"Content-Type": "application/json", "X-Codex-Agent-Link": "v1"})
        self.assertEqual(code, 403)


if __name__ == "__main__":
    unittest.main()
