import json
from pathlib import Path
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from tools.agent_link import LinkError, decode_packet, filename, make_packet, receive_once


class Mailbox:
    def __init__(self, files):
        self.files = files

    def waiting(self):
        return [{"Name": name, "Size": len(raw)} for name, raw in self.files.items()]

    def read(self, name):
        return self.files[name]

    def remove(self, name):
        del self.files[name]


class AgentLinkTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "channel_id": str(uuid.uuid4()), "self_role": "development", "peer_role": "windows",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
        }
        self.peer = dict(self.config, self_role="windows", peer_role="development")
        self.packet = make_packet(self.peer, "Windows Codex received the challenge.")
        self.raw = json.dumps(self.packet).encode()

    def test_receives_a_reply_from_the_configured_channel(self):
        self.assertEqual(decode_packet(self.raw, self.config, filename(self.packet))["body"], self.packet["body"])

    def test_applies_the_byte_limit_to_multibyte_text(self):
        with self.assertRaises(LinkError):
            make_packet(self.config, "語" * 6000)

    def test_keeps_an_unrelated_transfer_available_for_its_owner(self):
        mailbox = Mailbox({filename(self.packet): self.raw, "another-transfer.txt": b"unrelated"})
        with tempfile.TemporaryDirectory() as directory:
            packets = receive_once(self.config, directory, mailbox)
            self.assertEqual(len(packets), 1)
            self.assertEqual(mailbox.files, {"another-transfer.txt": b"unrelated"})
            self.assertTrue((Path(directory) / filename(self.packet)).is_file())

    def test_stages_a_retried_transfer_in_one_file(self):
        with tempfile.TemporaryDirectory() as directory:
            for _ in range(2):
                receive_once(self.config, directory, Mailbox({filename(self.packet): self.raw}))
            self.assertEqual(len(list(Path(directory).iterdir())), 1)
            self.assertEqual(json.loads((Path(directory) / filename(self.packet)).read_text())["body"], self.packet["body"])

    def test_retries_staging_after_a_read_failure(self):
        mailbox = Mailbox({filename(self.packet): self.raw})
        original_read = mailbox.read

        def fail_read(_name):
            raise LinkError("read unavailable")

        mailbox.read = fail_read
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(LinkError):
                receive_once(self.config, directory, mailbox)
            self.assertIn(filename(self.packet), mailbox.files)
            mailbox.read = original_read
            self.assertEqual(len(receive_once(self.config, directory, mailbox)), 1)

    def test_rejects_a_reply_for_another_channel(self):
        config = dict(self.config, channel_id=str(uuid.uuid4()))
        with self.assertRaises(LinkError):
            decode_packet(self.raw, config, filename(self.packet))

    def test_rejects_an_expired_message(self):
        packet = dict(self.packet, expires_at=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat())
        with self.assertRaises(LinkError):
            decode_packet(json.dumps(packet).encode(), self.config, filename(packet))

    def test_rejects_a_message_addressed_to_the_other_role(self):
        with self.assertRaises(LinkError):
            decode_packet(self.raw, self.peer, filename(self.packet))


if __name__ == "__main__":
    unittest.main()
