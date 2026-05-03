from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import registry_pb2

from common.crypto_utils import create_key_pair, sign_data
from node.daemon import RemoteCommandService, SessionStore, UserStore
import p2p_telnet_pb2


class FakeResolver:
    def __init__(self, public_key_pem: str) -> None:
        self._node = registry_pb2.NodeRecord(
            node_id="sender",
            public_key_pem=public_key_pem,
            key_algorithm=registry_pb2.KEY_ALGORITHM_ED25519,
        )

    def get_node(self, node_id: str) -> registry_pb2.NodeRecord:
        if node_id != "sender":
            raise AssertionError(f"Unexpected node_id {node_id}")
        return self._node


class FakeContext:
    def abort(self, code, details):
        raise RuntimeError(f"{code.name}: {details}")


class RemoteCommandServiceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.key_pair = create_key_pair()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.session_store = SessionStore()
        self.user_store = UserStore(self.temp_dir.name)
        self.service = RemoteCommandService(
            node_id="node-a",
            resolver=FakeResolver(self.key_pair.public_key_pem),
            user_store=self.user_store,
            session_store=self.session_store,
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _request(self, command: str, session_id: str = "session-1") -> p2p_telnet_pb2.CommandRequest:
        return p2p_telnet_pb2.CommandRequest(
            sender_node_id="sender",
            session_id=session_id,
            command=command,
            signature=sign_data(self.key_pair.private_key, command),
        )

    def _session_request(
        self,
        username: str = "demo",
        password: str = "secret",
        session_id: str = "session-1",
    ) -> p2p_telnet_pb2.SessionRequest:
        payload = f"{session_id}\n{username}\n{password}"
        return p2p_telnet_pb2.SessionRequest(
            sender_node_id="sender",
            session_id=session_id,
            username=username,
            password=password,
            signature=sign_data(self.key_pair.private_key, payload),
        )

    def test_ping_returns_node_identity(self) -> None:
        response = self.service.Ping(p2p_telnet_pb2.PingRequest(), FakeContext())
        self.assertTrue(response.ok)
        self.assertEqual(response.node_id, "node-a")

    def test_open_session_creates_user_workspace(self) -> None:
        response = self.service.OpenSession(self._session_request(), FakeContext())

        self.assertTrue(response.created)
        self.assertEqual(Path(response.cwd).resolve(), (Path(self.temp_dir.name) / "workspaces" / "demo").resolve())

    def test_open_session_existing_user_requires_same_password(self) -> None:
        self.service.OpenSession(self._session_request(), FakeContext())
        response = self.service.OpenSession(self._session_request(), FakeContext())

        self.assertFalse(response.created)

    def test_open_session_rejects_wrong_password(self) -> None:
        self.service.OpenSession(self._session_request(), FakeContext())

        with self.assertRaisesRegex(RuntimeError, "PERMISSION_DENIED"):
            self.service.OpenSession(self._session_request(password="wrong"), FakeContext())

    def test_execute_command_streams_stdout_and_done(self) -> None:
        self.service.OpenSession(self._session_request(), FakeContext())
        responses = list(self.service.ExecuteCommand(self._request("printf 'hello\\n'"), FakeContext()))

        self.assertEqual(responses[0].output.text, "hello")
        self.assertEqual(responses[0].output.stream, p2p_telnet_pb2.OUTPUT_STREAM_STDOUT)
        self.assertEqual(responses[-1].done.exit_code, 0)

    def test_cd_updates_session_cwd(self) -> None:
        root = Path(self.temp_dir.name) / "workspaces" / "demo"
        self.service.OpenSession(self._session_request(), FakeContext())
        child = root / "child"
        child.mkdir()

        responses = list(self.service.ExecuteCommand(self._request("cd child"), FakeContext()))

        self.assertEqual(len(responses), 1)
        self.assertEqual(Path(responses[0].done.cwd), child.resolve())
        assert self.session_store.get("session-1") is not None
        self.assertEqual(self.session_store.get("session-1").cwd, child.resolve())

    def test_cd_cannot_escape_user_root(self) -> None:
        self.service.OpenSession(self._session_request(), FakeContext())

        responses = list(self.service.ExecuteCommand(self._request("cd .."), FakeContext()))

        self.assertEqual(responses[0].error.message, "Access denied: destination is outside the user root directory")

    def test_invalid_signature_is_rejected(self) -> None:
        self.service.OpenSession(self._session_request(), FakeContext())
        request = p2p_telnet_pb2.CommandRequest(
            sender_node_id="sender",
            session_id="session-1",
            command="pwd",
            signature=b"bad-signature",
        )

        with self.assertRaisesRegex(RuntimeError, "PERMISSION_DENIED"):
            list(self.service.ExecuteCommand(request, FakeContext()))

    def test_missing_signature_returns_error_payload(self) -> None:
        self.service.OpenSession(self._session_request(), FakeContext())
        request = p2p_telnet_pb2.CommandRequest(
            sender_node_id="sender",
            session_id="session-1",
            command="pwd",
        )

        responses = list(self.service.ExecuteCommand(request, FakeContext()))

        self.assertEqual(responses[0].error.message, "signature is required")

    def test_execute_command_requires_open_session(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "FAILED_PRECONDITION"):
            list(self.service.ExecuteCommand(self._request("pwd"), FakeContext()))


if __name__ == "__main__":
    unittest.main()
