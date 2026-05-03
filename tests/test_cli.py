from __future__ import annotations

import tempfile
import unittest

from rich.console import Console
from prompt_toolkit.document import Document

import p2p_telnet_pb2
import registry_pb2
from client.cli import CliCompleter, CliConfig, TelnetCli
from common.crypto_utils import load_private_key, verify_signature


class FakeRegistryStub:
    def __init__(self, nodes: dict[str, registry_pb2.NodeRecord]) -> None:
        self._nodes = nodes

    def ListNodes(self, request, timeout=None):
        return registry_pb2.ListNodesResponse(nodes=list(self._nodes.values()))

    def GetNode(self, request, timeout=None):
        return registry_pb2.GetNodeResponse(node=self._nodes[request.node_id])


class FakeCommandStub:
    def __init__(self) -> None:
        self.last_request: p2p_telnet_pb2.CommandRequest | None = None
        self.last_session_request: p2p_telnet_pb2.SessionRequest | None = None

    def OpenSession(self, request, timeout=None):
        self.last_session_request = request
        return p2p_telnet_pb2.SessionResponse(cwd="/home/demo", created=False)

    def ExecuteCommand(self, request, timeout=None):
        self.last_request = request
        return iter(
            [
                p2p_telnet_pb2.CommandResponse(
                    output=p2p_telnet_pb2.OutputLine(
                        stream=p2p_telnet_pb2.OUTPUT_STREAM_STDOUT,
                        text="hello",
                    )
                ),
                p2p_telnet_pb2.CommandResponse(
                    done=p2p_telnet_pb2.CommandDone(exit_code=0, cwd="/tmp")
                ),
            ]
        )


class TelnetCliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output = []
        self.console = Console(record=True, width=120)
        self.nodes = {
            "node-a": registry_pb2.NodeRecord(
                node_id="node-a",
                endpoint=registry_pb2.NodeEndpoint(host="127.0.0.1", port=6000),
                status=registry_pb2.NODE_STATUS_ACTIVE,
                key_algorithm=registry_pb2.KEY_ALGORITHM_ED25519,
            ),
            "node-b": registry_pb2.NodeRecord(
                node_id="node-b",
                endpoint=registry_pb2.NodeEndpoint(host="127.0.0.1", port=6001),
                status=registry_pb2.NODE_STATUS_ACTIVE,
                key_algorithm=registry_pb2.KEY_ALGORITHM_ED25519,
            ),
        }
        self.command_stub = FakeCommandStub()
        self.cli = TelnetCli(
            CliConfig(
                node_id="node-a",
                registry_target="registry:50051",
                key_dir=self.temp_dir.name,
                session_id="session-1",
            ),
            console=self.console,
            registry_stub_factory=lambda channel: FakeRegistryStub(self.nodes),
            command_stub_factory=lambda channel: self.command_stub,
            credential_provider=lambda node_id: ("demo", "secret"),
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_list_nodes_returns_registry_entries(self) -> None:
        nodes = self.cli.list_nodes()
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].node_id, "node-b")

    def test_connect_updates_prompt_label(self) -> None:
        self.cli.connect("node-b")
        self.assertEqual(self.cli.prompt_label, "p2p-telnet (node-b:/home/demo)> ")
        assert self.command_stub.last_session_request is not None
        self.assertEqual(self.command_stub.last_session_request.username, "demo")

    def test_disconnect_resets_prompt_label(self) -> None:
        self.cli.connect("node-b")
        self.cli.disconnect()
        self.assertEqual(self.cli.prompt_label, "p2p-telnet> ")

    def test_execute_remote_command_signs_request(self) -> None:
        self.cli.connect("node-b")

        exit_code = self.cli.execute_remote_command("pwd")

        self.assertEqual(exit_code, 0)
        self.assertEqual(self.cli.prompt_label, "p2p-telnet (node-b:/tmp)> ")
        assert self.command_stub.last_request is not None
        self.assertEqual(self.command_stub.last_request.sender_node_id, "node-a")
        self.assertEqual(self.command_stub.last_request.session_id, "session-1")
        private_key = load_private_key(f"{self.temp_dir.name}/private_key.pem")
        self.assertTrue(
            verify_signature(
                private_key.public_key(),
                self.command_stub.last_request.command,
                self.command_stub.last_request.signature,
            )
        )

    def test_handle_input_exit_returns_false(self) -> None:
        self.assertFalse(self.cli.handle_input("exit"))

    def test_handle_input_connect_without_argument_does_not_crash(self) -> None:
        self.assertTrue(self.cli.handle_input("connect"))
        self.assertIn("Usage: connect <node-id>", self.console.export_text())

    def test_handle_input_remote_command_without_connection_does_not_crash(self) -> None:
        self.assertTrue(self.cli.handle_input("pwd"))
        self.assertIn("No active connection", self.console.export_text())

    def test_connect_completion_suggests_remote_node_ids(self) -> None:
        completer = CliCompleter(self.cli)

        completions = list(completer.get_completions(Document("connect node"), None))

        self.assertEqual([item.text for item in completions], ["node-b"])

    def test_connected_completion_only_suggests_exit(self) -> None:
        self.cli.connect("node-b")
        completer = CliCompleter(self.cli)

        completions = list(completer.get_completions(Document(""), None))

        self.assertEqual([item.text for item in completions], ["exit"])


if __name__ == "__main__":
    unittest.main()
