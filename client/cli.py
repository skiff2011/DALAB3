from __future__ import annotations

import argparse
import logging
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import grpc
import p2p_telnet_pb2
import p2p_telnet_pb2_grpc
import registry_pb2
import registry_pb2_grpc
from prompt_toolkit import PromptSession
from prompt_toolkit import prompt as prompt_input
from prompt_toolkit.completion import Completer, Completion, WordCompleter
from prompt_toolkit.document import Document
from prompt_toolkit.history import InMemoryHistory
from rich.console import Console
from rich.table import Table

from common.crypto_utils import KeyAlgorithm, sign_data, save_key_pair
from common.logging_utils import configure_logging


LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class CliConfig:
    node_id: str
    registry_target: str = "127.0.0.1:50051"
    key_dir: str = ".node_keys"
    key_algorithm: str = "ed25519"
    session_id: str | None = None
    log_file: str | None = None


@dataclass(frozen=True)
class ConnectionTarget:
    node_id: str
    host: str
    port: int

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"


class CliCompleter(Completer):
    def __init__(self, cli: "TelnetCli") -> None:
        self._cli = cli
        self._base = WordCompleter(["list", "connect", "disconnect", "exit", "quit"], ignore_case=True)
        self._connected = WordCompleter(["exit"], ignore_case=True)

    def get_completions(self, document: Document, complete_event):
        text = document.text_before_cursor
        stripped = text.lstrip()

        if self._cli.is_connected:
            yield from self._connected.get_completions(document, complete_event)
            return

        if stripped.startswith("connect "):
            fragment = stripped[len("connect "):].strip()
            for node_id in self._cli.get_remote_node_ids():
                if not fragment or node_id.startswith(fragment):
                    yield Completion(node_id, start_position=-len(fragment))
            return

        yield from self._base.get_completions(document, complete_event)


class TelnetCli:
    def __init__(
        self,
        config: CliConfig,
        *,
        console: Console | None = None,
        registry_stub_factory: Callable[[grpc.Channel], registry_pb2_grpc.RegistryQueryServiceStub] | None = None,
        command_stub_factory: Callable[[grpc.Channel], p2p_telnet_pb2_grpc.RemoteCommandServiceStub] | None = None,
        credential_provider: Callable[[str], tuple[str, str]] | None = None,
    ) -> None:
        self._config = config
        self._console = console or Console()
        self._registry_stub_factory = registry_stub_factory or registry_pb2_grpc.RegistryQueryServiceStub
        self._command_stub_factory = command_stub_factory or p2p_telnet_pb2_grpc.RemoteCommandServiceStub
        self._credential_provider = credential_provider or self._prompt_credentials
        self._connection: ConnectionTarget | None = None
        self._session_id = config.session_id or str(uuid.uuid4())
        self._key_pair = save_key_pair(config.key_dir, KeyAlgorithm(config.key_algorithm))
        self._current_remote_cwd: str | None = None

    @property
    def is_connected(self) -> bool:
        return self._connection is not None

    @property
    def prompt_label(self) -> str:
        if self._connection is None:
            return "p2p-telnet> "
        if self._current_remote_cwd:
            return f"p2p-telnet ({self._connection.node_id}:{self._current_remote_cwd})> "
        return f"p2p-telnet ({self._connection.node_id})> "

    def list_nodes(self) -> list[registry_pb2.NodeRecord]:
        nodes = self._fetch_remote_nodes()
        LOGGER.info("Fetched %s remote active nodes from registry", len(nodes))
        self._render_nodes_table(nodes)
        return nodes

    def get_remote_node_ids(self) -> list[str]:
        try:
            nodes = self._fetch_remote_nodes()
        except grpc.RpcError as exc:
            LOGGER.debug("Autocomplete registry lookup failed: %s", exc)
            return []
        return [node.node_id for node in nodes]

    def _fetch_remote_nodes(self) -> list[registry_pb2.NodeRecord]:
        with grpc.insecure_channel(self._config.registry_target) as channel:
            stub = self._registry_stub_factory(channel)
            response = stub.ListNodes(registry_pb2.ListNodesRequest(), timeout=5.0)
        nodes = [node for node in response.nodes if node.node_id != self._config.node_id]
        return nodes

    def connect(self, node_id: str) -> ConnectionTarget:
        with grpc.insecure_channel(self._config.registry_target) as channel:
            stub = self._registry_stub_factory(channel)
            response = stub.GetNode(registry_pb2.GetNodeRequest(node_id=node_id), timeout=5.0)

        node = response.node
        if node.node_id == self._config.node_id:
            raise ValueError("Refusing to connect to the local node")
        username, password = self._credential_provider(node.node_id)
        if not username.strip():
            raise ValueError("username is required")
        if not password:
            raise ValueError("password is required")

        endpoint = ConnectionTarget(
            node_id=node.node_id,
            host=node.endpoint.host,
            port=node.endpoint.port,
        )
        session_request = self._build_session_request(username, password)
        with grpc.insecure_channel(endpoint.endpoint) as channel:
            stub = self._command_stub_factory(channel)
            response = stub.OpenSession(session_request, timeout=10.0)

        self._connection = ConnectionTarget(
            node_id=node.node_id,
            host=node.endpoint.host,
            port=node.endpoint.port,
        )
        self._current_remote_cwd = response.cwd
        LOGGER.info("Connected to node %s at %s", self._connection.node_id, self._connection.endpoint)
        if response.created:
            self._console.print(
                f"Connected to [bold]{self._connection.node_id}[/bold] as [bold]{username}[/bold]; user created"
            )
        else:
            self._console.print(f"Connected to [bold]{self._connection.node_id}[/bold] as [bold]{username}[/bold]")
        return self._connection

    def disconnect(self) -> None:
        if self._connection is not None:
            LOGGER.info("Disconnected from node %s", self._connection.node_id)
            self._console.print(f"Disconnected from [bold]{self._connection.node_id}[/bold]")
        self._connection = None
        self._current_remote_cwd = None

    def execute_remote_command(self, command: str) -> int:
        if self._connection is None:
            raise ValueError("No active connection. Use 'connect <node-id>' first.")

        signature = sign_data(self._key_pair.private_key, command)
        request = p2p_telnet_pb2.CommandRequest(
            sender_node_id=self._config.node_id,
            session_id=self._session_id,
            command=command,
            signature=signature,
        )

        exit_code = 1
        LOGGER.info(
            "Sending command to %s in session %s: %s",
            self._connection.node_id,
            self._session_id,
            command,
        )
        with grpc.insecure_channel(self._connection.endpoint) as channel:
            stub = self._command_stub_factory(channel)
            responses = stub.ExecuteCommand(request, timeout=30.0)
            for response in responses:
                payload = response.WhichOneof("payload")
                if payload == "output":
                    self._render_output(response.output)
                elif payload == "error":
                    LOGGER.warning("Remote command returned logical error: %s", response.error.message)
                    self._console.print(f"[red]{response.error.message}[/red]")
                elif payload == "done":
                    exit_code = response.done.exit_code
                    self._current_remote_cwd = response.done.cwd
                    LOGGER.info("Remote command finished with exit code %s and cwd %s", exit_code, response.done.cwd)
        return exit_code

    def handle_input(self, raw_command: str) -> bool:
        command = raw_command.strip()
        if not command:
            return True
        if command in {"exit", "quit"}:
            return False
        try:
            if command == "list":
                self.list_nodes()
                return True
            if command == "connect":
                self._console.print("[red]Usage: connect <node-id>[/red]")
                return True
            if command.startswith("connect "):
                _, _, node_id = command.partition(" ")
                node_id = node_id.strip()
                if not node_id:
                    self._console.print("[red]Usage: connect <node-id>[/red]")
                    return True
                self.connect(node_id)
                return True
            if command == "disconnect":
                self.disconnect()
                return True

            self.execute_remote_command(command)
        except ValueError as exc:
            LOGGER.warning("Command validation failed: %s", exc)
            self._console.print(f"[red]{exc}[/red]")
        except grpc.RpcError as exc:
            details = exc.details() or str(exc)
            LOGGER.warning("RPC failed: %s", details)
            self._console.print(f"[red]RPC error: {details}[/red]")
        return True

    def run(self) -> None:
        completer = CliCompleter(self)
        prompt_session = PromptSession(history=InMemoryHistory(), completer=completer)
        while True:
            try:
                text = prompt_session.prompt(self.prompt_label)
            except (EOFError, KeyboardInterrupt):
                self._console.print()
                break

            if not self.handle_input(text):
                break

    def _render_nodes_table(self, nodes: list[registry_pb2.NodeRecord]) -> None:
        table = Table(title="Available Nodes")
        table.add_column("Node ID")
        table.add_column("Endpoint")
        table.add_column("Status")
        table.add_column("Algorithm")
        for node in nodes:
            table.add_row(
                node.node_id,
                f"{node.endpoint.host}:{node.endpoint.port}",
                registry_pb2.NodeStatus.Name(node.status).replace("NODE_STATUS_", ""),
                registry_pb2.KeyAlgorithm.Name(node.key_algorithm).replace("KEY_ALGORITHM_", ""),
            )
        self._console.print(table)

    def _render_output(self, line: p2p_telnet_pb2.OutputLine) -> None:
        if line.stream == p2p_telnet_pb2.OUTPUT_STREAM_STDERR:
            self._console.print(f"[red]{line.text}[/red]")
            return
        self._console.print(line.text)

    def _build_session_request(self, username: str, password: str) -> p2p_telnet_pb2.SessionRequest:
        payload = self._build_session_signature_payload(self._session_id, username, password)
        signature = sign_data(self._key_pair.private_key, payload)
        return p2p_telnet_pb2.SessionRequest(
            sender_node_id=self._config.node_id,
            session_id=self._session_id,
            username=username,
            password=password,
            signature=signature,
        )

    @staticmethod
    def _build_session_signature_payload(session_id: str, username: str, password: str) -> str:
        return f"{session_id}\n{username}\n{password}"

    @staticmethod
    def _prompt_credentials(node_id: str) -> tuple[str, str]:
        username = prompt_input(f"Username for {node_id}: ").strip()
        password = prompt_input(f"Password for {node_id}: ", is_password=True)
        return username, password


def parse_args() -> CliConfig:
    parser = argparse.ArgumentParser(description="P2P telnet CLI client")
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--registry-target", default="127.0.0.1:50051")
    parser.add_argument("--key-dir", default=".node_keys")
    parser.add_argument("--key-algorithm", choices=["ed25519", "rsa"], default="ed25519")
    parser.add_argument("--session-id", default=None)
    parser.add_argument("--log-file", default=None)
    args = parser.parse_args()
    return CliConfig(
        node_id=args.node_id,
        registry_target=args.registry_target,
        key_dir=args.key_dir,
        key_algorithm=args.key_algorithm,
        session_id=args.session_id,
        log_file=args.log_file,
    )


if __name__ == "__main__":
    config = parse_args()
    log_file = config.log_file or f"logs/cli_{config.node_id}.log"
    log_path = configure_logging(log_file, include_console=False)
    LOGGER.info("Writing CLI logs to %s", Path(log_path).resolve())
    TelnetCli(config).run()
