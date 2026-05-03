from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import queue
import secrets
import shlex
import subprocess
import threading
from concurrent import futures
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import grpc

from common.logging_utils import configure_logging
import p2p_telnet_pb2
import p2p_telnet_pb2_grpc
import registry_pb2
import registry_pb2_grpc
from common.crypto_utils import (
    KeyAlgorithm,
    load_public_key_from_pem,
    save_key_pair,
    verify_signature,
)


LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class NodeDaemonConfig:
    node_id: str
    listen_host: str = "0.0.0.0"
    listen_port: int = 50061
    advertised_host: str | None = None
    registry_target: str = "127.0.0.1:50051"
    key_dir: str = ".node_keys"
    user_data_dir: str = ".node_users"
    key_algorithm: str = "ed25519"
    max_workers: int = 10
    log_file: str | None = None


class RegistryLookupError(RuntimeError):
    pass


class AuthenticationError(RuntimeError):
    pass


class RegistryNodeResolver:
    def __init__(self, registry_target: str) -> None:
        self._registry_target = registry_target

    def get_node(self, node_id: str) -> registry_pb2.NodeRecord:
        with grpc.insecure_channel(self._registry_target) as channel:
            stub = registry_pb2_grpc.RegistryQueryServiceStub(channel)
            try:
                response = stub.GetNode(registry_pb2.GetNodeRequest(node_id=node_id), timeout=5.0)
            except grpc.RpcError as exc:
                raise RegistryLookupError(f"Failed to look up node {node_id!r}: {exc.details()}") from exc
        LOGGER.debug("Resolved sender %s from registry", node_id)
        return response.node


class SessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, SessionContext] = {}
        self._lock = threading.RLock()

    def get(self, session_id: str) -> "SessionContext | None":
        with self._lock:
            return self._sessions.get(session_id)

    def create(self, context: "SessionContext") -> "SessionContext":
        with self._lock:
            self._sessions[context.session_id] = context
            return context

    def set_cwd(self, session_id: str, cwd: str | Path) -> Path:
        normalized = Path(cwd).expanduser().resolve()
        with self._lock:
            context = self._sessions[session_id]
            context.cwd = normalized
        return normalized


@dataclass
class SessionContext:
    session_id: str
    sender_node_id: str
    username: str
    root_dir: Path
    cwd: Path


class UserStore:
    def __init__(self, base_directory: str | Path) -> None:
        self._base_directory = Path(base_directory).resolve()
        self._auth_directory = self._base_directory / "auth"
        self._workspace_directory = self._base_directory / "workspaces"
        self._auth_directory.mkdir(parents=True, exist_ok=True)
        self._workspace_directory.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def authenticate_or_create(self, username: str, password: str) -> tuple[Path, bool]:
        normalized = username.strip()
        if not normalized:
            raise AuthenticationError("username is required")
        if not password:
            raise AuthenticationError("password is required")
        if any(char in normalized for char in ("/", "\\", "..")):
            raise AuthenticationError("username contains invalid characters")

        auth_path = self._auth_directory / f"{normalized}.json"
        workspace = (self._workspace_directory / normalized).resolve()

        with self._lock:
            if auth_path.exists():
                record = json.loads(auth_path.read_text(encoding="utf-8"))
                if not self._verify_password(password, record["salt"], record["password_hash"]):
                    raise AuthenticationError("invalid username or password")
                workspace.mkdir(parents=True, exist_ok=True)
                return workspace, False

            workspace.mkdir(parents=True, exist_ok=True)
            salt = secrets.token_bytes(16)
            password_hash = self._hash_password(password, salt)
            auth_path.write_text(
                json.dumps(
                    {
                        "username": normalized,
                        "salt": base64.b64encode(salt).decode("ascii"),
                        "password_hash": password_hash,
                    }
                ),
                encoding="utf-8",
            )
            return workspace, True

    @staticmethod
    def _hash_password(password: str, salt: bytes) -> str:
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
        return base64.b64encode(digest).decode("ascii")

    def _verify_password(self, password: str, salt_b64: str, expected_hash: str) -> bool:
        salt = base64.b64decode(salt_b64.encode("ascii"))
        actual_hash = self._hash_password(password, salt)
        return secrets.compare_digest(actual_hash, expected_hash)


class RemoteCommandService(p2p_telnet_pb2_grpc.RemoteCommandServiceServicer):
    def __init__(
        self,
        node_id: str,
        resolver: RegistryNodeResolver,
        user_store: UserStore,
        session_store: SessionStore | None = None,
    ) -> None:
        self._node_id = node_id
        self._resolver = resolver
        self._user_store = user_store
        self._sessions = session_store or SessionStore()

    def Ping(self, request, context):
        LOGGER.debug("Received ping for node %s", self._node_id)
        return p2p_telnet_pb2.PingResponse(ok=True, node_id=self._node_id)

    def OpenSession(self, request, context):
        error = self._validate_session_request(request)
        if error is not None:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, error)

        sender = self._resolve_sender(request.sender_node_id, context)
        payload = self._build_session_signature_payload(request.session_id, request.username, request.password)
        self._verify_request_signature(sender.public_key_pem, payload, request.signature, request.sender_node_id, context)

        try:
            root_dir, created = self._user_store.authenticate_or_create(request.username, request.password)
        except AuthenticationError as exc:
            LOGGER.warning("Failed authentication for user %s from %s: %s", request.username, request.sender_node_id, exc)
            context.abort(grpc.StatusCode.PERMISSION_DENIED, str(exc))

        session = SessionContext(
            session_id=request.session_id,
            sender_node_id=request.sender_node_id,
            username=request.username,
            root_dir=root_dir,
            cwd=root_dir,
        )
        self._sessions.create(session)
        LOGGER.info(
            "Opened session %s for user %s from %s (created=%s)",
            request.session_id,
            request.username,
            request.sender_node_id,
            created,
        )
        return p2p_telnet_pb2.SessionResponse(cwd=str(root_dir), created=created)

    def ExecuteCommand(self, request, context) -> Iterator[p2p_telnet_pb2.CommandResponse]:
        error = self._validate_request(request)
        if error is not None:
            yield self._error_response(error)
            return

        session = self._sessions.get(request.session_id)
        if session is None:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "session is not open")
        if session.sender_node_id != request.sender_node_id:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "session owner mismatch")

        sender = self._resolve_sender(request.sender_node_id, context)
        self._verify_request_signature(sender.public_key_pem, request.command, request.signature, request.sender_node_id, context)

        LOGGER.info(
            "Executing command from %s in session %s for user %s: %s",
            request.sender_node_id,
            request.session_id,
            session.username,
            request.command,
        )
        if self._is_cd_command(request.command):
            yield self._handle_cd(session, request.command)
            return

        yield from self._execute_subprocess(session, request.command)

    def _validate_request(self, request: p2p_telnet_pb2.CommandRequest) -> str | None:
        if not request.sender_node_id:
            return "sender_node_id is required"
        if not request.session_id:
            return "session_id is required"
        if not request.command.strip():
            return "command is required"
        if not request.signature:
            return "signature is required"
        return None

    def _validate_session_request(self, request: p2p_telnet_pb2.SessionRequest) -> str | None:
        if not request.sender_node_id:
            return "sender_node_id is required"
        if not request.session_id:
            return "session_id is required"
        if not request.username.strip():
            return "username is required"
        if not request.password:
            return "password is required"
        if not request.signature:
            return "signature is required"
        return None

    @staticmethod
    def _error_response(message: str) -> p2p_telnet_pb2.CommandResponse:
        return p2p_telnet_pb2.CommandResponse(
            error=p2p_telnet_pb2.CommandError(message=message),
        )

    @staticmethod
    def _is_cd_command(command: str) -> bool:
        return command.strip().startswith("cd")

    def _handle_cd(self, session: SessionContext, command: str) -> p2p_telnet_pb2.CommandResponse:
        try:
            parts = shlex.split(command)
        except ValueError as exc:
            return self._error_response(f"Failed to parse cd command: {exc}")

        if not parts or parts[0] != "cd":
            return self._error_response("Unsupported built-in command")
        if len(parts) > 2:
            return self._error_response("cd accepts zero or one argument")

        current = session.cwd
        target = session.root_dir if len(parts) == 1 else Path(parts[1]).expanduser()
        destination = (current / target).resolve() if not target.is_absolute() else target.resolve()
        if not destination.exists():
            return self._error_response(f"Directory does not exist: {destination}")
        if not destination.is_dir():
            return self._error_response(f"Not a directory: {destination}")
        if not self._is_within_root(destination, session.root_dir):
            return self._error_response("Access denied: destination is outside the user root directory")

        updated = self._sessions.set_cwd(session.session_id, destination)
        LOGGER.info("Session %s changed directory to %s", session.session_id, updated)
        return p2p_telnet_pb2.CommandResponse(
            done=p2p_telnet_pb2.CommandDone(exit_code=0, cwd=str(updated)),
        )

    def _execute_subprocess(
        self,
        session: SessionContext,
        command: str,
    ) -> Iterator[p2p_telnet_pb2.CommandResponse]:
        cwd = session.cwd
        process = subprocess.Popen(
            command,
            shell=True,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        output_queue: queue.Queue[tuple[int, str] | None] = queue.Queue()

        def enqueue_output(stream, stream_kind: int) -> None:
            try:
                assert stream is not None
                for line in iter(stream.readline, ""):
                    output_queue.put((stream_kind, line.rstrip("\n")))
            finally:
                if stream is not None:
                    stream.close()
                output_queue.put(None)

        stdout_thread = threading.Thread(
            target=enqueue_output,
            args=(process.stdout, p2p_telnet_pb2.OUTPUT_STREAM_STDOUT),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=enqueue_output,
            args=(process.stderr, p2p_telnet_pb2.OUTPUT_STREAM_STDERR),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()

        completed_streams = 0
        while completed_streams < 2:
            item = output_queue.get()
            if item is None:
                completed_streams += 1
                continue

            stream_kind, text = item
            yield p2p_telnet_pb2.CommandResponse(
                output=p2p_telnet_pb2.OutputLine(stream=stream_kind, text=text),
            )

        exit_code = process.wait()
        LOGGER.info("Command completed in session %s with exit code %s", session.session_id, exit_code)
        yield p2p_telnet_pb2.CommandResponse(
            done=p2p_telnet_pb2.CommandDone(exit_code=exit_code, cwd=str(cwd)),
        )

    def _resolve_sender(self, sender_node_id: str, context) -> registry_pb2.NodeRecord:
        try:
            return self._resolver.get_node(sender_node_id)
        except RegistryLookupError as exc:
            LOGGER.warning("Rejected request from unknown sender %s: %s", sender_node_id, exc)
            context.abort(grpc.StatusCode.UNAUTHENTICATED, str(exc))

    def _verify_request_signature(self, public_key_pem: str, payload: str, signature: bytes, sender_node_id: str, context) -> None:
        public_key = load_public_key_from_pem(public_key_pem)
        if not verify_signature(public_key, payload, signature):
            LOGGER.warning("Rejected request with invalid signature from %s", sender_node_id)
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "Invalid request signature")

    @staticmethod
    def _build_session_signature_payload(session_id: str, username: str, password: str) -> str:
        return f"{session_id}\n{username}\n{password}"

    @staticmethod
    def _is_within_root(destination: Path, root_dir: Path) -> bool:
        try:
            destination.relative_to(root_dir)
            return True
        except ValueError:
            return False


class NodeDaemon:
    def __init__(self, config: NodeDaemonConfig) -> None:
        self._config = config
        self._key_pair = save_key_pair(config.key_dir, KeyAlgorithm(config.key_algorithm))
        self._resolver = RegistryNodeResolver(config.registry_target)
        self._user_store = UserStore(config.user_data_dir)
        self._service = RemoteCommandService(config.node_id, self._resolver, self._user_store)
        self._server = grpc.server(futures.ThreadPoolExecutor(max_workers=config.max_workers))
        p2p_telnet_pb2_grpc.add_RemoteCommandServiceServicer_to_server(self._service, self._server)
        self._server.add_insecure_port(f"{config.listen_host}:{config.listen_port}")

    @property
    def public_key_pem(self) -> str:
        return self._key_pair.public_key_pem

    def register_with_registry(self) -> registry_pb2.RegisterNodeResponse:
        advertised_host = self._config.advertised_host or self._config.listen_host
        key_algorithm = {
            KeyAlgorithm.ED25519: registry_pb2.KEY_ALGORITHM_ED25519,
            KeyAlgorithm.RSA: registry_pb2.KEY_ALGORITHM_RSA,
        }[self._key_pair.algorithm]
        request = registry_pb2.RegisterNodeRequest(
            node_id=self._config.node_id,
            endpoint=registry_pb2.NodeEndpoint(
                host=advertised_host,
                port=self._config.listen_port,
            ),
            public_key_pem=self._key_pair.public_key_pem,
            key_algorithm=key_algorithm,
        )
        with grpc.insecure_channel(self._config.registry_target) as channel:
            stub = registry_pb2_grpc.RegistryNodeServiceStub(channel)
            response = stub.RegisterNode(request, timeout=5.0)
        LOGGER.info("Registered node %s with registry %s", self._config.node_id, self._config.registry_target)
        return response

    def deregister_from_registry(self) -> registry_pb2.DeregisterNodeResponse:
        with grpc.insecure_channel(self._config.registry_target) as channel:
            stub = registry_pb2_grpc.RegistryNodeServiceStub(channel)
            response = stub.DeregisterNode(
                registry_pb2.DeregisterNodeRequest(node_id=self._config.node_id),
                timeout=5.0,
            )
        LOGGER.info("Deregistered node %s from registry", self._config.node_id)
        return response

    def serve(self) -> None:
        self._server.start()
        self.register_with_registry()
        LOGGER.info(
            "Node daemon %s listening on %s:%s",
            self._config.node_id,
            self._config.listen_host,
            self._config.listen_port,
        )
        try:
            self._server.wait_for_termination()
        except KeyboardInterrupt:
            LOGGER.info("Shutting down node daemon %s", self._config.node_id)
            self.shutdown()

    def shutdown(self) -> None:
        try:
            self.deregister_from_registry()
        except grpc.RpcError:
            LOGGER.warning("Failed to deregister node %s from registry", self._config.node_id)
        self._server.stop(grace=2).wait()


def parse_args() -> NodeDaemonConfig:
    parser = argparse.ArgumentParser(description="P2P telnet node daemon")
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=50061)
    parser.add_argument("--advertised-host", default=None)
    parser.add_argument("--registry-target", default="127.0.0.1:50051")
    parser.add_argument("--key-dir", default=".node_keys")
    parser.add_argument("--user-data-dir", default=".node_users")
    parser.add_argument("--key-algorithm", choices=["ed25519", "rsa"], default="ed25519")
    parser.add_argument("--max-workers", type=int, default=10)
    parser.add_argument("--log-file", default=None)
    args = parser.parse_args()
    return NodeDaemonConfig(
        node_id=args.node_id,
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        advertised_host=args.advertised_host,
        registry_target=args.registry_target,
        key_dir=args.key_dir,
        user_data_dir=args.user_data_dir,
        key_algorithm=args.key_algorithm,
        max_workers=args.max_workers,
        log_file=args.log_file,
    )


if __name__ == "__main__":
    config = parse_args()
    log_file = config.log_file or f"logs/node_daemon_{config.node_id}.log"
    log_path = configure_logging(log_file)
    LOGGER.info("Writing node daemon logs to %s", Path(log_path).resolve())
    NodeDaemon(config).serve()
