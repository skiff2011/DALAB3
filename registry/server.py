from __future__ import annotations

import argparse
import logging
import threading
from concurrent import futures
from dataclasses import dataclass
from pathlib import Path

import grpc
from google.protobuf import timestamp_pb2

from common.logging_utils import configure_logging
import p2p_telnet_pb2
import p2p_telnet_pb2_grpc
import registry_pb2
import registry_pb2_grpc


LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class RegistryConfig:
    host: str = "0.0.0.0"
    port: int = 50051
    healthcheck_interval_seconds: int = 10
    healthcheck_timeout_seconds: float = 3.0
    failure_threshold: int = 3
    max_workers: int = 10
    log_file: str = "logs/registry_server.log"


def _utc_now_timestamp() -> timestamp_pb2.Timestamp:
    timestamp = timestamp_pb2.Timestamp()
    timestamp.GetCurrentTime()
    return timestamp


class NodeRegistry:
    def __init__(self) -> None:
        self._nodes: dict[str, registry_pb2.NodeRecord] = {}
        self._lock = threading.RLock()

    def register(self, request: registry_pb2.RegisterNodeRequest) -> registry_pb2.RegisterNodeResponse:
        self._validate_register_request(request)
        now = _utc_now_timestamp()
        with self._lock:
            record = registry_pb2.NodeRecord(
                node_id=request.node_id,
                endpoint=registry_pb2.NodeEndpoint(
                    host=request.endpoint.host,
                    port=request.endpoint.port,
                ),
                public_key_pem=request.public_key_pem,
                key_algorithm=request.key_algorithm,
                status=registry_pb2.NODE_STATUS_ACTIVE,
                registered_at=now,
                last_seen_at=now,
                metadata=dict(request.metadata),
            )
            if request.node_id in self._nodes:
                existing = self._nodes[request.node_id]
                record.registered_at.CopyFrom(existing.registered_at)

            self._nodes[request.node_id] = record
            return registry_pb2.RegisterNodeResponse(node=record)

    def deregister(self, node_id: str) -> bool:
        if not node_id:
            raise ValueError("node_id is required")

        with self._lock:
            removed = self._nodes.pop(node_id, None) is not None
            return removed

    def get_node(self, node_id: str) -> registry_pb2.NodeRecord | None:
        with self._lock:
            record = self._nodes.get(node_id)
            if record is None:
                return None
            copy = registry_pb2.NodeRecord()
            copy.CopyFrom(record)
            return copy

    def list_nodes(self, include_unreachable: bool = False) -> list[registry_pb2.NodeRecord]:
        with self._lock:
            items = []
            for record in self._nodes.values():
                if include_unreachable or record.status == registry_pb2.NODE_STATUS_ACTIVE:
                    copy = registry_pb2.NodeRecord()
                    copy.CopyFrom(record)
                    items.append(copy)
            return sorted(items, key=lambda item: item.node_id)

    def mark_node_status(self, node_id: str, status: int) -> bool:
        with self._lock:
            record = self._nodes.get(node_id)
            if record is None:
                return False
            record.status = status
            record.last_seen_at.CopyFrom(_utc_now_timestamp())
            return True

    def snapshot_nodes(self) -> list[registry_pb2.NodeRecord]:
        with self._lock:
            snapshots: list[registry_pb2.NodeRecord] = []
            for record in self._nodes.values():
                copy = registry_pb2.NodeRecord()
                copy.CopyFrom(record)
                snapshots.append(copy)
            return snapshots

    @staticmethod
    def _validate_register_request(request: registry_pb2.RegisterNodeRequest) -> None:
        if not request.node_id:
            raise ValueError("node_id is required")
        if not request.endpoint.host:
            raise ValueError("endpoint.host is required")
        if request.endpoint.port == 0:
            raise ValueError("endpoint.port must be greater than zero")
        if not request.public_key_pem:
            raise ValueError("public_key_pem is required")
        if request.key_algorithm == registry_pb2.KEY_ALGORITHM_UNSPECIFIED:
            raise ValueError("key_algorithm must be specified")


class RegistryService(
    registry_pb2_grpc.RegistryNodeServiceServicer,
    registry_pb2_grpc.RegistryQueryServiceServicer,
):
    def __init__(self, registry: NodeRegistry) -> None:
        self._registry = registry

    def RegisterNode(self, request, context):
        try:
            response = self._registry.register(request)
        except ValueError as exc:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
        LOGGER.info(
            "Registered node %s at %s:%s",
            request.node_id,
            request.endpoint.host,
            request.endpoint.port,
        )
        return response

    def DeregisterNode(self, request, context):
        try:
            removed = self._registry.deregister(request.node_id)
        except ValueError as exc:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
        if removed:
            LOGGER.info("Deregistered node %s", request.node_id)
        return registry_pb2.DeregisterNodeResponse(removed=removed)

    def ListNodes(self, request, context):
        nodes = self._registry.list_nodes(include_unreachable=request.include_unreachable)
        return registry_pb2.ListNodesResponse(nodes=nodes)

    def GetNode(self, request, context):
        if not request.node_id:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "node_id is required")

        node = self._registry.get_node(request.node_id)
        if node is None:
            context.abort(grpc.StatusCode.NOT_FOUND, f"Node {request.node_id!r} is not registered")
        LOGGER.debug("Resolved node %s to %s:%s", node.node_id, node.endpoint.host, node.endpoint.port)
        return registry_pb2.GetNodeResponse(node=node)


class RegistryCleanupWorker:
    def __init__(
        self,
        registry: NodeRegistry,
        interval_seconds: int,
        timeout_seconds: float,
        failure_threshold: int,
    ) -> None:
        self._registry = registry
        self._interval_seconds = interval_seconds
        self._timeout_seconds = timeout_seconds
        self._failure_threshold = failure_threshold
        self._consecutive_failures: dict[str, int] = {}
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, name="registry-cleanup", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=self._interval_seconds + 1)

    def _run(self) -> None:
        while not self._stop_event.wait(self._interval_seconds):
            self.run_once()

    def run_once(self) -> None:
        for node in self._registry.snapshot_nodes():
            target = f"{node.endpoint.host}:{node.endpoint.port}"
            reachable = self._ping_node(target)
            if reachable:
                self._consecutive_failures[node.node_id] = 0
                self._registry.mark_node_status(node.node_id, registry_pb2.NODE_STATUS_ACTIVE)
                continue

            failures = self._consecutive_failures.get(node.node_id, 0) + 1
            self._consecutive_failures[node.node_id] = failures
            if failures >= self._failure_threshold:
                removed = self._registry.deregister(node.node_id)
                self._consecutive_failures.pop(node.node_id, None)
                if removed:
                    LOGGER.info("Removed node after failed ping threshold: %s", node.node_id)

    def _ping_node(self, target: str) -> bool:
        try:
            with grpc.insecure_channel(target) as channel:
                stub = p2p_telnet_pb2_grpc.RemoteCommandServiceStub(channel)
                response = stub.Ping(
                    p2p_telnet_pb2.PingRequest(),
                    timeout=self._timeout_seconds,
                )
                return bool(response.ok)
        except grpc.RpcError as exc:
            LOGGER.warning("Ping failed for %s: %s", target, exc)
            return False


def build_server(config: RegistryConfig) -> tuple[grpc.Server, RegistryCleanupWorker]:
    registry = NodeRegistry()
    service = RegistryService(registry)
    cleanup_worker = RegistryCleanupWorker(
        registry,
        interval_seconds=config.healthcheck_interval_seconds,
        timeout_seconds=config.healthcheck_timeout_seconds,
        failure_threshold=config.failure_threshold,
    )

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=config.max_workers))
    registry_pb2_grpc.add_RegistryNodeServiceServicer_to_server(service, server)
    registry_pb2_grpc.add_RegistryQueryServiceServicer_to_server(service, server)
    server.add_insecure_port(f"{config.host}:{config.port}")
    return server, cleanup_worker


def serve(config: RegistryConfig) -> None:
    server, cleanup_worker = build_server(config)
    cleanup_worker.start()
    server.start()
    LOGGER.info("Registry server listening on %s:%s", config.host, config.port)
    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        LOGGER.info("Shutting down registry server")
        cleanup_worker.stop()
        server.stop(grace=2).wait()


def parse_args() -> RegistryConfig:
    parser = argparse.ArgumentParser(description="P2P telnet registry server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=50051)
    parser.add_argument("--healthcheck-interval", type=int, default=10)
    parser.add_argument("--healthcheck-timeout", type=float, default=3.0)
    parser.add_argument("--failure-threshold", type=int, default=3)
    parser.add_argument("--max-workers", type=int, default=10)
    parser.add_argument("--log-file", default="logs/registry_server.log")
    args = parser.parse_args()
    return RegistryConfig(
        host=args.host,
        port=args.port,
        healthcheck_interval_seconds=args.healthcheck_interval,
        healthcheck_timeout_seconds=args.healthcheck_timeout,
        failure_threshold=args.failure_threshold,
        max_workers=args.max_workers,
        log_file=args.log_file,
    )


if __name__ == "__main__":
    config = parse_args()
    log_path = configure_logging(config.log_file)
    LOGGER.info("Writing registry logs to %s", Path(log_path).resolve())
    serve(config)
