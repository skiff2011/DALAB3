from __future__ import annotations

import unittest

import registry_pb2

from registry.server import NodeRegistry, RegistryCleanupWorker, RegistryService


class FakeContext:
    def abort(self, code, details):
        raise RuntimeError(f"{code.name}: {details}")


def make_register_request(node_id: str = "node-a") -> registry_pb2.RegisterNodeRequest:
    return registry_pb2.RegisterNodeRequest(
        node_id=node_id,
        endpoint=registry_pb2.NodeEndpoint(host="127.0.0.1", port=6000),
        public_key_pem="-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n",
        key_algorithm=registry_pb2.KEY_ALGORITHM_ED25519,
        metadata={"os": "linux"},
    )


class NodeRegistryTestCase(unittest.TestCase):
    def test_register_and_get_node(self) -> None:
        registry = NodeRegistry()

        response = registry.register(make_register_request())
        node = registry.get_node("node-a")

        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.node_id, "node-a")
        self.assertEqual(node.status, registry_pb2.NODE_STATUS_ACTIVE)

    def test_deregister_removes_node(self) -> None:
        registry = NodeRegistry()
        registry.register(make_register_request())

        removed = registry.deregister("node-a")

        self.assertTrue(removed)
        self.assertIsNone(registry.get_node("node-a"))

    def test_mark_node_status_changes_existing_node(self) -> None:
        registry = NodeRegistry()
        registry.register(make_register_request())

        changed = registry.mark_node_status("node-a", registry_pb2.NODE_STATUS_DEREGISTERED)
        node = registry.get_node("node-a")

        self.assertTrue(changed)
        assert node is not None
        self.assertEqual(node.status, registry_pb2.NODE_STATUS_DEREGISTERED)


class RegistryServiceTestCase(unittest.TestCase):
    def test_register_rejects_invalid_request(self) -> None:
        service = RegistryService(NodeRegistry())
        context = FakeContext()

        with self.assertRaisesRegex(RuntimeError, "INVALID_ARGUMENT"):
            service.RegisterNode(registry_pb2.RegisterNodeRequest(), context)

    def test_get_node_returns_not_found_for_missing_id(self) -> None:
        service = RegistryService(NodeRegistry())
        context = FakeContext()

        with self.assertRaisesRegex(RuntimeError, "NOT_FOUND"):
            service.GetNode(registry_pb2.GetNodeRequest(node_id="missing"), context)

    def test_list_nodes_returns_registered_node(self) -> None:
        registry = NodeRegistry()
        service = RegistryService(registry)
        context = FakeContext()
        service.RegisterNode(make_register_request(), context)

        response = service.ListNodes(registry_pb2.ListNodesRequest(), context)

        self.assertEqual(len(response.nodes), 1)
        self.assertEqual(response.nodes[0].node_id, "node-a")


class RegistryCleanupWorkerTestCase(unittest.TestCase):
    def test_successful_ping_marks_node_active(self) -> None:
        registry = NodeRegistry()
        registry.register(make_register_request())
        registry.mark_node_status("node-a", registry_pb2.NODE_STATUS_DEREGISTERED)
        worker = RegistryCleanupWorker(registry, interval_seconds=10, timeout_seconds=1.0, failure_threshold=2)
        worker._ping_node = lambda target: True

        worker.run_once()

        node = registry.get_node("node-a")
        assert node is not None
        self.assertEqual(node.status, registry_pb2.NODE_STATUS_ACTIVE)

    def test_failed_ping_removes_node_after_threshold(self) -> None:
        registry = NodeRegistry()
        registry.register(make_register_request())
        worker = RegistryCleanupWorker(registry, interval_seconds=10, timeout_seconds=1.0, failure_threshold=2)
        worker._ping_node = lambda target: False

        worker.run_once()
        node = registry.get_node("node-a")
        assert node is not None
        self.assertEqual(node.status, registry_pb2.NODE_STATUS_ACTIVE)

        worker.run_once()
        self.assertIsNone(registry.get_node("node-a"))
        self.assertEqual(registry.list_nodes(include_unreachable=True), [])


if __name__ == "__main__":
    unittest.main()
