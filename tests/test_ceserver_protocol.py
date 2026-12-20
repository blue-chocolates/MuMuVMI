"""CE 7.5 wire-protocol tests for mumu_ceserver.py using fake process/module data only.

Run with Python 3.9+: python -B -m unittest discover -s tests -v
The AST loader deliberately excludes MuMuVMI, WinAPI initialization and main().
"""

import ast
from bisect import bisect_right
from contextlib import contextmanager
from pathlib import Path
import socket
import socketserver
import struct
import threading
import time
import unittest
import zlib


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "mumu_ceserver.py"
VERSION_NAME = b"CHEATENGINE Network 2.2"
MODULE_HEADER = struct.Struct("<iqiii")
MODULES = [
    (0x100000, 0, 0x3000, "/system/lib64/libc.so"),
    (0x200000, 1, 0x2000, "/system/lib64/libc.so"),
]


def load_network_layer(script_path=None):
    script_path = script_path or SCRIPT_PATH
    tree = ast.parse(script_path.read_text(encoding="utf-8-sig"))
    selected = []
    names = {"CEServerState", "CEServerHandler", "ThreadedCEServer", "recv_exact"}
    for node in tree.body:
        if isinstance(node, ast.Assign) and all(
            isinstance(target, ast.Name)
            and target.id.startswith(("CMD_", "CESERVER_", "CE_TH32CS_", "PAGE_", "MEM_"))
            for target in node.targets
        ):
            selected.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names:
            selected.append(node)
    namespace = {
        "socket": socket,
        "socketserver": socketserver,
        "struct": struct,
        "threading": threading,
        "time": time,
        "bisect_right": bisect_right,
        "zlib": zlib,
    }
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(script_path), "exec"), namespace)
    return namespace


class FakeVMI:
    def ensure_fresh_before_scan(self):
        return None

    def list_processes(self):
        return [{"pid": 1234, "name": "test-process", "cr3": 0x2000}]

    def get_vmas_and_modules(self, proc):
        return [], list(MODULES)


class CE75ProtocolTests(unittest.TestCase):
    script_path = SCRIPT_PATH

    def setUp(self):
        network = self.network = load_network_layer(self.script_path)
        self.server = network["ThreadedCEServer"](
            ("127.0.0.1", 0), network["CEServerHandler"]
        )
        self.server.ce_state = network["CEServerState"](FakeVMI())
        if hasattr(self.server.ce_state, "debug_cmds"):
            self.server.ce_state.debug_cmds = False
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    @contextmanager
    def connection(self):
        with socket.create_connection(self.server.server_address, timeout=1) as client:
            client.settimeout(1)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            yield client

    def read_exact(self, client, size):
        data = bytearray()
        while len(data) < size:
            chunk = client.recv(size - len(data))
            self.assertTrue(chunk, "Server closed the connection before the complete response")
            data.extend(chunk)
        return bytes(data)

    def assert_version(self, client):
        client.sendall(b"\x00")
        version, name_size = struct.unpack("<iB", self.read_exact(client, 5))
        self.assertEqual(version, 5)
        self.assertEqual(self.read_exact(client, name_size), VERSION_NAME)

    def read_module(self, client):
        result, base, part, size, name_size = MODULE_HEADER.unpack(
            self.read_exact(client, MODULE_HEADER.size)
        )
        self.assertGreaterEqual(name_size, 0)
        self.assertLessEqual(name_size, 4096, "Misaligned module-name length")
        name = self.read_exact(client, name_size).decode("utf-8")
        if not result:
            self.assertEqual((base, part, size, name_size), (0, 0, 0, 0))
            return None
        return base, part, size, name

    def test_version_matches_ce75(self):
        with self.connection() as client:
            self.assert_version(client)

    def test_process_list_stays_compatible(self):
        with self.connection() as client:
            client.sendall(struct.pack("<BII", 35, 2, 0))
            handle, = struct.unpack("<I", self.read_exact(client, 4))
            client.sendall(struct.pack("<BI", 5, handle))
            result, pid, name_size = struct.unpack("<iii", self.read_exact(client, 12))
            self.assertEqual((result, pid), (1, 1234))
            self.assertEqual(self.read_exact(client, name_size), b"test-process")
            client.sendall(struct.pack("<BI", 6, handle))
            self.assertEqual(self.read_exact(client, 12), b"\x00" * 12)
            self.assert_version(client)

    def test_snapshotex_modules_have_24_byte_headers(self):
        with self.connection() as client:
            client.sendall(struct.pack("<BII", 35, 8, 1234))
            for expected in MODULES:
                self.assertEqual(self.read_module(client), expected)
            self.assertIsNone(self.read_module(client))
            self.assert_version(client)  # No extra bytes left in the TCP stream.

    def test_snapshotex_empty_module_list(self):
        with self.connection() as client:
            client.sendall(struct.pack("<BII", 35, 8, 9999))
            self.assertIsNone(self.read_module(client))
            self.assert_version(client)

    def test_legacy_module_first_next_and_end(self):
        with self.connection() as client:
            client.sendall(struct.pack("<BII", 4, 8, 1234))
            handle, = struct.unpack("<I", self.read_exact(client, 4))
            for command, expected in zip((22, 23), MODULES):
                client.sendall(struct.pack("<BI", command, handle))
                self.assertEqual(self.read_module(client), expected)
            client.sendall(struct.pack("<BI", 23, handle))
            self.assertIsNone(self.read_module(client))
            self.assert_version(client)

    def test_symbol_request_has_only_four_byte_length(self):
        with self.connection() as client:
            path = MODULES[0][3].encode("utf-8")
            client.sendall(struct.pack("<BI", 24, len(path)) + path)
            self.assertEqual(self.read_exact(client, 8), b"\x00" * 8)
            self.assert_version(client)

    def test_multiple_symbol_requests_keep_stream_aligned(self):
        with self.connection() as client:
            paths = [b"", b"x", b"/system/lib64/libc.so", "/data/\u6d4b\u8bd5/libtest.so".encode("utf-8")]
            requests = b"".join(struct.pack("<BI", 24, len(path)) + path for path in paths)
            client.sendall(requests)
            self.assertEqual(self.read_exact(client, 8 * len(paths)), b"\x00" * (8 * len(paths)))
            self.assert_version(client)


if __name__ == "__main__":
    unittest.main()
