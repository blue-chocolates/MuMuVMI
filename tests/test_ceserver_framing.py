"""CEServer connection sequencing, wire framing, timeout, and read-only regression tests.

Uses only the fake VMI from test_ceserver_protocol; no emulator is accessed.
"""

from pathlib import Path
import socket
import struct
import sys
import time
import unittest

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

import test_ceserver_protocol as protocol


class CE75FramingTests(protocol.CE75ProtocolTests):
    script_path = Path(__file__).resolve().parents[1] / "mumu_ceserver.py"

    def test_server_path_uses_two_byte_length(self):
        with self.connection() as client:
            client.sendall(b"\x2c")  # CMD_GETCESERVERPATH
            self.assertEqual(self.read_exact(client, 2), b"\x00\x00")
            self.assert_version(client)

    def test_options_use_two_byte_count(self):
        with self.connection() as client:
            client.sendall(b"\x25")  # CMD_GETOPTIONS
            self.assertEqual(self.read_exact(client, 2), b"\x00\x00")
            self.assert_version(client)

    def test_thread_snapshot_returns_empty_count(self):
        with self.connection() as client:
            client.sendall(struct.pack("<BII", 35, 4, 1234))
            self.assertEqual(self.read_exact(client, 4), b"\x00" * 4)
            self.assert_version(client)

    def test_open_process_initialization_sequence(self):
        with self.connection() as client:
            name = b"Unnamed"
            client.sendall(struct.pack("<BI", 34, len(name)) + name)
            client.sendall(struct.pack("<Bi", 3, 1234))
            handle, = struct.unpack("<i", self.read_exact(client, 4))
            self.assertGreater(handle, 0)
            client.sendall(struct.pack("<BI", 21, handle))
            self.assertEqual(self.read_exact(client, 1), b"\x03")
            client.sendall(b"\x21")  # CMD_GETABI
            self.assertEqual(self.read_exact(client, 1), b"\x01")
            client.sendall(struct.pack("<BII", 35, 8, 1234))
            for expected in protocol.MODULES:
                self.assertEqual(self.read_module(client), expected)
            self.assertIsNone(self.read_module(client))
            path = protocol.MODULES[0][3].encode("utf-8")
            client.sendall(struct.pack("<BI", 24, len(path)) + path)
            self.assertEqual(self.read_exact(client, 8), b"\x00" * 8)
            client.sendall(b"\x2c\x25\x2d")  # Path, options, Android.
            self.assertEqual(self.read_exact(client, 5), b"\x00" * 4 + b"\x01")
            client.sendall(struct.pack("<BI", 7, handle))
            self.assertEqual(self.read_exact(client, 4), struct.pack("<i", 1))
            self.assert_version(client)

    def test_457_module_snapshot_stays_aligned(self):
        modules = [
            ((i + 1) * 0x10000, 0, 0x3000, "/system/lib64/libtest%d.so" % i)
            for i in range(457)
        ]
        self.server.ce_state.vmi.get_vmas_and_modules = lambda proc: ([], modules)
        with self.connection() as client:
            client.sendall(struct.pack("<BII", 35, 8, 1234))
            for expected in modules:
                self.assertEqual(self.read_module(client), expected)
            self.assertIsNone(self.read_module(client))
            self.assert_version(client)

    def test_fragmented_symbol_request(self):
        path = b"/system/lib64/libc.so"
        packet = struct.pack("<BI", 24, len(path)) + path
        with self.connection() as client:
            for fragment in (packet[:2], packet[2:5], packet[5:9], packet[9:]):
                client.sendall(fragment)
                time.sleep(0.01)
            self.assertEqual(self.read_exact(client, 8), b"\x00" * 8)
            self.assert_version(client)

    def test_truncated_symbol_request_closes_without_reply(self):
        with self.connection() as client:
            client.sendall(struct.pack("<BI", 24, 20) + b"/sys")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(1), b"")

    def test_oversized_symbol_path_is_rejected(self):
        with self.connection() as client:
            size = self.network["CESERVER_MAX_STRING"] + 1
            client.sendall(struct.pack("<BI", 24, size))
            self.assertEqual(client.recv(1), b"")

    def test_oversized_connection_name_is_rejected(self):
        with self.connection() as client:
            size = self.network["CESERVER_MAX_STRING"] + 1
            client.sendall(struct.pack("<BI", 34, size))
            self.assertEqual(client.recv(1), b"")

    def test_incomplete_active_request_times_out(self):
        self.network["CESERVER_REQUEST_TIMEOUT"] = 0.05
        with self.connection() as client:
            client.sendall(struct.pack("<BI", 24, 20) + b"/sys")
            self.assertEqual(client.recv(1), b"")
        with self.connection() as client:
            self.assert_version(client)  # Another connection still works.

    def test_idle_connection_does_not_time_out(self):
        self.network["CESERVER_REQUEST_TIMEOUT"] = 0.05
        with self.connection() as client:
            time.sleep(0.15)
            self.assert_version(client)
            time.sleep(0.15)
            self.assert_version(client)

    def test_readonly_extension_debug_and_write_rejections(self):
        with self.connection() as client:
            for command in (25, 11):
                client.sendall(struct.pack("<BI", command, 0))
                self.assertEqual(self.read_exact(client, 4), b"\x00" * 4)
            data = b"test"
            client.sendall(struct.pack("<BIQI", 10, 0, 0x100000, len(data)) + data)
            self.assertEqual(self.read_exact(client, 4), b"\x00" * 4)
            self.assert_version(client)


if __name__ == "__main__":
    unittest.main()
