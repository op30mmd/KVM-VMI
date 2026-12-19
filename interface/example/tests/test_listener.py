import importlib.util
import socket
import struct
import threading
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("kvmi_listener", Path(__file__).resolve().parents[1] / "kvmi-listen.py")
listener = importlib.util.module_from_spec(spec)
spec.loader.exec_module(listener)


class ListenerTests(unittest.TestCase):
    def setUp(self):
        self.client, self.server = socket.socketpair()
        self.addCleanup(self.client.close)
        self.addCleanup(self.server.close)
        self.client.settimeout(2)
        self.server.settimeout(2)

    def test_handshake_and_unhook(self):
        errors = []
        def serve():
            try:
                listener.serve(self.server)
            except Exception as exc:
                errors.append(exc)
        thread = threading.Thread(target=serve)
        thread.start()
        self.addCleanup(lambda: thread.join(timeout=3))
        self.client.sendall(struct.pack("I", 4))
        self.assertEqual(listener.recv_exact(self.client, 24), struct.pack("I", 24) + bytes(20))
        mid, seq, body = listener.recv_msg(self.client)
        self.assertEqual((mid, seq, body), (2, 1, b""))
        listener.send_msg(self.client, 2, struct.pack("iIII", 0, 0, 1, 8184), seq=1)
        mid, seq, body = listener.recv_msg(self.client)
        self.assertEqual((mid, seq), (10, 2))
        self.assertEqual(len(body), 8)
        listener.send_msg(self.client, 10, bytes(8), seq=2)
        listener.send_msg(self.client, 0, struct.pack("HHI", 0, 0, 0), seq=3)
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])

    def test_error_version_is_rejected(self):
        errors = []
        def serve():
            try:
                listener.serve(self.server)
            except Exception as exc:
                errors.append(exc)
        thread = threading.Thread(target=serve)
        thread.start()
        self.addCleanup(lambda: thread.join(timeout=3))
        self.client.sendall(struct.pack("I", 4))
        listener.recv_exact(self.client, 24)
        listener.recv_msg(self.client)
        listener.send_msg(self.client, 2, struct.pack("iI", -1, 0), seq=1)
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)

    def test_invalid_handshake_length(self):
        for size in (0, 3, 65537):
            with self.subTest(size=size):
                self.client.sendall(struct.pack("I", size))
                with self.assertRaises(ValueError):
                    listener.handshake(self.server)

    def test_oversized_message(self):
        self.client.sendall(struct.pack("HHI", 1, 8185, 1))
        with self.assertRaises(ValueError):
            listener.recv_msg(self.server)

    def test_short_input(self):
        self.client.sendall(b"ab")
        self.client.shutdown(socket.SHUT_WR)
        with self.assertRaises(EOFError):
            listener.recv_exact(self.server, 4)


if __name__ == "__main__":
    unittest.main()
