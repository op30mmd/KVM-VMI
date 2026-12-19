#!/usr/bin/env python3
"""
Minimal KVMI listener for QEMU's introspection chardev (TCP client mode).

QEMU connects to this listener, the listener performs the QEMU <-> tool
handshake, and then speaks KVMI with the kernel through the same socket.

Usage:  ./kvmi-listen.py [host] [port]     (default 127.0.0.1 4444)

QEMU side (qemu:commandline):
  -chardev socket,id=kvmi,host=127.0.0.1,port=4444,reconnect-ms=10000
  -object introspection,id=vmi0,chardev=kvmi
"""
import socket
import struct
import sys
import time

KVMI_GET_VERSION = 2
KVMI_VM_CONTROL_EVENTS = 10


def recv_exact(sock, size):
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf


def send_msg(sock, msg_id, payload=b"", seq=1):
    sock.sendall(struct.pack("<HHI", msg_id, len(payload), seq) + payload)


def recv_msg(sock):
    msg_id, size, seq = struct.unpack("<HHI", recv_exact(sock, 8))
    if size > 8184:
        raise ValueError("oversized KVMI message")
    return msg_id, seq, recv_exact(sock, size)


def handshake(sock):
    struct_size = struct.unpack("<I", recv_exact(sock, 4))[0]
    if not 4 <= struct_size <= 65536:
        raise ValueError("invalid handshake size")
    recv_exact(sock, struct_size - 4)
    print(f"handshake: struct_size={struct_size}", flush=True)
    # No key configured: cookie hash is all zeroes.
    sock.sendall(struct.pack("<I", 24) + b"\0" * 20)


def serve(sock):
    handshake(sock)

    send_msg(sock, KVMI_GET_VERSION)
    msg_id, seq, body = recv_msg(sock)
    if msg_id != KVMI_GET_VERSION or seq != 1 or len(body) < 8:
        raise ValueError("invalid GET_VERSION reply")
    err, = struct.unpack("<i", body[:4])
    if err or len(body) < 16:
        raise ValueError(f"GET_VERSION failed: {err}")
    version, max_msg_size = struct.unpack("<II", body[8:16])
    print(f"KVMI GET_VERSION: id={msg_id} seq={seq} err={err} "
          f"version={version} max_msg_size={max_msg_size}", flush=True)

    # Ask for the UNHOOK event so a QMP stop/shutdown does not time out.
    # struct kvmi_vm_control_events { u16 event_id; u8 enable; ... }
    # QEMU enables the allowed events right after hooking KVM, possibly
    # after this command arrives: retry on EPERM for a short while.
    err = -1
    for attempt in range(20):
        send_msg(sock, KVMI_VM_CONTROL_EVENTS,
                 struct.pack("<HBB I", 0, 1, 0, 0), seq=2)
        msg_id, seq, body = recv_msg(sock)
        if msg_id != KVMI_VM_CONTROL_EVENTS or seq != 2 or len(body) < 8:
            raise ValueError("invalid VM_CONTROL_EVENTS reply")
        err, = struct.unpack("<i", body[:4])
        if err == 0:
            break
        time.sleep(0.1)
    print(f"KVMI VM_CONTROL_EVENTS(UNHOOK): err={err}", flush=True)

    while True:
        msg_id, seq, body = recv_msg(sock)
        if msg_id == 0:  # VM event
            if len(body) < 2:
                raise ValueError("truncated VM event")
            event, = struct.unpack("<H", body[:2])
            print(f"KVMI event: event={event} seq={seq}", flush=True)
            if event == 0:  # UNHOOK: documented answer is closing the socket
                print("UNHOOK: closing the socket", flush=True)
                return
            raise ValueError(f"unexpected VM event: {event}")
        else:
            # This listener does not enable vCPU events.  Disconnect rather
            # than strand a vCPU on an unexpected or malformed message.
            raise ValueError(f"unexpected KVMI message: {msg_id}")


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 4444
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind((host, port))
    lsock.listen(1)
    print(f"KVMI listener on {host}:{port}", flush=True)
    while True:
        conn, addr = lsock.accept()
        print(f"QEMU connected from {addr[0]}:{addr[1]}", flush=True)
        try:
            serve(conn)
        except (EOFError, ConnectionError, ValueError, struct.error) as exc:
            print(f"disconnected: {exc}", flush=True)
        finally:
            conn.close()


if __name__ == "__main__":
    main()
