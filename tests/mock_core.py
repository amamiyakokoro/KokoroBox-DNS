#!/usr/bin/env python3
"""Test double for the exec/UDP/TCP boundary only. No TLS or policy logic."""
import json
import selectors
import socket
import sys
from pathlib import Path

from loopback import HOST, frame, read_frame, reply

assert sys.argv[1:3] == ["start", "-c"] and len(sys.argv) == 4
config = json.loads(Path(sys.argv[3]).read_text())
plugins = {p["tag"]: p for p in config["plugins"]}
assert plugins["dispatch"]["type"] == "sequence"
selector = selectors.DefaultSelector()
for tag, kind in [("udp_server", socket.SOCK_DGRAM), ("tcp_server", socket.SOCK_STREAM)]:
    args = plugins[tag]["args"]
    host, port = args["listen"].split(":")
    assert host == HOST and int(port) >= 1024 and args["entry"] == "dispatch"
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind((host, int(port)))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    selector.register(sock, selectors.EVENT_READ, kind)

while True:
    for key, _ in selector.select():
        if key.data == socket.SOCK_DGRAM:
            request, peer = key.fileobj.recvfrom(4096)
            key.fileobj.sendto(reply(request, "192.0.2.99"), peer)
        else:
            conn, _ = key.fileobj.accept()
            with conn:
                conn.settimeout(2)
                conn.sendall(frame(reply(read_frame(conn), "192.0.2.99")))
