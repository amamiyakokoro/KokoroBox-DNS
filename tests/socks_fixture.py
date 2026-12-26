"""A test-only SOCKS5 relay pinned to one or two IPv4 loopback TLS fixtures."""
import select
import socket
import socketserver
import threading


HOST = "127.0.0.1"


def _read(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("incomplete handshake")
        data.extend(part)
    return bytes(data)


def _reply(client, code, addr=(HOST, 0)):
    host, port = addr
    client.sendall(bytes((5, code, 0, 1)) + socket.inet_aton(host) + port.to_bytes(2, "big"))


class _Server(socketserver.ThreadingTCPServer):
    request_queue_size = 64


class Relay:
    def __init__(self, target, *, secondary=None):
        self.by_target = {}
        for host, port in ([target] if secondary is None else [target, secondary]):
            if host != HOST or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("expected an IPv4 loopback fixture and port")
            self.by_target[HOST, port] = []
        self._pins = {addr: addr for addr in self.by_target}
        self.targets = []
        self.peers = []
        self.errors = []
        self._lock = threading.Lock()
        self._active = set()
        self._stopped = threading.Event()

    def __enter__(self):
        self._server = _Server((HOST, 0), self._handle)
        self.addr = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, args=(0.05,))
        self._thread.start()
        return self

    def __exit__(self, *_):
        self.stop()

    def stop(self):
        if self._stopped.is_set():
            return
        self._stopped.set()
        self._server.shutdown()
        self._thread.join()
        # Wake handlers blocked in a greeting, ClientHello or established tunnel.
        with self._lock:
            for pair in self._active:
                for sock in pair:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        self._server.server_close()  # joins all non-daemon request threads

    def _handle(self, client, _addr, _server):
        with socket.socket() as upstream:
            pair = client, upstream
            with self._lock:
                if self._stopped.is_set():
                    return
                self._active.add(pair)
            try:
                for sock in pair:
                    sock.settimeout(4)
                self._connect(client, upstream)
            except Exception as exc:
                # Shutdown can interrupt socket I/O, but it cannot invalidate a
                # protocol error already sent to the client before stop().
                if not self._stopped.is_set() or not isinstance(exc, (OSError, EOFError)):
                    self.errors.append(f"{type(exc).__name__}: {exc}")
            finally:
                with self._lock:
                    self._active.remove(pair)

    def _connect(self, client, upstream):
        if _read(client, 1) != b"\x05":
            raise ValueError("expected SOCKS5 greeting")
        if 0 not in _read(client, _read(client, 1)[0]):
            client.sendall(b"\x05\xff")
            raise ValueError("expected SOCKS5 no-auth method")
        client.sendall(b"\x05\x00")
        version, command, reserved, kind = _read(client, 4)
        if (version, command, reserved) != (5, 1, 0):
            _reply(client, 7)
            raise ValueError("expected SOCKS5 CONNECT")
        if kind == 1:
            host = socket.inet_ntoa(_read(client, 4))
        elif kind == 3:
            host = _read(client, _read(client, 1)[0]).decode("ascii", "backslashreplace")
        elif kind == 4:
            host = socket.inet_ntop(socket.AF_INET6, _read(client, 16))
        else:
            _reply(client, 8)
            raise ValueError("invalid address type")
        dest = host, int.from_bytes(_read(client, 2), "big")
        self.targets.append(dest)
        pinned = self._pins.get(dest)
        if kind != 1 or pinned is None:
            _reply(client, 2)
            raise ValueError("expected only the pinned numeric IPv4 destination")
        try:
            upstream.connect(pinned)  # never resolve or dial client input
        except ConnectionRefusedError:
            _reply(client, 5)
            return
        peer = upstream.getsockname()
        self.peers.append(peer)
        self.by_target[pinned].append(peer)
        _reply(client, 0, peer)

        # Reject accidental cleartext. Certificate checks stay with the TLS endpoints.
        if _read(client, 1) != b"\x16":
            raise ValueError("expected TLS, got plaintext or non-handshake data")
        prefix = b"\x16" + _read(client, 5)
        if (prefix[1:3] not in (b"\x03\x01", b"\x03\x02", b"\x03\x03")
                or not 1 <= int.from_bytes(prefix[3:5], "big") <= 16384
                or prefix[5] != 1):
            raise ValueError("expected TLS ClientHello")
        try:
            upstream.sendall(prefix)
            while not self._stopped.is_set():
                ready, _, _ = select.select([client, upstream], [], [], 0.25)
                for source in ready:
                    chunk = source.recv(16384)
                    if not chunk:
                        return
                    (upstream if source is client else client).sendall(chunk)
        except (BrokenPipeError, ConnectionResetError):
            # TLS clients can close abruptly after a certificate error.
            return
