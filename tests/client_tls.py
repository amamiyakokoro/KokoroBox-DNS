"""End-to-end queries to MosDNS listeners using only a private test certificate."""
import base64
import http.client
import os
import select
import socket
import ssl
import subprocess
import time
from contextlib import contextmanager

from loopback import HOST, check_local_answers, frame, local_tls, question, read_frame

NAME = "client.test"


@contextmanager
def listeners(folder, openssl):
    client = folder / "listeners"
    client.mkdir(mode=0o700)
    _, cert = local_tls(openssl, client, NAME)
    key = client / "key.pem"
    key.chmod(0o600)
    with socket.socket() as dot, socket.socket() as doh, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as doq:
        dot.bind((HOST, 0))
        doh.bind((HOST, 0))
        doq.bind(dot.getsockname())
        yield dict(cert=cert, key=str(key), dot_port=dot.getsockname()[1],
                   doh_port=doh.getsockname()[1], doq_port=doq.getsockname()[1])


def tls_request(ctx, port, protocol, request, name=NAME):
    with socket.socket() as sock:
        sock.settimeout(8)
        sock.connect((HOST, port))
        with ctx.wrap_socket(sock, server_hostname=name) as tls:
            if protocol == "dot":
                tls.sendall(frame(request))
                return read_frame(tls)
            path, body = "/dns-query", request
            if protocol == "GET":
                path += "?dns=" + base64.urlsafe_b64encode(request).rstrip(b"=").decode()
                body = b""
            headers = (f"{protocol} {path} HTTP/1.1\r\nHost: {NAME}:{port}\r\n"
                       "Accept: application/dns-message\r\nContent-Type: application/dns-message\r\n"
                       f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
            tls.sendall(headers.encode() + body)
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                assert response.status == 200, response.status
                assert response.getheader("Content-Type") == "application/dns-message"
                return response.read()


def quic_request(openssl, cfg, request, name=NAME):
    cmd = [openssl, "s_client", "-quic", "-alpn", "doq", "-quiet", "-nocommands",
           "-connect", f"{HOST}:{cfg['doq_port']}", "-servername", name,
           "-CAfile", cfg["cert"], "-verify_hostname", name, "-verify_return_error"]
    if name != NAME:
        result = subprocess.run(cmd, input=frame(request), capture_output=True, timeout=8)
        assert result.returncode != 0 and b"hostname mismatch" in result.stderr, result
        return
    # QUIC stream completion need not end the connection or the CLI session.
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            proc.stdin.write(frame(request))
            proc.stdin.flush()
            deadline = time.monotonic() + 8
            data = b""
            while len(data) < 2 or len(data) < 2 + int.from_bytes(data[:2], "big"):
                timeout = max(0, deadline - time.monotonic())
                if not select.select([proc.stdout], [], [], timeout)[0]:
                    raise TimeoutError(f"DoQ frame incomplete: {data!r}")
                chunk = os.read(proc.stdout.fileno(), 65537)
                if not chunk:
                    raise RuntimeError("DoQ stream closed before the DNS response")
                data += chunk
            assert len(data) >= 14 and frame(data[2:]) == data
            return data[2:]
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def exercise_clients(openssl, cfg, untrusted, attempts):
    ctx = ssl.create_default_context(cafile=cfg["cert"])
    for protocol in ["dot", "POST", "GET", "doq"]:
        port = cfg["dot_port" if protocol == "dot" else "doh_port"]

        def send(q, name=NAME):
            if protocol == "doq":
                return quic_request(openssl, cfg, q, name)
            return tls_request(ctx, port, protocol, q, name)

        check_local_answers(lambda domain, kind: send(b"\0\0" + question(domain, kind)[2:]), attempts)
        for domain, route in [("host.local", None), ("local.example", 1), ("remote.example", 2)]:
            # DoQ uses ID zero. Use the same ID with the other transports.
            request = b"\0\0" + question(domain)[2:]
            before = len(attempts)
            result = send(request)
            assert result[:2] == request[:2] and result[2] & 128
            code = result[3] & 15
            if route is None:
                assert code == 5 and len(attempts) == before
            elif untrusted:
                assert code == 2 and result[6:8] == b"\0\0"
                assert set(attempts[before:]) == {(route, "resolver.test")}
            else:
                assert code == 0 and result.endswith(socket.inet_aton(f"192.0.2.{route}"))
        if untrusted:
            before = len(attempts)
            assert send(b"\0\0" + question("ads.example")[2:])[3] & 15 == 3
            assert len(attempts) == before
        try:
            send(request, "wrong.test")
        except ssl.SSLCertVerificationError as exc:
            assert exc.verify_code == 62, exc
        else:
            assert protocol == "doq", "client accepted mismatched name"
        print(f"PASS: {protocol} verified client TLS, local A/AAAA, REFUSED, both routes, wrong-name rejection")
