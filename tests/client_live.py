"""Real TLS loopback measurements; the restricted SOCKS fixture can reach exactly one local origin."""

import contextlib
import http.server
import json
import os
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

NAME = "client-bench.example.test"
CHUNK = os.urandom(16 * 1024)
SIZE = 4 * 1024 * 1024


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self):
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("Content-Length", "2")
        self.end_headers()

    def do_GET(self):
        if self.path == "/tiny":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if (
            self.path != "/sample.bin"
            or self.headers.get("Range") != f"bytes=0-{SIZE - 1}"
        ):
            self.send_error(400)
            return
        self.send_response(206)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(SIZE))
        self.send_header("Content-Range", f"bytes 0-{SIZE - 1}/{SIZE}")
        self.end_headers()
        for _ in range(SIZE // len(CHUNK)):
            self.wfile.write(CHUNK)
            time.sleep(0.009)

    def log_message(self, format, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            pass


class CrlHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/ci.crl":
            self.send_error(404)
            return
        body = self.server.crl
        self.send_response(200)
        self.send_header("Content-Type", "application/pkix-crl")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class IPv6Origin(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


class LocalProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    origin_port: int
    verified_requests: int


class OneOrigin(socketserver.StreamRequestHandler):
    rbufsize = 0

    def readn(self, n):
        b = bytearray()
        while len(b) < n:
            a = self.rfile.read(n - len(b))
            if not a:
                raise EOFError
            b.extend(a)
        return bytes(b)

    def handle(self):
        try:
            ver, methods = self.readn(2)
            assert ver == 5 and b"\0" in self.readn(methods)
            self.wfile.write(b"\5\0")
            if self.readn(4) != b"\5\1\0\3":
                return
            host = self.readn(self.readn(1)[0]).decode("ascii")
            port = struct.unpack("!H", self.readn(2))[0]
            if host != NAME or port != self.server.origin_port:
                self.wfile.write(b"\5\2\0\1" + b"\0" * 6)
                return
            self.server.verified_requests += 1
            with socket.create_connection(("127.0.0.1", port), timeout=3) as origin:
                self.wfile.write(b"\5\0\0\1" + b"\0" * 6)
                peers = (origin, self.connection)
                while True:
                    ready, _, _ = select.select(peers, [], [], 6)
                    if not ready:
                        return
                    for p in ready:
                        data = p.recv(65536)
                        if not data:
                            return
                        (self.connection if p is origin else origin).sendall(data)
        except (EOFError, OSError):
            return


@contextlib.contextmanager
def running(server):
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        th.join(2)


def main():
    with (
        tempfile.TemporaryDirectory(dir=os.environ.get("VPS_TEST_TMP")) as tmp,
        contextlib.ExitStack() as stack,
    ):
        t = Path(tmp)
        key = t / "key.pem"
        cert = t / "cert.pem"
        ca = t / "ca.pem"
        cakey = t / "cakey.pem"
        csr = t / "csr"
        ext = t / "ext"
        crl = stack.enter_context(
            running(http.server.ThreadingHTTPServer(("127.0.0.1", 0), CrlHandler))
        )
        dp = f"crlDistributionPoints=URI:http://127.0.0.1:{crl.server_port}/ci.crl"

        def ossl(*args):
            subprocess.run(
                ["openssl", *map(str, args)],
                cwd=t,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=15,
            )

        ossl(
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=Private CI CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            dp,
            "-keyout",
            cakey,
            "-out",
            ca,
        )
        (t / "ca.cnf").write_text(
            "[ca]\ndefault_ca=test\n[test]\ndatabase=index.txt\ncertificate=ca.pem\nprivate_key=cakey.pem\ndefault_md=sha256\ndefault_crl_days=1\ncrlnumber=crlnum\ncrl_extensions=crlext\n[crlext]\nauthorityKeyIdentifier=keyid:always\n"
        )
        (t / "index.txt").touch()
        (t / "crlnum").write_text("01\n")
        ossl("ca", "-batch", "-config", "ca.cnf", "-gencrl", "-out", "ci.crl.pem")
        ossl("crl", "-in", "ci.crl.pem", "-outform", "DER", "-out", "ci.crl")
        crl.crl = (t / "ci.crl").read_bytes()
        ossl(
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=" + NAME,
            "-keyout",
            key,
            "-out",
            csr,
        )
        ext.write_text(
            f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nsubjectAltName=DNS:{NAME},DNS:localhost,IP:127.0.0.1,IP:::1\n{dp}\n"
        )
        ossl(
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            ca,
            "-CAkey",
            cakey,
            "-CAcreateserial",
            "-days",
            "2",
            "-sha256",
            "-extfile",
            ext,
            "-out",
            cert,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)

        def origin(srv):
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            return stack.enter_context(running(srv))

        site = origin(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        port = site.server_port
        url = f"https://{NAME}:{port}/"
        pr = LocalProxy(("127.0.0.1", 0), OneOrigin)
        pr.origin_port = port
        pr.verified_requests = 0
        stack.enter_context(running(pr))

        def run(url, *args, code=0):
            p = subprocess.run(
                [
                    sys.executable,
                    "vpsspeedup.py",
                    "client",
                    url,
                    "--samples",
                    "5",
                    "--interval",
                    ".15",
                    "--mib",
                    "4",
                    *args,
                ],
                capture_output=True,
                timeout=35,
            )
            assert p.returncode == code, (
                p.returncode,
                p.stderr.decode(errors="replace"),
                p.stdout.decode(errors="replace"),
            )
            return json.loads(p.stdout)

        pin = ["--resolve-ip", "127.0.0.1"]
        trust = ["--ca", str(ca)]
        for name, flags in [
            ("direct", [*pin, "--family", "4"]),
            ("socks", ["--socks", f"127.0.0.1:{pr.server_address[1]}"]),
        ]:
            r = run(url, *trust, *flags, "--file", "/sample.bin")
            path = next(iter(r["paths"].values()))
            d = path["download"]
            assert (
                path["status"] == "ok"
                and path["idle"]["failed"] == 0
                and d["status"] == "complete"
                and d["bytes"] == SIZE
                and d["end_to_end_mbps"] > 0
            )
            assert (
                path["loaded"]["successful"] >= 3 and path["delta_p95_ms"] is not None
            ), path
            assert (path["idle"]["tcp_connect_ms"] is None) == (name == "socks")
            print(
                "PASS:",
                name,
                "verified bytes:",
                d["bytes"],
                "overlapping probes:",
                path["loaded"]["successful"],
                "Mbit/s:",
                d["end_to_end_mbps"],
            )
        assert pr.verified_requests >= 10
        short = run(url, *trust, *pin, "--file", "/tiny", code=2)["paths"]["auto"]
        assert (
            short["download"]["status"] == "failed"
            and short["download"]["end_to_end_mbps"] is None
        )
        untrusted = run(url, *pin, code=2)["paths"]["auto"]
        assert untrusted["status"] == "unreachable"
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            bad = unused.getsockname()[1]
            dead = run(
                f"https://127.0.0.1:{port}/",
                *trust,
                "--socks",
                f"127.0.0.1:{bad}",
                code=2,
            )["paths"]["auto"]
            assert dead["status"] == "unreachable"
        v6 = origin(IPv6Origin(("::1", port), Origin))
        assert v6.server_port == port
        both = run(f"https://localhost:{port}/", *trust, "--family", "both")
        assert {p["address_family"] for p in both["paths"].values()} == {4, 6}
        print(
            "PASS: both real IP families; short page, untrusted certificate and dead proxy rejected"
        )


if __name__ == "__main__":
    main()
