"""A bound foreign TLS reply must not suppress a valid plaintext product."""

from __future__ import annotations

import json
import socket
import socketserver
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_network_fingerprint_matrix import _http_response
from tests.test_proxy_end_to_end import _running

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("product", ["grafana", "kubeapi", "elastic"])
def test_original_http_alternative_and_positive_identity_survive_tls_foreign_reply(tmp_path, product):
    seen = []

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(0.5)
            try:
                first = self.request.recv(1, socket.MSG_PEEK)
                data = bytearray()
                if first == b"\x16":
                    while len(data) < 5:
                        chunk = self.request.recv(5 - len(data))
                        if not chunk:
                            return
                        data.extend(chunk)
                    self.request.recv(65536)
                    seen.append(("tls", int.from_bytes(data[3:5], "big")))
                    self.request.sendall(
                        b"-ERR unknown command '" + bytes(data[:4]) + b"', with args beginning with: \r\n"
                    )
                else:
                    while b"\r\n\r\n" not in data and len(data) < 65536:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            return
                        data.extend(chunk)
                    parts = bytes(data).split(b"\r\n", 1)[0].split()
                    path = parts[1].decode() if len(parts) > 1 else "/"
                    seen.append(("http", path))
                    self.request.sendall(_http_response(product, path))
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    peer = Server(("127.0.0.1", 0), Handler)
    with _running(peer):
        dest = tmp_path / "scan.json"
        p = subprocess.run(
            [
                sys.executable,
                str(ROOT / "redposture.py"),
                "scan",
                "-t",
                f"https://127.0.0.1:{peer.server_address[1]}",
                "--modules",
                "grafana,kubeapi,elastic",
                "--timeout",
                ".2",
                "--workers",
                "1",
                "--retries",
                "0",
                "--no-color",
                "-f",
                "json",
                "-o",
                str(dest),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert p.returncode == 0, p.stderr
        r = json.loads(dest.read_text())
        found = [x["module"] for x in r["results"] if x["status"] == "identified"]
        assert r["complete"] and r["checks"] == 3 and found == [product], (r, seen)
        assert ("tls", 266) in seen and any(x[0] == "http" for x in seen)
        assert "\x1b" not in p.stdout + p.stderr + dest.read_text()
