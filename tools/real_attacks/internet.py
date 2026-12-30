"""An internet for one sandbox, in which every address has the same harmless file.

Runs inside the reference's sandbox (Python 3.8, standard library only), in a
network namespace of its own with no way out of it. Every IPv4 address there
leads back to the sandbox, where this answers names (DNS), HTTP and TFTP. So
the real ``wget`` and ``curl`` can be watched doing what an attacker told them
to, while nothing reaches the attacker's server and nothing of theirs arrives:
whatever is asked for, the answer is :data:`FILE`, a script that does nothing.

    python3 -I internet.py READY PORT…
"""

import http.server
import pathlib
import socket
import socketserver
import sys
import threading

FILE = b"#!/bin/sh\n" + b"# nothing\n" * 200


class Web(http.server.BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = "nginx/1.18.0", "", "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - the name http.server looks for
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(FILE)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(FILE)

    do_HEAD = do_POST = do_GET  # noqa: N815

    def log_message(self, *args):
        pass


class Names(socketserver.BaseRequestHandler):
    def handle(self):
        data, reply = self.request
        end = data.index(b"\0", 12) + 5
        question, kind = data[12:end], data[end - 4:end - 2]
        answer = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc6\x33\x64\x07" if kind == b"\0\x01" else b""
        reply.sendto(data[:2] + b"\x81\x80\0\x01" + (b"\0\x01" if answer else b"\0\0") + b"\0\0\0\0" + question + answer,
                     self.client_address)


class Tftp(socketserver.BaseRequestHandler):
    def handle(self):
        data, _reply = self.request
        if data[:2] != b"\0\x01":
            return
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
            line.settimeout(1)
            for number in range(len(FILE) // 512 + 1):
                line.sendto(b"\0\x03" + (number + 1).to_bytes(2, "big") + FILE[number * 512:(number + 1) * 512], self.client_address)
                line.recv(64)


class _Threaded(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def main():
    ready, *ports = sys.argv[1:]
    servers = [_Threaded(("0.0.0.0", int(port)), Web) for port in {"80", *ports}]
    servers += [socketserver.ThreadingUDPServer(("0.0.0.0", port), handler) for port, handler in ((53, Names), (69, Tftp))]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    pathlib.Path(ready).touch()
    threading.Event().wait()


if __name__ == "__main__":
    main()
