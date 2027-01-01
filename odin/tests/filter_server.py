"""The internet, as far as tests/filter_linux.sh needs one: a name server, a web server with and without TLS, and one that
sends back whatever it gets over UDP. Writes down what reaches it. Runs in a network namespace of its own."""

import http.server
import os
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time

FOLDER, V4, V6, NAMES = sys.argv[1], sys.argv[2].split(","), sys.argv[3], sys.argv[4]
BIG = 1 << 31  # bytes of /big
ZEROS = os.path.join(FOLDER, "zeros")
log_lock = threading.Lock()


def log(*words):
    with log_lock:
        with open(os.path.join(FOLDER, "server.log"), "a") as f:
            print(*words, file=f)


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        log("request", self.headers.get("Host"), self.path)
        if self.path == "/big":
            self.send_response(200)
            self.send_header("Content-Length", str(BIG))
            self.end_headers()
            with open(ZEROS, "rb") as f:
                self.wfile.flush()
                self.connection.sendfile(f) if not isinstance(self.connection, ssl.SSLSocket) else None
            return
        if self.path == "/slow":
            self.send_response(200)
            self.send_header("Content-Length", str(1 << 30))
            self.end_headers()
            stop = threading.Event()
            for _ in range(600):
                self.wfile.write(b"x" * 1000)
                stop.wait(0.05)
            return
        body = b"hello from " + (self.headers.get("Host") or "").encode() + b"\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    request_queue_size = 512

    def handle_error(self, *_):
        pass


class Server6(Server):
    address_family = socket.AF_INET6


def names():
    """One address for each name: six… has IPv6 only, second… the second address, many3… the third after that when there are
    as many, everything else the first."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((NAMES, 53))
    while True:
        question, who = s.recvfrom(2000)
        at, labels = 12, []
        while question[at]:
            labels.append(question[at + 1 : at + 1 + question[at]].decode())
            at += 1 + question[at]
        name, kind, end = ".".join(labels), struct.unpack(">H", question[at + 1 : at + 3])[0], at + 5
        if name.startswith("six"):
            data = socket.inet_pton(socket.AF_INET6, V6) if kind == 28 else None
        else:
            which = 1 if name.startswith("second") else 2 + int(name[4]) if name[:4] == "many" and len(V4) >= 12 else 0
            data = socket.inet_aton(V4[which]) if kind == 1 else None
        head = question[:2] + b"\x81\x80\0\1" + (b"\0\1" if data else b"\0\0") + b"\0\0\0\0"
        answer = b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(data)) + data if data else b""
        time.sleep(0.005)  # as far away as a name server is at best: with none, the socket is gone before anybody can look
        s.sendto(head + question[12:end] + answer, who)


def echo(family, address):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((address, 443))
    while True:
        data, who = s.recvfrom(4000)
        log("datagram", len(data), data[:40])
        s.sendto(data, who)


with open(ZEROS, "wb") as f:
    f.truncate(BIG)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(os.path.join(FOLDER, "server.pem"), os.path.join(FOLDER, "server.key"))
tls.sni_callback = lambda _, name, __: log("greeting", name)
servers = [Server((a, 80), Web) for a in V4] + [Server6((V6, 80), Web)]
for s in [Server((a, 443), Web) for a in V4] + [Server6((V6, 443), Web)]:
    # The handshake belongs to the connection's own thread. A connection that is cut must not hold up the next one.
    s.socket = tls.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    servers.append(s)
for s in servers:
    threading.Thread(target=s.serve_forever, daemon=True).start()
threading.Thread(target=names, daemon=True).start()
threading.Thread(target=echo, args=(socket.AF_INET, NAMES), daemon=True).start()
threading.Thread(target=echo, args=(socket.AF_INET6, V6), daemon=True).start()
log("ready")
threading.Event().wait()
