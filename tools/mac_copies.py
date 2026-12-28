#!/usr/bin/env python3
"""On the Mac: takes the recovery copy and the sealed backup from the paid computer over the home network and gives them back for the try-out.

    caffeinate -i python3 tools/mac_copies.py        (Ctrl-C ends it)

Python's standard library only. It listens only while it runs, on this Mac's address in the home network, and answers only under the
random word it prints. It takes and gives the four names below and nothing else. A copy of the keys or a backup that is there is never replaced.
Both files are sealed before they leave the paid computer; the digests that both computers show say that they arrived as they were."""
import hashlib
import os
import re
import secrets
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

FOLDER = Path.home() / "asmh-recovery"
PORT = 8765
SEALED = re.compile(r"asmh-recovery\.json|asmh-away-backup-\d{8}T\d{6}Z\.bin")
STATEMENT = re.compile(r"key-recovery(\.signed)?\.json")
WORD = secrets.token_hex(4)
PIECE = 1 << 20


def address():
    """This computer's address in the network that leads out. Nothing is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]


class Copies(BaseHTTPRequestHandler):
    timeout = 60

    def name(self):
        _, word, name = (self.path.split("/", 2) + ["", ""])[:3]
        if not secrets.compare_digest(word.encode(), WORD.encode()) or not (SEALED.fullmatch(name) or STATEMENT.fullmatch(name)):
            self.say(404, "no such file")
            return None
        return name

    def say(self, code, text):
        body = (text + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_PUT(self):
        name = self.name()
        if name is None:
            return
        size = self.headers.get("Content-Length", "")
        if not size.isdigit():
            return self.say(411, "the size is missing")
        to, tmp, left, seen = FOLDER / name, FOLDER / ("." + name + ".part"), int(size), hashlib.sha256()
        if SEALED.fullmatch(name) and to.exists():
            return self.say(409, f"{name} is on the Mac already: nothing was replaced")
        try:
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                while left:
                    piece = self.rfile.read(min(left, PIECE))
                    if not piece:
                        raise OSError("the connection ended early")
                    f.write(piece)
                    left -= len(piece)
                f.flush()
                os.fsync(f.fileno())
            with open(tmp, "rb") as f:                              # what lies on the Mac now, not what came
                for piece in iter(lambda: f.read(PIECE), b""):
                    seen.update(piece)
            os.replace(tmp, to)
        except OSError as e:
            tmp.unlink() if tmp.exists() else None
            print(f"NOT RECEIVED {name}: {e}", flush=True)
            return self.say(500, f"not received: {e}")
        print(f"RECEIVED  {seen.hexdigest()}  {name}", flush=True)
        self.say(200, f"{seen.hexdigest()}  {name}")

    def do_GET(self):
        name = self.name()
        if name is None:
            return
        try:
            f = open(FOLDER / name, "rb")
        except OSError:
            return self.say(404, f"{name} is not on the Mac")
        with f:
            self.send_response(200)
            self.send_header("Content-Length", str(os.fstat(f.fileno()).st_size))
            self.end_headers()
            for piece in iter(lambda: f.read(PIECE), b""):
                self.wfile.write(piece)
        self.close_connection = True
        print(f"GIVEN     {name}", flush=True)

    def log_message(self, *a):
        pass


def main():
    FOLDER.mkdir(mode=0o700, exist_ok=True)
    os.chmod(FOLDER, 0o700)
    here = address()
    with HTTPServer((here, PORT), Copies) as server:
        print(f"Folder: {FOLDER}\nType this on the paid computer:\n\n    MAC=http://{here}:{PORT}/{WORD}\n\nLeave this window open. Ctrl-C ends it.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nended")
    return 0


if __name__ == "__main__":
    sys.exit(main())
