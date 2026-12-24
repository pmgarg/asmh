import os, socketserver
def answer(line, known):
    verb, _, imsi = line.partition(" ")
    if verb == "ATTACH":
        known.add(imsi)
        return "ACCEPT " + imsi
    if verb == "DETACH" and imsi in known:
        known.discard(imsi)
        return "RELEASED " + imsi
    return "ERROR unknown subscriber " + imsi
class H(socketserver.StreamRequestHandler):
    def handle(self):
        known = set()                                  # the procedure of ONE connection: nothing is kept after it
        for raw in self.rfile:
            self.wfile.write((answer(raw.decode().strip(), known) + "\n").encode())
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
if __name__ == "__main__":
    S(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
