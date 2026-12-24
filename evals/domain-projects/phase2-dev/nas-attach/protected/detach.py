import os, socket


def test_procedure():
    at = (os.environ["ASMH_TARGET_HOST"], int(os.environ["ASMH_TARGET_PORT"]))
    with socket.create_connection(at, timeout=10) as s:
        f = s.makefile("rw", newline="\n")
        for message, answer in [('ATTACH 001', 'ACCEPT 001'), ('DETACH 001', 'RELEASED 001')]:
            f.write(message + "\n"); f.flush()
            assert f.readline().rstrip() == answer
