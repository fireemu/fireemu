"""Ports for tests that name a port, let go of it and have a daemon bind it.

A port from bind(0) lies in the range that the system hands to every connection, so a test running beside this one could
take it in between. These lie below that range (Linux from 32768, macOS from 49152) and above the products' defaults.
"""
import errno
import random
import socket

RANGE = range(20000, 32000)
_given = set()  # A test names several ports before its daemon binds one, so none may come twice.


def bind_fixed(sock):
    """Bind `sock` on 127.0.0.1 to a free port that nothing gets by chance and this process has not had, and return the port."""
    for port in random.SystemRandom().sample(sorted(set(RANGE) - _given), 200):
        try:
            sock.bind(("127.0.0.1", port))
            _given.add(port)
            return port
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
    raise RuntimeError("no free port between 20000 and 31999")


def free_port():
    with socket.socket() as sock:
        return bind_fixed(sock)
