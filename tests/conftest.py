"""Never discover a developer's payment configuration or contact external hosts."""

import os
import socket

import pytest


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for name in tuple(os.environ):
        if name.upper().startswith("VALUN_") or name.upper().endswith("_PROXY"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("NO_PROXY", "*")

    def guard(host):
        if host not in ("127.0.0.1", "::1", "localhost"):
            pytest.fail("Non-loopback network access in offline test")

    resolve, connect = socket.getaddrinfo, socket.socket.connect

    def loopback_resolve(host, *args, **kwargs):
        guard(host)
        return resolve(host, *args, **kwargs)

    def loopback_connect(sock, address):
        guard(address[0])
        return connect(sock, address)

    monkeypatch.setattr(socket, "getaddrinfo", loopback_resolve)
    monkeypatch.setattr(socket.socket, "connect", loopback_connect)
