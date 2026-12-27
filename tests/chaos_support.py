"""Loopback-only HTTP bursts. Synchronize at the handler, after TCP accept."""

import http.client
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import patch

from server.app import create_http_server

CLIENTS = 64


@contextmanager
def serving(app):
    with create_http_server(app, host="127.0.0.1", port=0) as server:
        # Isolate application concurrency from the platform's listen backlog.
        server.socket.listen(2 * CLIENTS)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def request(server, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=45)
    try:
        wire = None if body is None else json.dumps(body).encode()
        connection.request("GET" if body is None else "POST", path, wire, headers or {})
        response = connection.getresponse()
        assert response.headers["X-Valun-Custody-Micro"] == "0"
        return response.status, response.headers, json.loads(response.read())
    finally:
        connection.close()


def burst(server, request_fn):
    """Run one request per client and require all handlers to overlap."""
    barrier = threading.Barrier(CLIENTS, timeout=25)

    def gated(handler):
        def run(*args, **kwargs):
            barrier.wait()
            return handler(*args, **kwargs)
        return run

    app = server.app
    with patch.object(app, "get", gated(app.get)), patch.object(app, "post", gated(app.post)):
        with ThreadPoolExecutor(max_workers=CLIENTS) as pool:
            results = list(pool.map(request_fn, range(CLIENTS)))
    assert not barrier.broken
    return results
