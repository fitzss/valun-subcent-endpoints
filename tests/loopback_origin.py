"""Node fixture. The parent owns the loopback control socket and the server lifetime."""

import json
import socket
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.smoke_e2e import HOOKS
from server._valun_loader import KeyPair, schnorr_sign
from server.app import SubcentServerApp, create_http_server
from server.ledger import ClearingLedger
from server.receipts import verify_receipt_offline


def run(control):
    def reply(value):
        control.sendall(json.dumps(value).encode("ascii") + b"\n")

    vector = KeyPair.from_seed(b"wave4")
    signature = schnorr_sign(b"interop", vector.secret_bytes, vector.pubkey, aux_rand=bytes(32))
    with ClearingLedger(":memory:") as ledger:
        app = SubcentServerApp(ledger, **HOOKS)
        with create_http_server(app, "127.0.0.1", 0) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,))
            thread.start()
            try:
                reply({"port": server.server_port, "pub": ledger.server_pubkey_hex,
                       "vector": {"pub": vector.pubkey.hex(), "sig": signature.hex()}})
                with control.makefile("rb") as commands:
                    for line in commands:
                        command = json.loads(line)
                        proof = verify_receipt_offline(command["url"], expected_server_pubkey_hex=command["pub"])
                        reply({"zero_rpc": proof["zero_rpc"], "bundle": proof["bundle"]})
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30) as channel:
        run(channel)
