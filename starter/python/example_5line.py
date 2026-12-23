import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from starter.python import TabClient, verify_proof_offline, with_valun_tab

schema = {"type": "object", "required": ["words"], "properties": {"words": {"type": "integer"}}}
def count(data):
    return {"words": len(data["text"].split())}
paid = with_valun_tab(count, price_micro=2000, schema=schema)
if __name__ == "__main__" and "--demo" not in sys.argv:
    paid.serve()

if __name__ == "__main__" and "--demo" in sys.argv:
    client = TabClient()
    voucher = client.sign_call(amount_micro=2000, schema_sha256=paid.schema_sha256, seq=1)
    result = paid({"text": "Price anything"}, voucher=voucher)
    for record in (result, paid.settle_tab(client.tab_id)):
        proof = verify_proof_offline(record["verify_url"], expected_server_pubkey_hex=paid.server_pubkey_hex)
        print(proof["schema"], "#proof=" + proof["proof_fragment"][:24] + "...", result["data"])
    paid.close()
