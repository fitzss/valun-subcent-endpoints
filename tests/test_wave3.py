"""Boundary tests use the installed Python library and the real Node modules."""

import hashlib
import io
import json
import subprocess
import threading
import tomllib
import unittest
from pathlib import Path
from xml.etree import ElementTree

from scripts.anti_custody_lint import scan
from server import ENDPOINT_PRICES
from server._valun_loader import (KeyPair, blake2b256, encode_proof_fragment,
                                  schnorr_sign, schnorr_verify_ct)
from server.app import SubcentServerApp
from server.clearing_strip import render_clearing_strip_html, render_clearing_strip_svg
from server.jcs_strict import compute_action_ref, compute_schema_sha256
from server.ledger import ClearingLedger, verify_voucher
from server.protocol import parse_inbound_payment
from server.receipts import build_telemetry_receipt
from server.tools import TOOLS_BY_NAME
from starter.python import TabClient, with_valun_tab, verify_proof_offline
from test_wave2 import request, rpc

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = {"type": "object", "required": ["words"], "properties": {"words": {"type": "integer"}}}


def node(source, data):
    result = subprocess.run(["node", "--input-type=module", "-e", source], cwd=ROOT, check=True,
                            text=True, encoding="utf-8", input=json.dumps(data), capture_output=True, timeout=30)
    return json.loads(result.stdout)


class Wave3(unittest.TestCase):
    def starter(self, **kw):
        paid = with_valun_tab(lambda x: {"words": len(x["text"].split())}, price_micro=2000,
                              schema=SCHEMA, **kw)
        self.addCleanup(paid.close)
        return paid

    def test_cross_runtime(self):
        paid = self.starter()
        client = TabClient()
        v = client.sign_call(amount_micro=2000, seq=1, schema_sha256=paid.schema_sha256)
        call = paid({"text": "two words"}, voucher=v)
        settlement = paid.settle_tab(client.tab_id)
        with ClearingLedger(":memory:") as ledger:
            telemetry = build_telemetry_receipt(ledger.get_stats(), ledger.server_kp)
        kp = KeyPair.from_seed(b"demo")
        msg = b"abc"
        sig = schnorr_sign(msg, kp.secret_bytes, kp.pubkey, aux_rand=bytes(32))
        args = {"\ue000": [False, None], "\U0001f680": "é", "1": 1, "10": 2, "2": 3}
        sizes = [0, 1, 127, 128, 129, 256, 1025]
        data = node(r"""
          import * as c from './starter/node/crypto_core.mjs'
          import {createTabClient,withValunTab} from './starter/node/valun_tab.mjs'
          import {createWorkerHandler} from './deploy/cloudflare/worker.mjs'
          let text = ''
          for await (const chunk of process.stdin) text += chunk
          const input = JSON.parse(text), kp = c.generateKeyPair(Buffer.from('demo')), m = Buffer.from('abc')
          const paid = withValunTab(x=>({words:2}),{schema:input.schema,priceMicro:2000})
          const fields = {amountMicro:2000,schemaSha256:paid.schemaSha256,seq:1}
          const client = createTabClient(), v = client.signCall(fields)
          const call = await paid({text:'two words'},input.v)
          const settled = paid.settleTab(input.v.tab_id)
          const headers = ['valun_tab','mpp','x402'].map(rail=>{
            const cl = createTabClient({rail}), voucher = cl.signCall(fields)
            return rail === 'mpp' ? cl.buildMppHeaders(voucher) : rail === 'x402' ? cl.buildX402Headers(voucher) : cl.buildTabHeaders(voucher)
          })
          const edge = await createWorkerHandler()(new Request('https://example.org/.well-known/x402'))
          console.log(JSON.stringify({v,headers,fragments:[call.verify_url,settled.verify_url],
            edge:(await edge.json()).resources,
            proofs:input.proofs.map(f=>{
              const proof = c.verifyReceiptOffline(f)
              if (c.encodeProofFragment(proof.bundle) !== f.split('#proof=')[1]) throw Error('proof changed')
              return proof.bundle
            }),
            hashes:input.sizes.map(n=>c.blake2b256(Buffer.alloc(n,42)).toString('hex')),
            schema:c.computeSchemaSha256(input.args),
            ref:c.computeActionRef('x',input.args,{nowSec:159}),
            refKey:c.computeActionRef('x',input.args,{idempotencyKey:'A'}),
            pub:kp.pubkeyHex, sig:c.schnorrSign(m,kp.secretBytes,kp.pubkeyBytes,Buffer.alloc(32)).toString('hex'),
            verified:c.schnorrVerify(Buffer.from(input.sig,'hex'),m,kp.pubkeyBytes),
            fragment:c.encodeProofFragment({a:1,b:[true,null]})}))
        """, dict(schema=SCHEMA, v=v, args=args, sizes=sizes, sig=sig.hex(),
                  proofs=[call["verify_url"], settlement["verify_url"], telemetry["verify_url"]]))
        self.assertEqual(data["hashes"], [blake2b256(b"*" * n).hex() for n in sizes])
        self.assertEqual(data["schema"], compute_schema_sha256(args))
        self.assertEqual(data["ref"], compute_action_ref("x", args, now_sec=159))
        self.assertEqual(data["refKey"], compute_action_ref("x", args, now_sec=0, idempotency_key="A"))
        self.assertEqual(data["pub"], kp.pubkey.hex())
        self.assertEqual(data["sig"], sig.hex())
        self.assertTrue(data["verified"] and schnorr_verify_ct(bytes.fromhex(data["sig"]), msg, kp.pubkey))
        self.assertEqual(data["fragment"], encode_proof_fragment({"a": 1, "b": [True, None]}))
        self.assertEqual(data["proofs"], [call["receipt"]["bundle"], settlement["receipt"]["bundle"], telemetry["bundle"]])
        for pair in (data["fragments"], [call["verify_url"], settlement["verify_url"]]):
            proof, batch = [verify_proof_offline(url) for url in pair]
            self.assertEqual(batch["payload"]["total_micro"], 2000)
            line = hashlib.sha256(proof["proof_fragment"].encode("ascii")).digest()
            commitment = hashlib.sha256(b"valun-subcent/calls/1\0" + line).hexdigest()
            self.assertEqual(batch["payload"]["calls_sha256"], commitment)
        for voucher in [data["v"], *(parse_inbound_payment(h)["voucher"] for h in data["headers"])]:
            verify_voucher(voucher, expected_endpoint=paid.endpoint, expected_tool_name=paid.tool_name,
                           expected_amount_micro=2000, expected_schema_sha256=paid.schema_sha256)
        self.assertEqual({x["name"]: x["schema_sha256"] for x in data["edge"]},
                         {name: spec.schema_sha256 for name, spec in TOOLS_BY_NAME.items()})

    def test_starter_http(self):
        paid = self.starter(endpoint="/v1/wordcount", tool_name="count")
        server = paid.create_server(port=0)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.assertEqual(request(server, "/mcp", rpc("tools/list"))[2]["result"]["tools"][0]["name"], "count")
        status, h, _ = request(server, paid.endpoint, {})
        self.assertEqual(status, 402)
        self.assertNotIn("WWW-Authenticate", h)
        self.assertIn("PAYMENT-REQUIRED", h)
        status, h, _ = request(server, paid.endpoint, {}, {"X-Payment-Protocol": "mpp"})
        self.assertEqual(status, 402)
        self.assertIn("WWW-Authenticate", h)
        self.assertNotIn("PAYMENT-REQUIRED", h)
        for rail in ("x402", "mpp", "valun_tab", "mcp"):
            client = TabClient(rail=rail)
            v = client.sign_call(endpoint=paid.endpoint, tool_name="count", amount_micro=2000,
                                 seq=1, schema_sha256=paid.schema_sha256)
            headers = (client.build_x402_headers(v) if rail == "x402" else
                       client.build_mpp_headers(v) if rail == "mpp" else client.build_tab_headers(v))
            args = {"text": "a b"}
            path = paid.endpoint
            if rail == "mcp":
                path, args = "/mcp", rpc("tools/call", name="count", arguments=args)
            status, h, result = request(server, path, args, headers)
            self.assertEqual(status, 200)
            self.assertEqual(verify_proof_offline(h["X-Valun-Proof"])["payload"]["protocol"], rail)
            self.assertEqual(request(server, path, args, headers)[0], 409)
            receipt = request(server, "/v1/tabs/settle", {"tab_id": client.tab_id})[2]
            self.assertEqual(verify_proof_offline(receipt["verify_url"])["payload"]["total_micro"], 2000)
        self.assertEqual(paid.get_stats()["calls_by_endpoint"], {paid.endpoint: 4})
        self.assertEqual(request(server, "/receipt/latest")[2]["kind"], "settlement")
        for path in ("/", "/strip", "/stats?format=html", "/stats"):
            status, h, page = request(server, path, headers={"Accept": "text/html"} if path == "/stats" else {})
            self.assertEqual(status, 200)
            self.assertIn("$0.008000", page)
            self.assertIn(paid.get_latest_receipt()["bundle"]["evidence_hash"], page)
            self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        self.assertEqual(request(server, "/stats?format=html&proof=x")[0], 400)

    def test_worker_to_live_origin(self):
        from server.app import create_http_server
        ledger = ClearingLedger(":memory:")
        self.addCleanup(ledger.close)
        server = create_http_server(SubcentServerApp(ledger), port=0)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        data = node(r"""
          import {createWorkerHandler} from './deploy/cloudflare/worker.mjs'
          import {createTabClient, verifyProofOffline} from './starter/node/valun_tab.mjs'
          let raw = ''
          for await (const chunk of process.stdin) raw += chunk
          const {port,pub} = JSON.parse(raw)
          const proxy = createWorkerHandler({fetch:async request=>{
            const path = new URL(request.url).pathname
            return fetch('http://127.0.0.1:'+port+path,{method:request.method,headers:request.headers,
              body:request.body ? await request.arrayBuffer() : undefined})
          }})
          const post = (path,obj,headers)=>proxy(new Request('https://edge.example'+path,{
            method:'POST',body:JSON.stringify(obj),headers}),{ORIGIN_URL:'https://origin.example'})
          const endpoint = '/v1/audit-diff', toolName = 'audit_diff', args = {diff:'+print(1)'}
          const unpaid = await post(endpoint,args)
          const quote = JSON.parse(atob(unpaid.headers.get('payment-required'))).accepts[0]
          const results = []
          for (const rail of ['x402','mpp','valun_tab','mcp']) {
            const client = createTabClient({rail})
            const v = client.signCall({endpoint,toolName,amountMicro:Number(quote.amount),seq:1,
              schemaSha256:quote.extra.schemaSha256})
            const headers = rail === 'x402' ? client.buildX402Headers(v,quote.extra) :
              rail === 'mpp' ? client.buildMppHeaders(v) : client.buildTabHeaders(v)
            const response = rail === 'mcp' ? await post('/mcp',{id:7,jsonrpc:'2.0',method:'tools/call',
              params:{name:toolName,arguments:args}},headers) : await post(endpoint,args,headers)
            const batch = await post('/v1/tabs/settle',{tab_id:client.tabId})
            for (const r of [response,batch]) {
              const checked = verifyProofOffline(r.headers.get('x-valun-verify-url'),{expectedServerPubkeyHex:pub})
              if (r.headers.get('x-valun-proof') !== checked.proof_fragment) throw Error('header mismatch')
              results.push(checked.payload.protocol ?? checked.payload.total_micro)
              await r.arrayBuffer()
            }
          }
          console.log(JSON.stringify(results))
        """, {"port": server.server_port, "pub": ledger.server_pubkey_hex})
        self.assertEqual(data, ["x402", 8000, "mpp", 8000, "valun_tab", 8000, "mcp", 8000])

    def test_strip_and_wsgi(self):
        paid = self.starter()
        reply = paid({"PATH_INFO":"/stats", "REQUEST_METHOD":"GET", "wsgi.input":io.BytesIO()},
                     lambda status, h: self.assertEqual(status, "200 OK"))
        self.assertEqual(json.loads(reply[0])["custody_held_micro"], 0)
        malicious = {"kind": "<script>", "proof_fragment": "<script>", "verify_url": "javascript:alert(1)",
                     "bundle": {"evidence_hash": "<script>"}}
        html = render_clearing_strip_html(paid.get_stats(), malicious)
        self.assertNotIn("<script>", html)
        self.assertNotIn("javascript:", html)
        self.assertIn("&lt;script&gt;", html)
        ElementTree.fromstring(render_clearing_strip_svg(paid.get_stats(), malicious))
        with ClearingLedger(":memory:") as ledger:
            html = SubcentServerApp(ledger).get("/")[1]
            for spec in TOOLS_BY_NAME.values():
                self.assertIn(spec.schema_sha256[:16], html)
                self.assertIn(f"$0.00{spec.price_micro_usd // 1000}", html)

    def test_prices_and_caps(self):
        for endpoint in ENDPOINT_PRICES:
            with self.assertRaisesRegex(ValueError, "E_INVALID_INPUT"):
                ClearingLedger(":memory:", endpoint_prices={endpoint: 2000})
        with ClearingLedger(":memory:") as ledger:
            with self.assertRaisesRegex(ValueError, "E_INVALID_INPUT"):
                ledger.preflight_tab_call({}, endpoint="/v1/custom", tool_name="custom_tool", schema={}, args={})
        paid = self.starter(tab_cap_micro=2000)
        client = TabClient(tab_cap_micro=2000)
        def call(seq, text):
            v = client.sign_call(amount_micro=2000, seq=seq, schema_sha256=paid.schema_sha256)
            return paid({"text": text}, voucher=v, idempotency_key=text)
        self.assertEqual(call(1, "a")["data"], {"words": 1})
        for seq, arg, code in [(1,"b","E_SEQ_REPLAY"), (2,"a","E_RETRY_LOOP_DETECTED"), (2,"b","E_TAB_CAP_EXCEEDED")]:
            with self.assertRaisesRegex(ValueError, code):
                call(seq,arg)
        self.assertEqual(paid.get_stats()["gross_micro_calls"], 1)

    def test_manifests(self):
        fly = tomllib.loads((ROOT / "fly.toml").read_text())
        self.assertEqual(fly["http_service"]["checks"][0]["path"], "/healthz")
        folder = ROOT / "deploy/cloudflare"
        self.assertTrue((folder / tomllib.loads((folder / "wrangler.toml").read_text())["main"]).exists())

    def test_linter_rejects_policy_violations(self):
        for name, content in [
            ("pyproject.toml", "[project]\ndependencies = []"),
            ("package.json", '{"optionalDependencies":{"other":"1"}}'),
            ("server/example.py", "import " + "flask"),
            ("starter/example.mjs", "import lib from " + "'axios'"),
            ("README.md", "pooled" + "_customer_funds"),
            ("tests/example.py", "# synthetic fixture " + "sk_live_" + "X" * 24),
            ("deploy/sample", "VALUN_CUSTODY_MICRO=" + "10"),
        ]:
            self.assertTrue(list(scan(ROOT / name, content)), name)
