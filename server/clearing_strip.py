"""Script-free public snapshot. Only signed public fields enter the proof panel."""

from html import escape

from .protocol import MCP_PROTOCOL_VERSION
from .receipts import VERIFY_BASE
from .tools import TOOLS_BY_NAME

_STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#040509;color:#F4F7FC;font:16px/1.55 system-ui,sans-serif}
main{max-width:1192px;margin:auto;padding:clamp(16px,4vw,52px) 18px 64px}
body:before{content:"";position:fixed;inset:0;z-index:-1;
background:radial-gradient(ellipse at 75% 0%,#7B61FF20,transparent 55%),
radial-gradient(ellipse at 0% 47%,#2EE6D610,transparent 48%)}
header,nav,.row{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
header{padding:12px 0 30px}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(2rem,5vw,3.9rem);line-height:1.07;letter-spacing:-.05em;margin:14px 0 24px}
h2{font-size:1.25rem;letter-spacing:-.02em}
h3{font-size:1rem;font-weight:500}
small,p,nav,dt{color:#C4CEE3}
small,code,dd,b,nav,pre{font-family:ui-monospace,Consolas,monospace}
nav{font-size:.82rem;justify-content:flex-start}
b,a{color:#2EE6D6}
a{text-underline-offset:4px}
a:hover{color:#FF914D}
small{letter-spacing:.13em;text-transform:uppercase;font-size:.74rem}
section{margin-top:30px}
.slab{position:relative;isolation:isolate;min-width:0;border-radius:18px;padding:24px;
background:rgba(10, 12, 18, 0.74);backdrop-filter:blur(18px) saturate(145%)}
.slab:before{content:"";position:absolute;inset:0;padding:1px;border-radius:inherit;pointer-events:none;
background:linear-gradient(117deg,#2EE6D6,#7B61FF 37%,#FF4D9D 76%,#FF914D);
mask:linear-gradient(black 0 0) content-box,linear-gradient(black 0 0);mask-composite:exclude}
dl,.cards,.code{display:grid;gap:14px;margin:16px 0 0}
dl{grid-template-columns:repeat(4,1fr);gap:1px;background:#c4cee326}
dl div{min-width:0;background:#0a0c12;padding:18px}
dt{font-size:.83rem;min-height:3em}
dd{margin:0;font-size:clamp(1.15rem,2.2vw,1.7rem);font-weight:600;letter-spacing:-.04em}
dd,code,h3,pre{overflow-wrap:anywhere}
.cards{grid-template-columns:repeat(3,minmax(0,1fr))}
article strong{display:block;font-size:2.25rem;letter-spacing:-.04em;margin:12px 0}
article p{font-size:.83rem;margin-top:16px}
article:nth-child(2) b{color:#FF4D9D}article:nth-child(3) b{color:#FF914D}
.proof{margin:18px 0;padding-left:16px;border-left:2px solid #FFFFFF}
.proof code{display:block;margin:6px 0}
.code{grid-template-columns:1fr 1fr}pre{white-space:pre-wrap;line-height:1.8;font-size:.87rem;margin-bottom:0}
svg{width:min(100%,184px);height:auto}footer{margin-top:22px;color:#C4CEE3;font-size:.85rem}
@media(max-width:900px){.cards,.code{grid-template-columns:100%}dl{grid-template-columns:1fr 1fr}svg{width:130px}}
@media(max-width:480px){dl{grid-template-columns:100%}dt{min-height:0}.slab{padding:17px}}
"""

_PY = """from starter.python import with_valun_tab
schema = {"type":"object","required":["words"]}
def count(data): return {"words":len(data["text"].split())}
paid = with_valun_tab(count, price_micro=2000, schema=schema)
paid.serve()"""
_JS = r"""import { withValunTab } from './starter/node/valun_tab.mjs'
const schema = {type:'object', required:['words']}
const count = ({text}) => ({words:text.split(/\s+/).filter(Boolean).length})
const paid = withValunTab(count, {priceMicro:2000, schema})
paid.listen(8080)"""


def _e(value):
    return escape(str(value), quote=True)


def _usd(micro):
    whole, part = divmod(micro, 1_000_000)
    return _e(f"${whole:,}.{part:06d}")


def _halo():
    return """<defs><linearGradient id="film" x2="1" y2="1">
<stop stop-color="#2EE6D6"/><stop offset=".38" stop-color="#7B61FF"/>
<stop offset=".7" stop-color="#FF4D9D"/><stop offset="1" stop-color="#FF914D"/>
</linearGradient></defs>
<g fill="none" stroke="url(#film)" transform="translate(92 92)">
<circle r="86" opacity=".45"/><circle r="79" stroke-width="5" stroke-dasharray="1 5"/>
<circle r="70" stroke-width="2"/><circle r="62" stroke="#FFFFFF" stroke-width="1.5"/>
<ellipse rx="91" ry="33" transform="rotate(-29)" opacity=".55"/></g>
<text x="92" y="100" fill="#F4F7FC" font-family="monospace" font-size="22" text-anchor="middle">Δ = 0</text>"""


def render_clearing_strip_svg(stats, latest_receipt=None):
    digest = (latest_receipt or {}).get("bundle", {}).get("evidence_hash", "")
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 184" role="img">
<title>Valun · Dichroic Clearing Strip</title><rect width="560" height="184" rx="20" fill="#040509"/>
{_halo()}<g font-family="monospace" fill="#F4F7FC">
<text x="204" y="44" fill="#2EE6D6">VALUN / CLEARING STRIP</text>
<text x="204" y="90" font-size="28">{_usd(stats.get("gross_volume_micro", 0))}</text>
<text x="204" y="120">{_e(stats.get("gross_micro_calls", 0))} calls · $0.00 custody</text>
<text x="204" y="151" fill="#C4CEE3">{_e(str(digest)[:24] or "Awaiting first receipt")}</text></g></svg>"""


def _panel(latest):
    if not latest:
        return "<p>Awaiting the first signed call.</p>"
    proof = str(latest.get("proof_fragment", ""))
    url = latest.get("verify_url")
    link = (f'<a href="{_e(url)}" rel="noreferrer">Open verifier ↗</a>'
            if url == VERIFY_BASE + proof and proof.startswith("v1z.") else "")
    digest = latest.get("bundle", {}).get("evidence_hash", "")
    return f"""<div class="proof"><small>Kind · {_e(latest.get("kind", ""))}</small>
<code>evidence_hash · {_e(digest)}</code><code>#proof={_e(proof[:62])}…</code>{link}</div>"""


def render_clearing_strip_html(
    stats, latest_receipt=None, tools=None, *, network=None, x402_rail=None, l402_enabled=False
):
    metrics = (
        ("Gross Micro-Calls", "gross_micro_calls"), ("Gross Volume", "gross_volume_micro"),
        ("Tabs Batched · N → 1", "batch_compression"), ("Retry Loops Killed", "retry_loops_killed"),
        ("Fees Saved vs. $0.30 Card Floor", "fees_saved_vs_card_30c_micro"),
        ("Fees Saved vs. $0.50 MPP Card Floor", "fees_saved_vs_mpp_50c_micro"),
        ("Replays Blocked", "replays_blocked"), ("SSRF Blocked", "ssrf_blocked"),
    )
    counters = ""
    for label, key in metrics:
        value = stats.get(key, 0)
        display = _usd(value) if key.endswith("_micro") else _e(value)
        counters += f"<div><dt>{_e(label)}</dt><dd>{display}</dd></div>"
    cards = ""
    rail_line = (
        "x402 V2 (Base USDC) · L402 · MCP"
        if x402_rail == "x402-base-mainnet"
        else "x402 V2 · MPP · Valun L1 Tab · MCP"
    )
    for spec in tools if tools is not None else TOOLS_BY_NAME.values():
        price = _usd(spec.price_micro_usd)
        if price.endswith("000"):
            price = price[:-3]
        cards += f"""<article class="slab"><h3><b>POST</b> <code>{_e(spec.path)}</code></h3>
<strong>{price}</strong><small>Per call</small><p><code>schema_sha256<br>{_e(spec.schema_sha256[:20])}…</code></p>
<p>{_e(rail_line)}</p></article>"""
    badge = "BASE MAINNET USDC" if x402_rail == "x402-base-mainnet" else "TESTNET"
    if l402_enabled:
        badge += " + L402"
    footer_note = (
        "Each refresh reads the ledger. Base Mainnet USDC (eip155:8453) and Lightning L402 settle non-custodially with zero balance held."
        if x402_rail == "x402-base-mainnet"
        else "Each refresh reads the ledger. Fee comparisons use fixed per-ticket floors. Settlement records summarize signed testnet calls. No funds move."
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Valun · Dichroic Clearing Strip</title><style>{_STYLE}</style></head>
<body><main><header><div><small><b>VALUN</b> / {_e(badge)}</small><h1>Dichroic Clearing Strip</h1>
<nav><b>$0.00 CUSTODY</b><span>0 API KEYS</span><span>valun-core==1.2.1</span>
<span>MCP {_e(MCP_PROTOCOL_VERSION)}</span></nav></div>
<svg viewBox="0 0 184 184" role="img" aria-label="Equilibrium">{_halo()}</svg></header>
<section class="slab"><div class="row"><h2>Live Public Counter Strip</h2>
<small><a href="/strip">Refresh</a> · USD_MICRO</small></div><dl>{counters}</dl></section>
<section><h2>Priced tools</h2><div class="cards">{cards}</div></section>
<section class="slab"><h2>Latest offline-verifiable #proof=v1z. bundle</h2>{_panel(latest_receipt)}
<div class="row"><p>Zero PII · Zero Customer Secrets · 0 RPC</p>
<nav><a href="/receipt/latest">/receipt/latest</a><a href="/stats">/stats</a></nav></div></section>
<section><h2>Price Anything · 5 lines</h2><div class="code">
<div class="slab"><small>Python</small><pre>{_e(_PY)}</pre></div>
<div class="slab"><small>Node 24</small><pre>{_e(_JS)}</pre></div></div></section>
<footer>{_e(footer_note)}</footer></main></body></html>"""
