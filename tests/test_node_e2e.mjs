import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createServer } from 'node:net'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { deflateRawSync } from 'node:zlib'
import {
  advanceSeenMask, blake2b256, buildReceipt, decodeProofFragment, encodeProofFragment,
  feeMetrics, jcsBytes, L402, strictJsonParse, TELEMETRY, verifyReceiptOffline,
  generateKeyPair, schnorrVerify, schnorrSign, encodePoint, decodePoint, G,
  pointAdd, pointMul, N, P, domainHashJcsSha256, computeSchemaSha256, computeActionRef, sha256
} from '../starter/node/crypto_core.mjs'
import { withValunTab, createTabClient, verifyProofOffline } from '../starter/node/valun_tab.mjs'
import { createWorkerHandler } from '../deploy/cloudflare/worker.mjs'

const schema = {type:'object',properties:{n:{type:'integer',minimum:0}},required:['n'],additionalProperties:false}
const starter = (fn=({n})=>({n}),opts={})=>withValunTab(fn,{schema,priceMicro:2000,...opts})
const sign = (c,paid,seq)=>c.signCall({seq,schemaSha256:paid.schemaSha256,amountMicro:2000})
const failure = code => ({code})
const verify = (paid,r)=>verifyReceiptOffline(r.verify_url,{expectedServerPubkeyHex:paid.serverPubkeyHex})

test('parameterized hash, curve arithmetic and signed scalars',()=>{
  assert.equal(blake2b256(Buffer.from('abc')).toString('hex'),'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319')
  assert.deepEqual(decodePoint(encodePoint(G)),G)
  assert.deepEqual(pointMul(2n),pointAdd(G,G))
  assert.equal(pointMul(N),null)
  assert.equal(pointAdd(G,{x:G.x,y:P-G.y}),null)
  const kp = generateKeyPair(), m = Buffer.from('abc')
  const sig = schnorrSign(m,kp.secretBytes,kp.pubkeyBytes)
  assert(schnorrVerify(sig,m,kp.pubkeyBytes))
  assert(!schnorrVerify(sig,Buffer.from('abd'),kp.pubkeyBytes))
  sig[33] |= 128
  assert(!schnorrVerify(sig,m,kp.pubkeyBytes))
  sig.fill(0,33)
  assert(!schnorrVerify(sig,m,kp.pubkeyBytes))
})

test('strict JSON and bounded proof decoding',()=>{
  for (const bad of ['{"x":1,"\\u0078":1}','1.0','1e2','NaN','Infinity','"\\udfff"','[1,]','[]0',
    '['.repeat(65)+']'.repeat(65),Buffer.from([0xff])]) assert.throws(()=>strictJsonParse(bad))
  for (const v of [NaN,Infinity,1.2,'\ud800',undefined,new Date()]) assert.throws(()=>jcsBytes(v))
  const raw = '{"10":1,"2":2,"__proto__":3,"x":9223372036854775807}'
  assert.equal(jcsBytes(strictJsonParse(raw)).toString(),raw)
  const f = encodeProofFragment({a:1})
  assert.deepEqual(decodeProofFragment('#proof='+f),{a:1})
  assert.deepEqual(decodeProofFragment('https://valun.tech/verify/#proof='+f),{a:1})
  assert.deepEqual(decodeProofFragment(encodeProofFragment({a:1},{compress:false})),{a:1})
  for (const prefix of ['?proof=','https://example.org/?pr%6fof=x#proof=','/?a=1&Proof='])
    assert.throws(()=>verifyReceiptOffline(prefix+f),failure('E_QUERY_LEAK_FORBIDDEN'))
  for (const bad of ['#'+f,'proof='+f,'verify#proof='+f,'/verify/#proof='+f,
    'javascript:void(0)#proof='+f,'http:example.org/verify#proof='+f,'https://valun.tech/verify/#'+f]) {
    assert.throws(()=>decodeProofFragment(bad),failure('E_FRAGMENT_FORMAT'))
    assert.throws(()=>verifyReceiptOffline(bad),failure('E_BUNDLE_FORMAT'))
  }
  assert.throws(()=>decodeProofFragment(f+'='))
  for (const b of [deflateRawSync(Buffer.alloc(131073)),deflateRawSync('{"a":1,"a":2}'),
    Buffer.concat([deflateRawSync('{}'),Buffer.from('x')]),deflateRawSync('{}').subarray(0,-1)])
    assert.throws(()=>decodeProofFragment('v1z.'+b.toString('base64url')))
})

test('64-bit replay boundary, reverse order and idempotent settlement',async()=>{
  assert.deepEqual(advanceSeenMask(64,1n,1),[64,0x8000000000000001n])
  assert.throws(()=>advanceSeenMask(65,1n,1),failure('E_SEQ_TOO_OLD'))
  assert.throws(()=>advanceSeenMask(1,1n,1),failure('E_SEQ_REPLAY'))
  assert.throws(()=>advanceSeenMask(0,0n,0),failure('E_SEQ_OUT_OF_RANGE'))
  const paid = starter(), client = createTabClient()
  for (let n = 32; n; --n) {
    const call = await paid({n},sign(client,paid,n))
    assert.equal(verify(paid,call).payload.seq,n)
    assert.equal(call.receipt.cumulative_micro,2000*(33-n))
  }
  const batch = paid.settleTab(client.tabId)
  assert.equal(verify(paid,batch).payload.batch_compression,'32 -> 1')
  assert.equal(batch.net_settlement_micro,64000)
  assert.deepEqual(paid.settleTab(client.tabId),batch)
  assert.equal(paid.getStats().tabs_settled,1)
  await assert.rejects(paid({n:1},sign(client,paid,33)),failure('E_TAB_CLOSED'))
})

test('no double execution and no spend on failed output or invalid voucher',async()=>{
  let calls = 0
  const paid = starter(async ({n})=>{ calls++; await Promise.resolve(); return {n} })
  const c = createTabClient({tabCapMicro:2000})
  const v = sign(c,paid,1)
  assert.equal((await paid({})).status,402)
  await assert.rejects(paid({n:1},{...v,issued_at:0}),failure('E_VOUCHER_SIGNATURE'))
  await assert.rejects(paid({n:-1},v),failure('E_DELIVERY_SCHEMA_MISMATCH'))
  const results = await Promise.allSettled([paid({n:1},v),paid({n:1},v)])
  assert.equal(results[1].reason.code,'E_SEQ_REPLAY')
  assert.equal(calls,2)
  const v2 = sign(c,paid,2)
  await assert.rejects(paid({n:1},v2),failure('E_RETRY_LOOP_DETECTED'))
  await assert.rejects(paid({n:2},v2),failure('E_TAB_CAP_EXCEEDED'))
  assert.equal(paid.getStats().gross_volume_micro,2000)
  assert.equal(paid.getStats().retry_loops_killed,1)
  assert.equal(paid.getStats().replays_blocked,1)
  assert.throws(()=>starter(undefined,{endpoint:'/v1/extract',toolName:'extract'}))
  assert.throws(()=>starter(undefined,{network:'valun:mainnet'}))
})

test('offline verifier checks issuer, signature and signed arithmetic',async()=>{
  const kp = generateKeyPair(), paid = starter(undefined,{keyPair:kp}), c = createTabClient()
  const call = await paid({n:7},sign(c,paid,1))
  assert.throws(()=>verifyReceiptOffline(call.verify_url,{expectedServerPubkeyHex:generateKeyPair().pubkeyHex}))
  const b = decodeProofFragment(call.proof_fragment)
  const sig = Buffer.from(b.signature_hex,'hex')
  sig[64] ^= 1
  b.signature_hex = sig.toString('hex')
  assert.throws(()=>verifyReceiptOffline(encodeProofFragment(b)))
  const batch = paid.settleTab(c.tabId)
  for (const [receipt,change] of [[call,{total_micro:2001}],[call,{endpoint:'/v1/extract',tool_name:'extract'}],
    [batch,{net_settlement_micro:1}],[batch,{fees_saved_vs_card_30c_micro:1}],[batch,{unexpected:true}]]) {
    const b = decodeProofFragment(receipt.proof_fragment)
    Object.assign(b.payload,change)
    const digest = domainHashJcsSha256(b.schema,b.payload)
    b.evidence_hash = digest.toString('hex')
    b.signature_hex = schnorrSign(digest,kp.secretBytes,kp.pubkeyBytes).toString('hex')
    assert.throws(()=>verifyReceiptOffline(encodeProofFragment(b)),failure('E_BUNDLE_FORMAT'))
  }
})

function telemetryFixture({callsByEndpoint,callsByProtocol,tabsOpen=0,tabsSettled=0,callsBatchedTotal=0}) {
  const epPrices = {'/v1/extract':3000n,'/v1/verify-domain':4000n,'/v1/audit-diff':8000n}
  let n = 0n, vol = 0n
  for (const [k,v] of Object.entries(callsByEndpoint)) { n += BigInt(v); vol += epPrices[k]*BigInt(v) }
  const o = BigInt(tabsOpen), s = BigInt(tabsSettled), b = BigInt(callsBatchedTotal)
  const l402 = Object.hasOwn(callsByProtocol,'l402') ? BigInt(callsByProtocol.l402) : 0n
  const tickets = o + s + l402
  const fees = feeMetrics(n,tickets)
  const toVal = x => x <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(x) : x
  return {
    unit:'USD_MICRO',custody_held_micro:0,leaked_micro:0,
    gross_micro_calls:toVal(n),gross_volume_micro:toVal(vol),
    tabs_open:toVal(o),tabs_settled:toVal(s),calls_batched_total:toVal(b),
    retry_loops_killed:0,replays_blocked:0,ssrf_blocked:0,
    card_30c_floor_micro:fees.gross_card_30c_floor_avoided_micro,
    mpp_50c_floor_micro:fees.gross_mpp_50c_floor_avoided_micro,
    valun_per_call_fee_micro:0,effective_settlement_tickets:toVal(tickets),
    ...fees,calls_by_endpoint:callsByEndpoint,calls_by_protocol:callsByProtocol,
    batch_compression:b+' -> '+s
  }
}

test('F-MED-04: BigInt arithmetic in feeMetrics and checkTelemetry beyond Number.MAX_SAFE_INTEGER',()=>{
  const kp = generateKeyPair(Buffer.from('f-med-04-node-unit'))
  const MAX_INT = (1n << 63n) - 1n
  const MAX_CALLS = 18446744073709

  // Safe vs BigInt threshold in feeMetrics: 18_014_398_509 * 500_000 <= MAX_SAFE_INTEGER < 18_014_398_510 * 500_000.
  const below = feeMetrics(18014398509,0)
  assert.equal(below.gross_mpp_50c_floor_avoided_micro,9007199254500000)
  const atThreshold = feeMetrics(18014398510,0)
  assert.equal(atThreshold.gross_mpp_50c_floor_avoided_micro,9007199255000000n)
  assert.equal(atThreshold.gross_card_30c_floor_avoided_micro,5404319553000000)
  assert.deepEqual(feeMetrics(20000000000,20000),{
    fees_saved_vs_card_30c_micro:5999994000000000,
    fees_saved_vs_mpp_50c_micro:9999990000000000n,
    gross_card_30c_floor_avoided_micro:6000000000000000,
    gross_mpp_50c_floor_avoided_micro:10000000000000000n
  })
  assert.deepEqual(feeMetrics(20000000000n,20000n),feeMetrics(20000000000,20000))
  assert.equal(feeMetrics(5,10).fees_saved_vs_mpp_50c_micro,0)
  for (const [c,t] of [[-1,0],[0,-1],[1.5,0],[NaN,0],[9007199254740992,0],[1n<<63n,0],['10',0],[true,0]])
    assert.throws(()=>feeMetrics(c,t),failure('E_INVALID_INPUT'))

  // Valid 20B-call, 10B-settled/10B-open-tabs, and MAX_INT-ceiling telemetry receipts verify cleanly.
  const payload20b = telemetryFixture({
    callsByEndpoint:{'/v1/extract':20000000000},
    callsByProtocol:{x402:20000000000},
    tabsSettled:20000,callsBatchedTotal:20000000000
  })
  const payload10bTabs = telemetryFixture({
    callsByEndpoint:{'/v1/verify-domain':20000000000},
    callsByProtocol:{valun_tab:20000000000},
    tabsOpen:10000000000,tabsSettled:10000000000,callsBatchedTotal:10000000000
  })
  const payloadMax = telemetryFixture({
    callsByEndpoint:{'/v1/audit-diff':MAX_CALLS},
    callsByProtocol:{x402:MAX_CALLS},
    tabsSettled:18446745,callsBatchedTotal:MAX_CALLS
  })
  for (const payload of [payload20b,payload10bTabs,payloadMax]) {
    const receipt = buildReceipt(TELEMETRY,payload,kp)
    const verified = verifyReceiptOffline(receipt.verify_url,{expectedServerPubkeyHex:kp.pubkeyHex})
    assert.deepEqual(verified.bundle,receipt.bundle)
    assert.equal(verified.payload.custody_held_micro,0)
    assert.equal(verified.payload.leaked_micro,0)
  }

  // +1 tamper above 2^53 (collides under IEEE-754 float) is rejected with E_BUNDLE_FORMAT.
  const tampered = {...payload20b,
    gross_mpp_50c_floor_avoided_micro:10000000000000001n,
    mpp_50c_floor_micro:10000000000000001n}
  const tamperDigest = domainHashJcsSha256(TELEMETRY,tampered)
  const tamperBundle = {schema:TELEMETRY,payload:tampered,evidence_hash:tamperDigest.toString('hex'),
    server_pubkey_hex:kp.pubkeyHex,signature_hex:schnorrSign(tamperDigest,kp.secretBytes,kp.pubkeyBytes).toString('hex')}
  assert.throws(()=>verifyReceiptOffline(encodeProofFragment(tamperBundle)),failure('E_BUNDLE_FORMAT'))

  // Overflow past MAX_INT (2^63 - 1) is rejected with E_BUNDLE_FORMAT.
  const overflow = telemetryFixture({
    callsByEndpoint:{'/v1/extract':MAX_CALLS+1},
    callsByProtocol:{x402:MAX_CALLS+1},
    tabsSettled:18446745,callsBatchedTotal:MAX_CALLS+1
  })
  assert(overflow.gross_mpp_50c_floor_avoided_micro > MAX_INT)
  assert.throws(()=>buildReceipt(TELEMETRY,overflow,kp),failure('E_BUNDLE_FORMAT'))

  // L402 amount_sats boundary: MAX_INT accepted, MAX_INT + 1 rejected.
  const h = sha256(Buffer.from('l402-max-int')).toString('hex')
  const l402Max = {unit:'USD_MICRO',custody_held_micro:0,leaked_micro:0,payment_hash:h,input_sha256:h,
    output_sha256:h,schema_sha256:h,endpoint:'/v1/mega-tool',tool_name:'mega_tool',rail:'l402',protocol:'l402',
    transport:'http',payment_rail:'l402-mock',amount_micro:MAX_INT,amount_sats:MAX_INT,hold_invoice:false,created_at:1750000000}
  const l402Receipt = buildReceipt(L402,l402Max,kp)
  assert.equal(verifyReceiptOffline(l402Receipt.verify_url,{expectedServerPubkeyHex:kp.pubkeyHex}).payload.amount_sats,MAX_INT)
  assert.throws(()=>buildReceipt(L402,{...l402Max,amount_sats:MAX_INT+1n},kp),failure('E_BUNDLE_FORMAT'))
})

test('live Node HTTP, x402, MPP, L1 tab, MCP, settlement and public counters',async t=>{
  const paid = starter(), server = paid.listen(0)
  await new Promise(resolve=>server.once('listening',resolve))
  t.after(()=>server.close())
  const base = 'http://127.0.0.1:'+server.address().port
  const post = (path,body,headers={})=>fetch(base+path,{headers,method:'POST',body:JSON.stringify(body)})
  const rpc = {jsonrpc:'2.0',id:1,method:'tools/list'}
  const list = await post('/mcp',rpc)
  assert.equal(list.headers.get('mcp-protocol-version'),'2026-07-28')
  assert.equal((await list.json()).result.tools[0].annotations.schema_sha256,paid.schemaSha256)
  const challenge = await post(paid.endpoint,{})
  assert.equal(challenge.status,402)
  assert(challenge.headers.has('payment-required') && !challenge.headers.has('www-authenticate'))
  const mpp = await post(paid.endpoint,{}, {'X-Payment-Protocol':'mpp'})
  assert.equal(mpp.status,402)
  assert(!mpp.headers.has('payment-required') && mpp.headers.has('www-authenticate'))
  for (const rail of ['x402','mpp','valun_tab','mcp']) {
    const c = createTabClient({rail}), v = sign(c,paid,1)
    const headers = rail === 'x402' ? c.buildX402Headers(v) : rail === 'mpp' ? c.buildMppHeaders(v) : c.buildTabHeaders(v)
    const mcp = rail === 'mcp', path = mcp ? '/mcp' : paid.endpoint
    const body = mcp ? {...rpc,method:'tools/call',params:{name:paid.toolName,arguments:{n:2}}} : {n:2}
    const response = await post(path,body,headers)
    assert.equal(response.status,200)
    const obj = await response.json()
    assert.equal((mcp ? obj.result.structuredContent : obj).n,2)
    const proof = verifyReceiptOffline(response.headers.get('x-valun-proof'))
    assert.equal(proof.payload.protocol,rail)
    assert(response.headers.has(rail === 'x402' ? 'payment-response' : rail === 'mpp' ? 'payment-receipt' : 'x-valun-receipt'))
    assert.equal((await post(path,body,headers)).status,409)
    verify(paid,await (await post('/v1/tabs/settle',c.signSettle())).json())
  }
  assert.equal((await (await fetch(base+'/stats')).json()).gross_volume_micro,8000)
  assert.equal((await (await fetch(base+'/receipt/latest')).json()).kind,'settlement')
})

test('Worker local discovery, edge preflight, clean proxy and failures',async()=>{
  const calls = [], env = {ORIGIN_URL:'https://origin.example'}
  const worker = createWorkerHandler({fetch:async req=>{
    calls.push(req)
    return new Response('ok',{headers:{'X-Valun-Proof':'v1z.abc','Set-Cookie':'a=b','Content-Type':'text/html'}})
  }})
  async function send(path,body,headers={},extra={}) {
    const req = new Request('https://edge.example'+path,{method:body === undefined ? 'GET' : 'POST',body,headers})
    const r = await worker.fetch(req,{...env,...extra})
    assert.equal(r.headers.get('X-Valun-Custody-Micro'),'0')
    assert.equal(r.headers.get('Content-Security-Policy'),
      "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    assert.equal(r.headers.get('X-Frame-Options'),'DENY')
    return r
  }
  assert.equal((await (await send('/healthz')).json()).edge,true)
  const resources = (await (await send('/.well-known/x402')).json()).resources
  assert.equal(resources.length,3)
  for (const r of resources) {
    for (const [path,body] of [[new URL(r.url).pathname,'{}'],['/mcp',JSON.stringify({id:2,method:'tools/call',params:{name:r.name}})]]) {
      const unpaid = await send(path,body)
      assert.equal(unpaid.status,402)
      const challenge = JSON.parse(atob(unpaid.headers.get('payment-required')))
      assert.equal(challenge.accepts[0].extra.schemaSha256,r.schema_sha256)
      assert.equal(challenge.accepts[0].amount,String(r.price_micro_usd))
      assert(!unpaid.headers.has('www-authenticate') && !unpaid.headers.has('x-mpp-challenge'))
    }
  }
  const path = '/v1/extract'
  const ambiguous = createWorkerHandler({fetch:async()=>new Response(null,{status:402,headers:{
    'PAYMENT-REQUIRED':'invalid','WWW-Authenticate':'Payment','X-MPP-Challenge':'invalid'}})})
  const refused = await ambiguous(new Request('https://edge.example'+path,{method:'POST',body:'{}'}),
    {...env,EDGE_FAST_402:'0'})
  assert.equal(refused.status,502)
  assert.equal((await refused.json()).error_code,'E_HTTP402_INVALID')
  for (const [url,body,h,status,code] of [
    ['/stats?pr%6fof=abc',undefined,{},400,'E_QUERY_LEAK_FORBIDDEN'],
    ['/receipt/latest?proof=abc',undefined,{},400,'E_QUERY_LEAK_FORBIDDEN'],
    [path,'x'.repeat(262145),{},413,'E_PAYLOAD_TOO_LARGE'],
    [path,'{}',{'X-Valun-Schema-Sha256':'0'.repeat(64)},409,'E_SCHEMA_DRIFT'],
    [path,'{}',{'X-Valun-Network':'eip155:01'},403,'E_MAINNET_BLOCKED'],
    [path,'{"network":"mainnet"}',{},403,'E_MAINNET_BLOCKED'],
    [path,'{}',{'Payment-Signature':btoa('{"voucher":{"network":"valun:mainnet"}}')},403,'E_MAINNET_BLOCKED'],
    [path,'{}',{Authorization:'Bearer invalid'},400,'E_HTTP402_INVALID'],
    ['/bad',undefined,{},404,'E_NOT_FOUND']]) {
    const response = await send(url,body,h)
    assert.equal(response.status,status)
    assert.equal((await response.json()).error_code,code)
  }
  assert.equal(calls.length,0)
  for (const route of ['/','/strip','/receipt/latest','/stats','/stats?format=html','/.well-known/mcp.json']) {
    const r = await send(route,undefined,{Cookie:'a=b',Authorization:'Bearer invalid'})
    assert.equal(calls.at(-1).url,env.ORIGIN_URL+route)
    assert(!calls.at(-1).headers.has('cookie') && !calls.at(-1).headers.has('authorization'))
    assert(!r.headers.has('set-cookie'))
    assert.equal(r.headers.get('X-Valun-Proof'),'v1z.abc')
  }
  const paid = starter(), client = createTabClient(), v = sign(client,paid,1)
  for (const headers of [client.buildTabHeaders(v),client.buildMppHeaders(v),client.buildX402Headers(v)]) {
    await send(path,'{"x":1}',headers)
    assert.equal(await calls.at(-1).text(),'{"x":1}')
    for (const [k,value] of Object.entries(headers)) assert.equal(calls.at(-1).headers.get(k),value)
  }
  await send('/mcp','{"method":"tools/list"}')
  assert.equal(calls.at(-1).url,env.ORIGIN_URL+'/mcp')
  await send('/v1/tabs/settle','{}')
  assert.equal(calls.at(-1).url,env.ORIGIN_URL+'/v1/tabs/settle')
  assert.equal((await send(path,'{}',{},{EDGE_FAST_402:'0'})).status,200)
  assert.equal((await send('/',undefined,{},{ORIGIN_URL:'http://origin.example'})).status,502)

  // VALUN_L402_ONLY=1 mainnet mode: truthful network, 404 /.well-known/x402, 400 testnet voucher rails,
  // bypass edge fast-402 so origin mints real BOLT11 L402 challenges, while keeping eip155:1 blocked.
  const mainnetEnv = {VALUN_NETWORK:'valun:l402-mainnet',VALUN_L402_ONLY:'1',EDGE_FAST_402:'1'}
  const mainHealth = await send('/healthz',undefined,{},mainnetEnv)
  assert.equal(mainHealth.status,200)
  assert.equal((await mainHealth.json()).network,'valun:l402-mainnet')
  assert.equal((await send('/healthz',undefined,{},{...mainnetEnv,VALUN_NETWORK:'eip155:1'})).status,403)
  const mainX402 = await send('/.well-known/x402',undefined,{},mainnetEnv)
  assert.equal(mainX402.status,404)
  assert.equal((await mainX402.json()).error_code,'E_NOT_FOUND')
  const beforeBlocked = calls.length
  for (const [badPath,badHeaders] of [
    ['/v1/x402/extract',{}],
    ['/v1/mpp/extract',{}],
    [path,{'X-Valun-Rail':'x402'}],
    [path,{'X-Payment-Protocol':'mpp'}],
    [path,client.buildX402Headers(v)],
    [path,client.buildTabHeaders(v)],
    [path,client.buildMppHeaders(v)]]) {
    const r = await send(badPath,'{}',badHeaders,mainnetEnv)
    assert.equal(r.status,400)
    assert.equal((await r.json()).error_code,'E_HTTP402_INVALID')
  }
  assert.equal(calls.length,beforeBlocked)
  // Unpaid calls bypass edge fast-402 and forward to origin even when EDGE_FAST_402='1'.
  assert.equal((await send(path,'{}',{},mainnetEnv)).status,200)
  assert.equal(calls.at(-1).url,env.ORIGIN_URL+path)
  assert.equal((await send('/mcp',JSON.stringify({id:2,method:'tools/call',params:{name:'extract'}}),{},mainnetEnv)).status,200)
  assert.equal(calls.at(-1).url,env.ORIGIN_URL+'/mcp')
  // Historical tab settlement and L402 Authorization still pass through cleanly.
  assert.equal((await send('/v1/tabs/settle','{}',{},mainnetEnv)).status,200)
  assert.equal(calls.at(-1).url,env.ORIGIN_URL+'/v1/tabs/settle')
  assert.equal((await send(path,'{}',{Authorization:'L402 '+('a'.repeat(24))+':'+('0'.repeat(64))},mainnetEnv)).status,200)
  assert.equal(calls.at(-1).url,env.ORIGIN_URL+path)
})

const pinHeader = 'X-Valun-Schema-Sha256'
const version = '2026-07-28'
const unpack = data => strictJsonParse(Buffer.from(data,'base64url'))
const digest = value => sha256(jcsBytes(value)).toString('hex')
const root = new URL('../',import.meta.url)
const python = fileURLToPath(new URL(process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python',root))

// One private control connection announces the ephemeral HTTP port and carries
// verifier inputs. EOF also shuts down the Windows venv launcher and its child.
async function pythonOrigin(t) {
  const listener = createServer().listen(0,'127.0.0.1')
  await once(listener,'listening')
  const signal = AbortSignal.timeout(10000)
  const connected = once(listener,'connection',{signal})
  const child = spawn(python,['-B','tests/loopback_origin.py',String(listener.address().port)],
    {cwd:root,stdio:'inherit',windowsHide:true})
  const exited = once(child,'exit')
  let channel
  t.after(async()=>{
    if (listener.listening) listener.close()
    channel?.end()
    const [status] = await exited
    assert.equal(status,0,'Python test launcher')
  })
  const stopped = exited.then(([code])=>{ throw Error('Python exited during startup: '+code) })
  const [socket] = await Promise.race([connected,stopped])
  channel = socket
  listener.close()
  const lines = createInterface({input:socket})[Symbol.asyncIterator]()
  async function read() {
    const {done,value} = await lines.next()
    assert(!done,'Python closed the control channel')
    return strictJsonParse(value)
  }
  const {port,pub,vector} = await Promise.race([read(),stopped])
  return {base:'http://127.0.0.1:'+port,pub,vector,async checkProof(result,key) {
    channel.write(JSON.stringify({url:result.verify_url,pub:key})+'\n')
    const proof = await read()
    assert.equal(proof.zero_rpc,true)
    assert.deepEqual(proof.bundle,result.bundle)
  }}
}

function api(base,pub) {
  async function send(path,args,headers={},status=200) {
    const response = await fetch(base+path,{method:args === undefined ? 'GET' : 'POST',
      headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(args),
      signal:AbortSignal.timeout(10000)})
    const h = response.headers, data = await response.json()
    assert.equal(response.status,status,path+' '+JSON.stringify(data.error_code ?? data.error))
    assert.equal(h.get('X-Valun-Custody-Micro'),'0')
    if (path === '/mcp') assert.equal(h.get('MCP-Protocol-Version'),version)
    return {h,data}
  }
  async function stats() {
    const {data} = await send('/stats')
    assert.equal(data.custody_held_micro,0)
    assert.equal(data.leaked_micro,0)
    return data
  }
  async function reject(path,args,headers,status,code) {
    const before = await stats()
    const {h,data} = await send(path,args,headers,status)
    assert(!h.has('X-Valun-Proof'))
    assert.equal(data.error_code,code)
    const after = await stats()
    for (const key of ['gross_micro_calls','gross_volume_micro','tabs_open','latest_proof_fragment'])
      assert.equal(after[key],before[key])
    return data.details
  }
  return {pub,send,stats,reject}
}

function proofFrom(h,pub) {
  const f = h.get('X-Valun-Proof')
  assert.match(f,/^v1z\./)
  assert.equal(h.get('X-Valun-Verify-Url'),'https://valun.tech/verify/#proof='+f)
  const proof = verifyProofOffline('#proof='+f,{expectedServerPubkeyHex:pub})
  assert.equal(proof.zero_rpc,true)
  assert.equal(proof.payload.custody_held_micro,0)
  assert.equal(proof.payload.leaked_micro,0)
  return proof
}

function challengeId(h,rail,amount,pin) {
  assert.equal(h.get(pinHeader),pin)
  assert.equal(h.get('X-Valun-Amount-Micro'),String(amount))
  if (rail === 'mpp') {
    assert(!h.has('PAYMENT-REQUIRED'))
    const fields = unpack(h.get('X-MPP-Challenge'))
    const {id,request} = fields
    assert.deepEqual(fields,{id,realm:'valun-subcent',method:'valun',intent:'session',request})
    assert.match(id,/^[\w-]+$/)
    assert.match(request,/^[\w-]+$/)
    assert.equal(h.get('WWW-Authenticate'),
      'Payment id="'+id+'", realm="valun-subcent", method="valun", intent="session", request="'+request+'"')
    assert.deepEqual(unpack(request),{amount:String(amount),currency:'USD_MICRO',network:'valun:subcent-testnet',intent:'session'})
    return id
  }
  assert(!h.has('WWW-Authenticate') && !h.has('X-MPP-Challenge'))
  const offer = unpack(h.get('PAYMENT-REQUIRED'))
  assert.equal(offer.x402Version,2)
  assert.deepEqual(offer.accepts.map(a=>a.scheme),['valun-netted','exact'])
  for (const a of offer.accepts) {
    assert.equal(a.amount,String(amount))
    assert.equal(a.asset,'USD_MICRO')
    assert.equal(a.extra.schemaSha256,pin)
  }
  return offer.accepts[0].extra.quoteId
}

function verifyCall({h,data},pub,fields,args,protocol) {
  const proof = proofFrom(h,pub), p = proof.payload
  const output = protocol === 'mcp' ? data.result.structuredContent : data
  assert.equal(p.seq,fields.seq)
  assert.equal(p.protocol,protocol)
  assert.equal(p.amount_micro,fields.amountMicro)
  assert.equal(p.schema_sha256,fields.schemaSha256)
  assert.equal(h.get(pinHeader),p.schema_sha256)
  assert.equal(p.input_sha256,digest(args))
  assert.equal(p.output_sha256,digest(output))
  assert.equal(p.total_micro,Number(h.get('X-Valun-Cumulative-Micro')))
  if (protocol === 'mcp') assert.equal(data.result._meta.valun_proof,proof.proof_fragment)
  return proof
}

async function settleBurst(server,client,lines,price) {
  const {data,h} = await server.send('/v1/tabs/settle',client.signSettle())
  const proof = proofFrom(h,server.pub)
  assert.equal(proof.proof_fragment,data.proof_fragment)
  const hashes = [...lines].sort(([a],[b])=>a-b).map(([,f])=>sha256(f))
  const commitment = sha256(Buffer.concat([Buffer.from('valun-subcent/calls/1\0'),...hashes])).toString('hex')
  for (const [k,v] of Object.entries({calls_sha256:commitment,batch_compression:'32 -> 1',calls_count:32,
    settlement_tickets:1,net_settlement_micro:32*price,total_micro:32*price,
    fees_saved_vs_card_30c_micro:31*300000,fees_saved_vs_mpp_50c_micro:31*500000})) {
    assert.equal(data[k],v)
    assert.equal(proof.payload[k],v)
  }
  const changed = decodeProofFragment(proof.proof_fragment)
  const bytes = Buffer.from(changed.signature_hex,'hex')
  bytes[64] ^= 1
  changed.signature_hex = bytes.toString('hex')
  assert.throws(()=>verifyProofOffline(encodeProofFragment(changed)),failure('E_BUNDLE_FORMAT'))
  assert.throws(()=>verifyProofOffline('?proof='+proof.proof_fragment),failure('E_QUERY_LEAK_FORBIDDEN'))
  return proof
}

async function burst(server,terms,input,python) {
  const client = createTabClient(), path = terms.endpoint, lines = new Map()
  const start = await server.stats()
  function headers(seq,pin=terms.schemaSha256) {
    const v = client.signCall({...terms,seq,schemaSha256:pin})
    return {...client.buildTabHeaders(v),'Idempotency-Key':String(seq)}
  }
  let first
  for (let seq=32; seq>0; --seq) {
    const args = input(seq)
    const result = await server.send(path,args,headers(seq))
    const proof = verifyCall(result,server.pub,{...terms,seq},args,'valun_tab')
    assert.equal(proof.payload.total_micro,(33-seq)*terms.amountMicro)
    lines.set(seq,proof.proof_fragment)
    if (seq === 1) first = proof
  }
  for (const seq of [1,16,32]) await server.reject(path,input(seq),headers(seq),409,'E_SEQ_REPLAY')
  const details = await server.reject(path,input(1),{...headers(33),'Idempotency-Key':'1'},409,'E_RETRY_LOOP_DETECTED')
  assert.equal(details.incremental_spend_micro,0)
  assert.equal(details.prior_receipt_fragment,lines.get(1))
  assert.equal(details.prior_seq,1)
  const wrong = '0'.repeat(64)
  await server.reject(path,input(33),{...headers(33),[pinHeader]:wrong},409,'E_SCHEMA_DRIFT')
  await server.reject(path,input(33),headers(33,wrong),409,'E_SCHEMA_DRIFT')
  if (path === '/v1/extract') {
    await server.reject(path,{url:'http://example.org/'},headers(33),403,'E_SSRF_BLOCKED')
    assert.equal((await server.stats()).ssrf_blocked,start.ssrf_blocked+1)
  } else {
    await server.reject(path,{n:-1},headers(33),422,'E_DELIVERY_SCHEMA_MISMATCH')
  }
  const end = await server.stats()
  assert.equal(end.gross_volume_micro-start.gross_volume_micro,32*terms.amountMicro)
  assert.equal(end.gross_micro_calls-start.gross_micro_calls,32)
  assert.equal(end.replays_blocked-start.replays_blocked,3)
  assert.equal(end.retry_loops_killed-start.retry_loops_killed,1)
  const batch = await settleBurst(server,client,lines,terms.amountMicro)
  if (python) {
    await python.checkProof(first,server.pub)
    await python.checkProof(batch,server.pub)
  }
}

test('Node 24 and Python live interoperability', {timeout:60000}, async t=>{
  const origin = await pythonOrigin(t)
  const {base,pub,vector} = origin
  const server = api(base,pub)
  const list = {id:1,jsonrpc:'2.0',method:'tools/list'}
  const {data} = await server.send('/mcp',list,{'MCP-Protocol-Version':version})
  const tools = data.result.tools
  assert.equal(tools.length,3)
  assert.equal((await server.stats()).gross_micro_calls,0)
  function terms(name) {
    const spec = tools.find(s=>s.name === name)
    const schemaSha256 = computeSchemaSha256(spec.outputSchema)
    assert.equal(schemaSha256,spec.annotations.schema_sha256)
    return {endpoint:'/v1/'+name.replaceAll('_','-'),toolName:name,
      amountMicro:spec.annotations.price_micro_usd,schemaSha256}
  }
  const extract = terms('extract')
  const input = n=>({url:'https://example.org/'+n})

  await t.test('deterministic signing vector and fresh JS vouchers for four protocols',async()=>{
    const kp = generateKeyPair(Buffer.from('wave4'))
    assert.equal(kp.pubkeyHex,vector.pub)
    assert.equal(schnorrSign(Buffer.from('interop'),kp.secretBytes,kp.pubkeyBytes,Buffer.alloc(32)).toString('hex'),vector.sig)
    for (const [rail,name,args,price] of [
      ['x402','extract',input(1),3000],
      ['mpp','verify_domain',{domain:'example.org'},4000],
      ['valun_tab','audit_diff',{diff:'+print(42)'},8000],
      ['mcp','extract',input(4),3000]
    ]) {
      const client = createTabClient({rail})
      const fields = {...terms(name),seq:1}
      assert.equal(fields.amountMicro,price)
      const v = client.signCall(fields)
      const mcp = rail === 'mcp'
      const path = mcp ? '/mcp' : fields.endpoint
      const body = mcp ? {...list,id:2,method:'tools/call',params:{name,arguments:args}} : args
      const selection = rail === 'mpp' ? {'X-Payment-Protocol':'mpp'} : {}
      const {h} = await server.send(path,body,selection,402)
      const id = challengeId(h,rail,price,fields.schemaSha256)
      const payment = rail === 'x402' ? client.buildX402Headers(v,id) :
        rail === 'mpp' ? client.buildMppHeaders(v,id) : client.buildTabHeaders(v)
      const result = await server.send(path,body,{...selection,...payment,[pinHeader]:fields.schemaSha256,
        ...(mcp ? {'MCP-Protocol-Version':version} : {})})
      const proof = verifyCall(result,pub,fields,args,rail)
      const receipt = unpack(result.h.get(rail === 'x402' ? 'PAYMENT-RESPONSE' :
        rail === 'mpp' ? 'Payment-Receipt' : 'X-Valun-Receipt'))
      assert.equal(receipt.proof_fragment,proof.proof_fragment)
      if (rail === 'x402') assert.equal(receipt.quoteId,id)
      if (rail === 'mpp') assert.equal(receipt.challenge_id,id)
      if (name === 'audit_diff') {
        const {server_pubkey_hex,audit_signature_hex,...report} = result.data
        assert.equal(server_pubkey_hex,pub)
        const message = blake2b256(Buffer.concat([Buffer.from('valun-subcent-audit-diff/1\0'),jcsBytes(report)]))
        assert(schnorrVerify(Buffer.from(audit_signature_hex,'hex'),message,Buffer.from(pub,'hex')))
      }
    }
    assert.equal((await server.stats()).gross_volume_micro,18000)
  })

  await t.test('Python origin accepts 32..1 and signs a single 96000 micro ticket',async()=>{
    await burst(server,extract,input)
    // Advancing a separate tab keeps the 32-call settlement independent.
    const client = createTabClient()
    const headers = seq=>client.buildTabHeaders(client.signCall({...extract,seq}))
    const accepted = await server.send(extract.endpoint,input(65),headers(65))
    verifyCall(accepted,pub,{...extract,seq:65},input(65),'valun_tab')
    await server.reject(extract.endpoint,input(1),headers(1),409,'E_SEQ_TOO_OLD')
  })

  await t.test('Python validates Node direct, HTTP and MCP receipts and a 64000 micro settlement',async t=>{
    const paid = starter(), client = createTabClient()
    const direct = await paid({n:1},sign(client,paid,1))
    await origin.checkProof(verify(paid,direct),paid.serverPubkeyHex)
    const live = paid.listen(0)
    await once(live,'listening')
    t.after(()=>new Promise(resolve=>live.close(resolve)))
    const node = api('http://127.0.0.1:'+live.address().port,paid.serverPubkeyHex)
    const custom = {endpoint:paid.endpoint,toolName:paid.toolName,schemaSha256:paid.schemaSha256,amountMicro:2000}
    const mcp = createTabClient({rail:'mcp'}), args = {n:5}
    const body = {...list,method:'tools/call',params:{name:custom.toolName,arguments:args}}
    const result = await node.send('/mcp',body,mcp.buildTabHeaders(sign(mcp,paid,1)))
    await origin.checkProof(verifyCall(result,node.pub,{...custom,seq:1},args,'mcp'),node.pub)
    await burst(node,custom,n=>({n}),origin)
  })

  await t.test('Worker negotiates exclusive offers and forwards signed alias requests to Python',async()=>{
    const calls = []
    const worker = createWorkerHandler({fetch:async req=>{
      const path = new URL(req.url).pathname
      const r = await fetch(base+path,{method:req.method,headers:req.headers,body:await req.arrayBuffer()})
      calls.push({path,headers:req.headers,reply:r.headers})
      return r
    }})
    const edge = async (path,args,headers={},fast='1')=>{
      const req = new Request('https://edge.example'+path,{method:'POST',headers,body:JSON.stringify(args)})
      const r = await worker(req,{ORIGIN_URL:'https://origin.example',EDGE_FAST_402:fast})
      assert.equal(r.headers.get('X-Valun-Custody-Micro'),'0')
      assert.match(r.headers.get('Content-Security-Policy'),/^default-src 'none'/)
      return {status:r.status,h:r.headers,data:await r.json()}
    }
    for (const rail of ['x402','mpp']) {
      const path = '/v1/'+rail+'/extract'
      const args = input(20)
      const count = calls.length
      const unpaid = await edge(path,args)
      assert.equal(unpaid.status,402)
      const id = challengeId(unpaid.h,rail,3000,extract.schemaSha256)
      assert.equal(unpaid.data.details.descriptor_sha256,computeSchemaSha256(tools.find(s=>s.name==='extract')))
      assert.equal(calls.length,count)
      const client = createTabClient({rail}), key = 'action-1'
      const actionRef = computeActionRef(extract.endpoint,args,{idempotencyKey:key})
      const v = client.signCall({...extract,seq:1,actionRef})
      const payment = rail === 'mpp' ? client.buildMppHeaders(v,id) : client.buildX402Headers(v,id)
      const result = await edge(path,args,{...payment,'X-Payment-Protocol':rail,'X-Valun-Idempotency-Key':key})
      assert.equal(result.status,200)
      const forwarded = calls.at(-1)
      assert.equal(forwarded.path,path)
      assert.equal(forwarded.headers.get('x-payment-protocol'),rail)
      assert.equal(forwarded.headers.get('x-valun-idempotency-key'),key)
      for (const name of ['X-Valun-Proof',pinHeader,'X-Valun-Verify-Url'])
        assert.equal(result.h.get(name),forwarded.reply.get(name))
      assert.equal(verifyCall(result,pub,{...extract,seq:1},args,rail).payload.action_ref,actionRef)
    }
    for (const fast of ['0','1']) {
      for (const path of [extract.endpoint,'/mcp']) {
        const body = path === '/mcp' ? {...list,method:'tools/call',params:{name:'extract',arguments:input(2)}} : input(2)
        const result = await edge(path,body,{'X-Payment-Protocol':'mpp'},fast)
        assert.equal(result.status,402)
        challengeId(result.h,'mpp',3000,extract.schemaSha256)
      }
    }
  })

  await t.test('Python and Node agree on 20B-call and MAX_INT-ceiling telemetry receipts',async()=>{
    const kp = generateKeyPair(Buffer.from('f-med-04-interop'))
    for (const payload of [
      telemetryFixture({
        callsByEndpoint:{'/v1/extract':20000000000},
        callsByProtocol:{x402:20000000000},
        tabsSettled:20000,callsBatchedTotal:20000000000
      }),
      telemetryFixture({
        callsByEndpoint:{'/v1/audit-diff':18446744073709},
        callsByProtocol:{x402:18446744073709},
        tabsSettled:18446745,callsBatchedTotal:18446744073709
      })
    ]) {
      const receipt = buildReceipt(TELEMETRY,payload,kp)
      const local = verifyReceiptOffline(receipt.verify_url,{expectedServerPubkeyHex:kp.pubkeyHex})
      await origin.checkProof(local,kp.pubkeyHex)
    }
  })
})
