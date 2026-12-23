import { createServer } from 'node:http'
import { randomBytes } from 'node:crypto'
import {
  advanceSeenMask, buildReceipt, CALL, check, checkNetwork, checkRoute, computeActionRef,
  computeSchemaSha256, feeMetrics, generateKeyPair, jcsBytes, object, SETTLEMENT,
  sha256, signVoucher, strictJsonParse, verifyVoucher
} from './crypto_core.mjs'
import { challenge, clientHeaders, parsePayment, responseHeaders } from './protocol.mjs'

export { advanceSeenMask, computeSchemaSha256, generateKeyPair, verifyReceiptOffline,
  verifyReceiptOffline as verifyProofOffline } from './crypto_core.mjs'

const networkDefault = 'valun:subcent-testnet', version = '2026-07-28'
const zero = {custody_held_micro:0,leaked_micro:0}
const common = {unit:'USD_MICRO',...zero}
const now = () => Math.floor(Date.now()/1000)
const hash = bytes => sha256(bytes).toString('hex')
const tabHash = id => hash('valun-subcent/tab/1\0'+id)
const positive = v => Number.isSafeInteger(v) && v > 0

export function createTabClient({keyPair=generateKeyPair(),tabId=randomBytes(16).toString('hex'),
  rail='valun_tab',network=networkDefault,seqMax=2048,tabCapMicro=500000}={}) {
  return {tabId,rail,network,publicKeyHex:keyPair.pubkeyHex,...clientHeaders(),
    signCall({endpoint='/v1/custom',toolName='custom_tool',amountMicro,schemaSha256,seq,issuedAt=now(),actionRef}) {
      const fields = {tab_id:tabId,rail,network,seq,seq_max:seqMax,tab_cap_micro:tabCapMicro,endpoint,
        tool_name:toolName,amount_micro:amountMicro,expected_schema_sha256:schemaSha256,issued_at:issuedAt}
      if (actionRef !== undefined) fields.action_ref = actionRef
      return signVoucher(keyPair,fields)
    }}
}

// Match the server's integer-only delivery schema subset.
function matches(v,s) {
  if (!object(s)) return false
  const numeric = Number.isSafeInteger(v) || typeof v === 'bigint'
  const type = v === null ? 'null' : Array.isArray(v) ? 'array' : numeric ? 'integer' : typeof v
  if ('type' in s) {
    const types = Array.isArray(s.type) ? s.type : [s.type]
    if (!types.every(t=>['object','array','integer','number','string','boolean','null'].includes(t)) ||
        !types.some(t => t === type || t === 'number' && numeric)) return false
  }
  if ('pattern' in s && (typeof v !== 'string' || typeof s.pattern !== 'string' || !new RegExp(s.pattern,'u').test(v))) return false
  if ('enum' in s && (!Array.isArray(s.enum) || !s.enum.some(c=>jcsBytes(c).equals(jcsBytes(v))))) return false
  if ('minimum' in s && (!numeric || !Number.isSafeInteger(s.minimum) || v < s.minimum)) return false
  if ('maximum' in s && (!numeric || !Number.isSafeInteger(s.maximum) || v > s.maximum)) return false
  if (Array.isArray(v) && 'items' in s) return v.every(item=>matches(item,s.items))
  if (!object(v)) return true
  const {required=[],properties={},additionalProperties:extra=true} = s
  if (!Array.isArray(required) || !required.every(k=>typeof k === 'string' && Object.hasOwn(v,k))
      || !object(properties) || !(object(extra) || typeof extra === 'boolean')) return false
  return Object.entries(v).every(([k,x])=>{
    const rule = Object.hasOwn(properties,k) ? properties[k] : extra
    return rule === true || matches(x,rule)
  })
}

export function withValunTab(handler,{priceMicro:price,schema,toolName='custom_tool',endpoint='/v1/custom',
  keyPair=generateKeyPair(),tabCapMicro:cap=500000,seqMax=2048,network=networkDefault}) {
  checkRoute(endpoint,toolName,price)
  checkNetwork(network)
  check(typeof handler === 'function' && positive(cap) && positive(price) && price <= cap &&
    positive(seqMax) && seqMax <= 1000000 && !['/mcp','/v1/tabs/settle','/stats','/receipt/latest','/healthz'].includes(endpoint))
  const pin = computeSchemaSha256(schema)
  const descriptor = {name:toolName,description:toolName,inputSchema:{type:'object'},outputSchema:schema,
    annotations:{price_micro_usd:price,unit:'USD_MICRO',custody_held_micro:0,schema_sha256:pin}}
  const descriptorPin = computeSchemaSha256(descriptor)
  const expected = {endpoint,toolName,amountMicro:price,schemaSha256:pin}
  const tabs = new Map(), queue = new Map()
  const stats = {ok:true,...common,api_keys_required:false,gross_micro_calls:0,gross_volume_micro:0,
    calls_by_endpoint:{[endpoint]:0},calls_by_protocol:{},tabs_settled:0,calls_batched_total:0,
    retry_loops_killed:0,replays_blocked:0,ssrf_blocked:0,valun_per_call_fee_micro:0,
    server_pubkey_hex:keyPair.pubkeyHex,pii_present:false,customer_secrets_present:false}
  let latest = null

  function getStats() {
    const fees = feeMetrics(stats.gross_micro_calls,tabs.size)
    return structuredClone({...stats,...fees,tabs_open:tabs.size-stats.tabs_settled,effective_settlement_tickets:tabs.size,
      batch_compression:stats.calls_batched_total+' -> '+stats.tabs_settled,
      card_30c_floor_micro:fees.gross_card_30c_floor_avoided_micro,mpp_50c_floor_micro:fees.gross_mpp_50c_floor_avoided_micro,
      latest_proof_fragment:latest?.proof_fragment ?? null,latest_verify_url:latest?.verify_url ?? null})
  }
  function publish(kind,{proof_fragment,verify_url,bundle}) {
    latest = structuredClone({ok:true,kind,proof_fragment,verify_url,bundle,updated_at:now()})
  }
  function settleTab(id,payer) {
    const t = tabs.get(id)
    check(t,'E_TAB_NOT_FOUND')
    check(payer === undefined || payer === t.payer,'E_VOUCHER_INVALID')
    if (t.closed) return structuredClone(t.closed)
    const calls = [...t.calls].sort(([a],[b])=>a-b).map(([,digest])=>digest)
    const n = calls.length
    const payload = {...common,tab_id_sha256:tabHash(id),tab_cap_micro:t.cap,calls_count:n,
      calls_sha256:hash(Buffer.concat([Buffer.from('valun-subcent/calls/1\0'),...calls])),
      total_micro:t.total,net_settlement_micro:t.total,settlement_tickets:1,batch_compression:n+' -> 1',
      settled_at:now(),...feeMetrics(n,1)}
    const receipt = buildReceipt(SETTLEMENT,payload,keyPair)
    t.closed = {ok:true,...payload,receipt,proof_fragment:receipt.proof_fragment,verify_url:receipt.verify_url}
    stats.tabs_settled++
    stats.calls_batched_total += n
    publish('settlement',receipt)
    t.actions.clear()
    t.calls.clear()
    return structuredClone(t.closed)
  }
  function offer(path=endpoint,mpp=false) {
    return challenge(path,network,price,cap,pin,{endpoint,tool:toolName,network,
      descriptor_sha256:descriptorPin,...descriptor.annotations},mpp)
  }

  async function paid(input,payment) {
    if (!payment) return offer()
    return execute(input,payment.voucher ?? payment,'http',payment.idempotencyKey)
  }
  async function execute(input,voucher,protocol,idempotencyKey,expectedTotal) {
    check(object(input))
    const v = verifyVoucher(voucher,expected)
    const {tab_id:id,payer_pubkey_hex:payer,seq,seq_max:max,rail,tab_cap_micro:limit=500000} = v
    check(v.network === network,'E_VOUCHER_INVALID')
    check(max <= seqMax,'E_SEQ_OUT_OF_RANGE')
    check(limit <= cap,'E_TAB_CAP_EXCEEDED')
    const bytes = jcsBytes(input), args = strictJsonParse(bytes), time = now()
    const ref = computeActionRef(protocol === 'mcp' ? toolName : endpoint,args,{nowSec:time,idempotencyKey})
    check(v.action_ref === undefined || v.action_ref === ref,'E_VOUCHER_INVALID')

    // Serialize admission through commit on this tab only. Failed calls consume no sequence.
    const previous = queue.get(id)
    let release
    const done = new Promise(resolve=>{ release = resolve })
    queue.set(id,done)
    try {
      await previous
      const t = tabs.get(id) ?? {payer,rail,max,cap:limit,hwm:0,mask:0n,total:0,calls:new Map(),actions:new Map()}
      check(!t.closed,'E_TAB_CLOSED')
      check(t.payer === payer && t.rail === rail && t.max === max && t.cap === limit,'E_VOUCHER_INVALID')
      const [hwm,mask] = advanceSeenMask(t.hwm,t.mask,seq,max)
      const prior = t.actions.get(ref)
      if (prior) {
        stats.retry_loops_killed++
        check(false,'E_RETRY_LOOP_DETECTED',{action_ref:ref,...prior,incremental_spend_micro:0})
      }
      const total = t.total + price
      check(total <= limit && Number.isSafeInteger(stats.gross_volume_micro+price),'E_TAB_CAP_EXCEEDED')
      check(expectedTotal === undefined || expectedTotal === total,'E_HTTP402_INVALID')
      check(computeSchemaSha256(schema) === pin,'E_SCHEMA_DRIFT')
      const value = await handler(args)
      check(!t.closed,'E_TAB_CLOSED')
      check(Number.isSafeInteger(stats.gross_volume_micro+price),'E_TAB_CAP_EXCEEDED')
      check(computeSchemaSha256(schema) === pin,'E_SCHEMA_DRIFT')
      let out, data
      try {
        out = jcsBytes(value)
        data = strictJsonParse(out,out.length)
        check(object(data) && matches(data,schema))
      } catch { check(false,'E_DELIVERY_SCHEMA_MISMATCH') }
      const payload = {...common,tab_id_sha256:tabHash(id),seq,seq_max:max,endpoint,tool_name:toolName,rail,protocol,
        amount_micro:price,created_at:time,action_ref:ref,input_sha256:hash(bytes),output_sha256:hash(out),
        schema_sha256:pin,tab_cap_micro:limit,calls_count:t.calls.size+1,total_micro:total}
      const receipt = {...buildReceipt(CALL,payload,keyPair),seq,amount_micro:price,cumulative_micro:total,...zero}
      publish('call',receipt)
      t.calls.set(seq,sha256(receipt.proof_fragment))
      t.actions.set(ref,{prior_seq:seq,prior_receipt_fragment:receipt.proof_fragment})
      Object.assign(t,{hwm,mask,total})
      tabs.set(id,t)
      stats.gross_micro_calls++
      stats.gross_volume_micro += price
      stats.calls_by_endpoint[endpoint]++
      stats.calls_by_protocol[protocol] = (stats.calls_by_protocol[protocol] ?? 0)+1
      return {ok:true,...common,data,receipt,schema_sha256:pin,proof_fragment:receipt.proof_fragment,verify_url:receipt.verify_url}
    } catch (e) {
      if (['E_SEQ_REPLAY','E_SEQ_TOO_OLD'].includes(e?.code)) stats.replays_blocked++
      if (e?.code === 'E_SSRF_BLOCKED') stats.ssrf_blocked++
      throw e
    } finally {
      release()
      if (queue.get(id) === done) queue.delete(id)
    }
  }

  async function httpHandler(req,res) {
    const path = req.url, mcp = path === '/mcp', h = req.headers
    let id = null
    function send(status,body,headers={}) {
      const bytes = jcsBytes(body)
      res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Content-Length':bytes.length,
        'Cache-Control':'no-store','X-Valun-Custody-Micro':'0','X-Content-Type-Options':'nosniff',
        'X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',...(mcp ? {'MCP-Protocol-Version':version} : {}),...headers})
      res.end(bytes)
    }
    function fail(status,data,headers) {
      send(status,mcp ? {jsonrpc:'2.0',id,error:{code:data.error_code === 'E_MCP_ERROR' ? -32600 : -32000,
        message:data.error_code,data}} : data,headers)
    }
    try {
      check(!/[?#]/.test(path),'E_QUERY_LEAK_FORBIDDEN')
      if (req.method === 'GET') {
        if (path === '/stats') return send(200,getStats())
        if (path === '/healthz') return send(200,{ok:true,...common,network,server_pubkey_hex:keyPair.pubkeyHex})
        if (path === '/receipt/latest' && latest) return send(200,latest)
        check(false,'E_NOT_FOUND')
      }
      check(req.method === 'POST','E_METHOD_NOT_ALLOWED')
      check(mcp || path === endpoint || path === '/v1/tabs/settle','E_NOT_FOUND')
      for (const [name,values] of Object.entries(req.headersDistinct))
        if (/^(authorization|payment-signature|x-payment-protocol|x-valun-.*|x-mpp-session-id|idempotency-key|mcp-protocol-version)$/.test(name))
          check(values.length === 1,'E_HTTP402_INVALID')
      check(!(Number(h['content-length']) > 262144),'E_PAYLOAD_TOO_LARGE')
      let size = 0
      const chunks = []
      for await (const chunk of req.iterator({destroyOnReturn:false})) {
        size += chunk.length
        check(size <= 262144,'E_PAYLOAD_TOO_LARGE')
        chunks.push(chunk)
      }
      const body = strictJsonParse(Buffer.concat(chunks))
      check(object(body))
      if (path === '/v1/tabs/settle') {
        check(!parsePayment(h) && Object.keys(body).every(k=>['tab_id','payer_pubkey_hex'].includes(k)) &&
          typeof body.tab_id === 'string' && (!('payer_pubkey_hex' in body) || typeof body.payer_pubkey_hex === 'string'))
        const r = settleTab(body.tab_id,body.payer_pubkey_hex)
        return send(200,r,{'X-Valun-Proof':r.proof_fragment,'X-Valun-Verify-Url':r.verify_url})
      }
      let args = body
      check(computeSchemaSha256(descriptor) === descriptorPin,'E_SCHEMA_DRIFT')
      if (mcp) {
        const {params={},method} = body
        check((h['mcp-protocol-version'] ?? version) === version && body.jsonrpc === '2.0' &&
          (Number.isSafeInteger(body.id) || typeof body.id === 'string') && object(params) &&
          (!('_meta' in params) || object(params._meta)) &&
          Object.keys(body).every(k=>['jsonrpc','id','method','params'].includes(k)),'E_MCP_ERROR')
        id = body.id
        if (method === 'tools/list') {
          check(Object.keys(params).every(k=>k === '_meta'),'E_MCP_ERROR')
          return send(200,{jsonrpc:'2.0',id,result:{tools:[descriptor]}})
        }
        args = 'arguments' in params ? params.arguments : {}
        check(method === 'tools/call' && params.name === toolName && object(args) &&
          Object.keys(params).every(k=>['name','arguments','_meta'].includes(k)),'E_MCP_ERROR')
      }
      const requested = h['x-valun-schema-sha256'] ?? pin
      check(requested === pin || mcp && requested === descriptorPin,'E_SCHEMA_DRIFT')
      const mpp = h['x-payment-protocol']?.toLowerCase() === 'mpp'
      const key = h['x-valun-idempotency-key'] ?? h['idempotency-key']
      check(h['idempotency-key'] === undefined || key === h['idempotency-key'])
      const ctx = parsePayment(h)
      if (!ctx) {
        const {status,headers,...data} = offer(path,mpp)
        return fail(status,data,headers)
      }
      check(ctx.voucher.rail === ctx.protocol || mcp && ctx.voucher.rail === 'mcp','E_VOUCHER_INVALID')
      check(!mpp || ctx.protocol === 'mpp','E_HTTP402_INVALID')
      const {data,receipt} = await execute(args,ctx.voucher,mcp ? 'mcp' : ctx.protocol,key,ctx.cumulative_micro)
      const response = mcp ? {id,jsonrpc:'2.0',result:{structuredContent:data,isError:false,
        content:[{type:'text',text:jcsBytes(data).toString()}],_meta:{valun_proof:receipt.proof_fragment,
          verify_url:receipt.verify_url,schema_sha256:pin,descriptor_sha256:descriptorPin}}} : data
      return send(200,response,responseHeaders(ctx,receipt))
    } catch (error) {
      const code = Object.hasOwn(statuses,error?.code) ? error.code : 'E_INTERNAL'
      const data = {ok:false,...zero,error_code:code,message:code}
      if (code === 'E_RETRY_LOOP_DETECTED' && error.details) {
        const {action_ref,prior_seq,prior_receipt_fragment} = error.details
        data.details = {action_ref,prior_seq,prior_receipt_fragment,incremental_spend_micro:0}
      }
      fail(statuses[code] ?? 500,data)
    }
  }
  return Object.assign(paid,{settleTab,getStats,getLatestReceipt:()=>structuredClone(latest ?? {}),
    schemaSha256:pin,serverPubkeyHex:keyPair.pubkeyHex,endpoint,toolName,priceMicro:price,httpHandler,
    listen:(port=8080,host='127.0.0.1')=>createServer(httpHandler).listen(port,host)})
}

const statuses = {E_HTTP402_INVALID:400,E_VOUCHER_INVALID:403,E_VOUCHER_SIGNATURE:403,E_MAINNET_BLOCKED:403,
  E_TAB_CAP_EXCEEDED:403,E_TAB_CLOSED:409,E_TAB_NOT_FOUND:404,E_SEQ_REPLAY:409,E_SEQ_TOO_OLD:409,
  E_SEQ_OUT_OF_RANGE:409,E_RETRY_LOOP_DETECTED:409,E_SCHEMA_DRIFT:409,E_DELIVERY_SCHEMA_MISMATCH:422,
  E_SSRF_BLOCKED:403,E_INVALID_INPUT:400,E_JSON_FORMAT:400,E_DUPLICATE_JSON_KEY:400,E_FLOAT_FORBIDDEN:400,
  E_BUNDLE_FORMAT:400,E_QUERY_LEAK_FORBIDDEN:400,E_MCP_ERROR:400,E_METHOD_NOT_ALLOWED:405,E_NOT_FOUND:404,E_PAYLOAD_TOO_LARGE:413}
