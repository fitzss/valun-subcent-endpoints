// Public commitments from server.tools. Only the origin authenticates and commits calls.
const tools = [
  ['extract',3000,'ac7d48244dab640d63348614148f89cb23cab974c8a47295c9e8235dad1a4caf','eeae650dbb43260b245653b7837b9a543459d0444375e918b0705ef376f78640'],
  ['verify_domain',4000,'0dc05e075e7619b41f405d68fc408d42fab7d25a748c0a6b8b624ef7a646acf5','a2d8b865cb2a7c946e8db224301a4e56df875c28852ff5b45734d074391ebe29'],
  ['audit_diff',8000,'2a6f70242e22c6058e00ea6606b4dc7ee72d7f1c006a323b336177c12852836a','b9b50fe19be98f4ebaa1b90e43c4ac8a3d3394cb87c5ff4959976fec5906b2a2']
].map(([name,price_micro_usd,schema_sha256,descriptor_sha256])=>({
  name,path:'/v1/'+name.replaceAll('_','-'),descriptor_sha256,
  annotations:{price_micro_usd,schema_sha256,custody_held_micro:0,unit:'USD_MICRO'}
}))
const limit = 262144
const version = '2026-07-28'
const csp = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
const zero = {custody_held_micro:0,leaked_micro:0}
const blocked = v => typeof v === 'string' && /mainnet|^eip155:0*1$|^bip122:000000000019d6689c085ae165831e93$/i.test(v)
const blockedEvm = v => typeof v === 'string' && /^eip155:0*1$/i.test(v)
const json = (body,status=200,headers={}) => Response.json(body,{status,headers})
const error = (error_code,status) => json({ok:false,error_code,...zero},status)
const forwarded = ['accept','content-type','mcp-protocol-version','idempotency-key','payment-signature',
  'x-payment-protocol','x-valun-rail','x-valun-idempotency-key',
  'authorization','x-mpp-session-id','x-valun-tab-id','x-valun-seq','x-valun-voucher','x-valun-schema-sha256']

const upstreamResponses = new WeakMap()

function secure(response) {
  const headers = new Headers(response.headers)
  if (response.status === 402 && headers.has('payment-required') &&
      (headers.has('www-authenticate') || headers.has('x-mpp-challenge')))
    return secure(error('E_HTTP402_INVALID',502))
  for (const [k] of [...headers]) {
    if (!/^(content-type|content-language|www-authenticate|payment-required|payment-response|payment-receipt|mcp-protocol-version|x-mpp-challenge|x-valun-(proof|verify-url|tab-id|seq|amount-micro|amount-sats|cumulative-micro|schema-sha256|receipt|payment-rail|payment-hash|preimage|hold-invoice|hold-cancelled))$/i.test(k))
      headers.delete(k)
  }
  headers.set('X-Content-Type-Options','nosniff')
  headers.set('X-Frame-Options','DENY')
  headers.set('Referrer-Policy','no-referrer')
  headers.set('X-Valun-Custody-Micro','0')
  headers.set('Cache-Control','no-store')
  headers.set('Content-Security-Policy',csp)
  const out = new Response(response.body,{status:response.status,headers})
  upstreamResponses.set(out,response)
  return out
}

// The challenge fields are ASCII. Sort keys to match the origin's canonical envelopes.
function encode(value,url=false) {
  const encoded = btoa(JSON.stringify(value,(_,v)=>v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])) : v))
  return url ? encoded.replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'') : encoded
}
function offer(tool,network,url,mcp,id,mpp) {
  const token = crypto.randomUUID()
  const {price_micro_usd:price,schema_sha256:pin} = tool.annotations
  const amount = String(price)
  const headers = {'X-Valun-Amount-Micro':amount,'X-Valun-Schema-Sha256':pin}
  if (mpp) {
    const request = encode({amount,currency:'USD_MICRO',network,intent:'session'},true)
    const challenge = {id:token,realm:'valun-subcent',method:'valun',intent:'session',request}
    headers['WWW-Authenticate'] = 'Payment '+Object.entries(challenge).map(([k,v])=>k+'="'+v+'"').join(', ')
    headers['X-MPP-Challenge'] = encode(challenge,true)
  } else {
    const extra = {quoteId:token,tabSupported:true,maxBatchMicro:500000,schemaSha256:pin}
    const accepts = ['valun-netted','exact'].map(scheme=>({scheme,amount,network,asset:'USD_MICRO',extra}))
    headers['PAYMENT-REQUIRED'] = encode({x402Version:2,resource:{url},accepts})
  }
  if (mcp) headers['MCP-Protocol-Version'] = version
  const data = {ok:false,...zero,error_code:'E_PAYMENT_REQUIRED',message:'Payment required',details:{
    endpoint:tool.path,tool:tool.name,network,descriptor_sha256:tool.descriptor_sha256,...tool.annotations}}
  return json(mcp ? {jsonrpc:'2.0',id,error:{code:-32000,message:data.message,data}} : data,402,headers)
}

async function readBody(req) {
  const reader = req.body?.getReader()
  if (!reader) return new Uint8Array()
  const buf = new Uint8Array(limit)
  let n = 0
  for (;;) {
    const {value,done} = await reader.read()
    if (done) return buf.slice(0,n)
    if (n+value.length > limit) {
      reader.cancel().catch(()=>{})
      return null
    }
    buf.set(value,n)
    n += value.length
  }
}
function hasMainnet(data) {
  const stack = [data]
  while (stack.length) {
    const item = stack.pop()
    if (item && typeof item === 'object') for (const [k,v] of Object.entries(item)) {
      if (/^(network|chainId|chain_id)$/i.test(k) && blocked(v)) return true
      if (v && typeof v === 'object') stack.push(v)
    }
  }
  return false
}
function mainnetHeader(token) {
  if (!token) return false
  if (blocked(token)) return true
  try {
    const raw = atob(token.replace(/^Payment /i,'').replaceAll('-','+').replaceAll('_','/'))
    return hasMainnet(JSON.parse(raw))
  } catch { return false } // Malformed credentials are rejected by the strict origin parser.
}

async function route(req,env,send) {
  const url = new URL(req.url), path = url.pathname, h = req.headers
  const l402Only = env.VALUN_L402_ONLY === '1'
  const network = env.VALUN_NETWORK ?? 'valun:subcent-testnet'
  if (url.search && !(path === '/stats' && url.search === '?format=html' && req.method === 'GET')) {
    if ([...url.searchParams].some(([k,v])=>k === 'network' && blocked(v)) && !url.searchParams.has('proof'))
      return error('E_MAINNET_BLOCKED',403)
    return error('E_QUERY_LEAK_FORBIDDEN',400)
  }
  if ((l402Only ? blockedEvm(network) : blocked(network)) ||
      [h.get('x-valun-network'),h.get('x-payment-network'),h.get('x-402-network'),h.get('x-network')].some(blocked))
    return error('E_MAINNET_BLOCKED',403)
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(network)) return error('E_INVALID_INPUT',400)
  if (Number(h.get('content-length')) > limit) return error('E_PAYLOAD_TOO_LARGE',413)
  const get = req.method === 'GET', mcp = path === '/mcp', settle = path === '/v1/tabs/settle'
  const common = {ok:true,...zero,network,unit:'USD_MICRO',api_keys_required:false,edge:true}
  let body
  if (get) {
    if (path === '/healthz') return json(common)
    if (path === '/.well-known/x402') {
      if (l402Only) return error('E_NOT_FOUND',404)
      return json({...common,x402Version:2,schemes:['valun-netted','exact'],
        maxBatchMicro:500000,resources:tools.map(t=>({url:url.origin+t.path,method:'POST',name:t.name,...t.annotations}))})
    }
    if (!['/','/strip','/stats','/receipt/latest','/skill.md'].includes(path) && !path.startsWith('/.well-known/'))
      return error('E_NOT_FOUND',404)
  } else {
    if (req.method !== 'POST') return error('E_METHOD_NOT_ALLOWED',405)
    const canonical = path.replace(/^\/v1\/(?:mpp|x402|l402)\//,'/v1/')
    let tool = tools.find(t=>t.path === canonical)
    if (!tool && !mcp && !settle) return error('E_NOT_FOUND',404)
    body = await readBody(req)
    if (!body) return error('E_PAYLOAD_TOO_LARGE',413)
    let data
    try { data = body.length ? JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body)) : {} }
    catch { return error('E_JSON_FORMAT',400) }
    const auth = h.get('authorization')
    const credentials = [h.get('payment-signature'),h.get('x-valun-voucher'),
      auth && /^L402 /i.test(auth) ? null : auth]
    if (hasMainnet(data) || credentials.some(mainnetHeader)) return error('E_MAINNET_BLOCKED',403)
    if (h.has('authorization') && !/^(?:Payment [\w-]+={0,2}|L402 [A-Za-z0-9_.-]+:(?:[0-9a-f]{64}|hold)?)$/i.test(h.get('authorization')))
      return error('E_HTTP402_INVALID',400)
    if (mcp) {
      if ((h.get('mcp-protocol-version') ?? version) !== version) return error('E_MCP_ERROR',400)
      if (data?.method === 'tools/call') tool = tools.find(t=>t.name === data.params?.name)
    }
    const hasPayment = ['payment-signature','authorization','x-valun-voucher','x-mpp-session-id',
      'x-valun-tab-id','x-valun-seq'].some(name=>h.has(name))
    const requestedRail = h.get('x-valun-rail')?.trim().toLowerCase() ?? ''
    if (!settle && requestedRail && !['l402','x402','mpp','valun_tab','mcp'].includes(requestedRail))
      return error('E_HTTP402_INVALID',400)
    const requestedProtocol = h.get('x-payment-protocol')?.trim().toLowerCase() ?? ''
    const routeRail = path.startsWith('/v1/l402/') ? 'l402' : path.startsWith('/v1/mpp/') ? 'mpp' : path.startsWith('/v1/x402/') ? 'x402' : ''
    if (l402Only && !settle) {
      if (routeRail === 'x402' || routeRail === 'mpp' ||
          (requestedRail && requestedRail !== 'l402') ||
          (requestedProtocol && requestedProtocol !== 'l402'))
        return error('E_HTTP402_INVALID',400)
      if (['payment-signature','x-valun-voucher','x-mpp-session-id','x-valun-tab-id','x-valun-seq'].some(name=>h.has(name)) ||
          (auth && !/^L402 /i.test(auth)))
        return error('E_HTTP402_INVALID',400)
    }
    if (!settle && routeRail && (
      ((requestedRail === 'l402' || requestedProtocol === 'l402') && routeRail !== 'l402') ||
      ((requestedRail === 'mpp' || requestedProtocol === 'mpp') && routeRail !== 'mpp')
    )) return error('E_HTTP402_INVALID',400)
    const wantsL402 = l402Only || routeRail === 'l402' || requestedRail === 'l402' || requestedProtocol === 'l402'
    if (tool && !hasPayment && !wantsL402 && env.EDGE_FAST_402 !== '0') {
      const pin = h.get('x-valun-schema-sha256')
      if (pin !== null && pin !== tool.annotations.schema_sha256 && !(mcp && pin === tool.descriptor_sha256))
        return error('E_SCHEMA_DRIFT',409)
      const id = typeof data?.id === 'string' || Number.isSafeInteger(data?.id) ? data.id : null
      const mpp = routeRail === 'mpp' || requestedProtocol === 'mpp' || requestedRail === 'mpp'
      return offer(tool,network,url.origin+path,mcp,id,mpp)
    }
  }
  const target = new URL(env.ORIGIN_URL)
  if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash)
    return error('E_ORIGIN_CONFIG',502)
  target.pathname = path
  target.search = url.search
  const headers = new Headers()
  for (const k of get ? ['accept'] : forwarded) if (h.has(k)) headers.set(k,h.get(k))
  return send(new Request(target,{headers,method:req.method,body,redirect:'manual'}))
}

export function createWorkerHandler(deps={}) {
  const send = deps.fetch ?? deps.fetchFn ?? deps.originFetch ?? globalThis.fetch.bind(globalThis)
  async function handler(request,env={}) {
    try { return secure(await route(request,env,send)) }
    catch { return secure(error('E_ORIGIN_UNAVAILABLE',502)) }
  }
  return Object.assign(handler,{fetch:handler})
}
export default {fetch:createWorkerHandler()}
