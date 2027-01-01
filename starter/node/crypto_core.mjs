import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { deflateRawSync, inflateRawSync } from 'node:zlib'

export function check(ok, code = 'E_INVALID_INPUT', details) {
  if (!ok) throw Object.assign(new Error(code), { code, error_code: code, details })
}
const cat = (...parts) => Buffer.concat(parts.map(p => Buffer.from(p)))
const hex = bytes => bytes.toString('hex')
const scalar = bytes => BigInt('0x' + hex(Buffer.from(bytes)))
const be = (x, size = 32) => Buffer.from(x.toString(16).padStart(2 * size, '0'), 'hex')
const MASK = (1n << 64n) - 1n
export const sha256 = bytes => createHash('sha256').update(bytes).digest()

// RFC 7693, unkeyed BLAKE2b with digest length 32 in the parameter block.
const IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
]
const SIGMA = [
  '0123456789abcdef','ea489fd61c02b753','b8c052fdae367194','7931dcbe265a40f8',
  '905724afe1bc683d','2c6a0b834d75fe19','c51fed4a0763928b','db7ec13950f4862a',
  '6fe9b308c2d714a5','a2847615fb9e3cd0'
].map(row => [...row].map(x => parseInt(x, 16)))
const rotate = (v, r) => ((v >> r) | (v << (64n - r))) & MASK

export function blake2b256(bytes) {
  const input = Buffer.from(bytes), h = [...IV]
  h[0] ^= 0x01010020n
  for (let offset = 0; offset < input.length || !offset; offset += 128) {
    const block = Buffer.alloc(128), v = [...h, ...IV]
    const end = offset + input.copy(block, 0, offset, offset + 128)
    const m = Array.from({length:16}, (_, i) => block.readBigUInt64LE(i * 8))
    v[12] ^= BigInt(end)
    if (end === input.length) v[14] ^= MASK
    function mix(a, b, c, d, x, y) {
      v[a] = (v[a] + v[b] + x) & MASK
      v[d] = rotate(v[d] ^ v[a], 32n)
      v[c] = (v[c] + v[d]) & MASK
      v[b] = rotate(v[b] ^ v[c], 24n)
      v[a] = (v[a] + v[b] + y) & MASK
      v[d] = rotate(v[d] ^ v[a], 16n)
      v[c] = (v[c] + v[d]) & MASK
      v[b] = rotate(v[b] ^ v[c], 63n)
    }
    for (let r = 0; r < 12; ++r) {
      const s = SIGMA[r % 10]
      for (let i = 0; i < 4; ++i) mix(i,i+4,i+8,i+12,m[s[2*i]],m[s[2*i+1]])
      for (let i = 0; i < 4; ++i)
        mix(i,4+(i+1)%4,8+(i+2)%4,12+(i+3)%4,m[s[8+2*i]],m[s[9+2*i]])
    }
    for (let i = 0; i < 8; ++i) h[i] ^= v[i] ^ v[i+8]
  }
  const out = Buffer.alloc(32)
  for (let i = 0; i < 4; ++i) out.writeBigUInt64LE(h[i], 8*i)
  return out
}

export const P = (1n << 256n) - (1n << 32n) - 977n
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
export { P as p, N as n }
export const G = Object.freeze({
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n
})
const mod = x => ((x % P) + P) % P
function pow(x, k) {
  let y = 1n
  for (; k; k >>= 1n, x = x*x % P) if (k & 1n) y = y*x % P
  return y
}
function onCurve({x, y}) {
  return x >= 0n && x < P && y >= 0n && y < P && mod(y*y - x*x*x - 7n) === 0n
}
export function encodePoint(point) {
  check(point && onCurve(point))
  return cat([2 + Number(point.y & 1n)], be(point.x))
}
export function decodePoint(bytes) {
  check(bytes instanceof Uint8Array && bytes.length === 33 && [2,3].includes(bytes[0]))
  const x = scalar(bytes.subarray(1))
  let y = pow(mod(x*x*x + 7n), (P + 1n) / 4n)
  if (Number(y & 1n) !== bytes[0] - 2) y = P - y
  check(onCurve({x,y}))
  return {x,y}
}

// Jacobian accumulator and mixed affine addition. Infinity is null in affine form.
// BigInt arithmetic is variable-time, including when signing.
const infinity = [0n, 1n, 0n]
function affine([x,y,z]) {
  if (!z) return null
  const inv = pow(z, P-2n), sq = inv*inv % P
  return {x: x*sq % P, y: y*sq*inv % P}
}
function double([x,y,z]) {
  if (!z || !y) return infinity
  const s = 4n*x*y*y % P, m = 3n*x*x % P
  const a = mod(m*m - 2n*s)
  return [a, mod(m*(s-a) - 8n*y**4n), 2n*y*z % P]
}
function add([x,y,z], b) {
  if (!z) return [b.x,b.y,1n]
  const h = mod(b.x*z*z - x), r = mod(b.y*z*z*z - y)
  if (!h) return r ? infinity : double([x,y,z])
  const h2 = h*h % P, h3 = h2*h % P
  const a = mod(r*r - h3 - 2n*x*h2)
  return [a, mod(r*(x*h2-a) - y*h3), z*h % P]
}
export function pointAdd(a,b) {
  if (!a || !b) return a ?? b
  check(onCurve(a) && onCurve(b))
  return affine(add([a.x,a.y,1n], b))
}
export function pointMul(k, point = G) {
  if (point === null) return null
  check(typeof k === 'bigint' && k >= 0n && onCurve(point))
  let acc = infinity
  for (const bit of (k % N).toString(2)) {
    acc = double(acc)
    if (bit === '1') acc = add(acc, point)
  }
  return affine(acc)
}
export function generateKeyPair(seedBytes) {
  for (let i = 0; ; i++) {
    const secretBytes = seedBytes == null ? randomBytes(32) : blake2b256(cat('valun/key/1\0', seedBytes, be(i,4)))
    const s = scalar(secretBytes)
    if (s && s < N) {
      const pubkeyBytes = encodePoint(pointMul(s))
      return {secretBytes, pubkeyBytes, pubkeyHex:hex(pubkeyBytes)}
    }
  }
}
export const computeChallenge = (a, message, pub) => blake2b256(cat(a,message,pub))
const positive = x => x > 0n && x < N && x < (1n << 255n)

export function schnorrSign(message, secretBytes, pubkeyBytes, auxRand = randomBytes(32)) {
  check(secretBytes.length === 32 && auxRand.length === 32)
  const s = scalar(secretBytes)
  check(s && s < N)
  const pub = encodePoint(pointMul(s))
  check(!pubkeyBytes || timingSafeEqual(pub, pubkeyBytes))
  const mask = blake2b256(cat('valun/hedged-nonce/aux/1:valun/schnorr/1', auxRand))
  const prefix = cat('valun/hedged-nonce/k/1:valun/schnorr/1', be(s ^ scalar(mask)), pub)
  const hash = blake2b256(message)
  for (let i = 0; i < 10000; i++) {
    let k = 0n
    for (let j = 0; !k; j++) k = scalar(blake2b256(cat(prefix,be(i,4),hash,be(j,4)))) % N
    const a = encodePoint(pointMul(k))
    const e = scalar(computeChallenge(a,message,pub))
    const z = (k + e*s) % N
    if (positive(e) && positive(z)) return cat(a,be(z))
  }
  throw new Error('Schnorr nonce retries exhausted')
}
export function schnorrVerify(sig, message, pub) {
  try {
    if (sig.length !== 65 || pub.length !== 33) return false
    const a = sig.subarray(0,33)
    const e = scalar(computeChallenge(a,message,pub)), z = scalar(sig.subarray(33))
    if (!positive(z) || !positive(e)) return false
    const rhs = pointAdd(decodePoint(a),pointMul(e,decodePoint(pub)))
    return timingSafeEqual(encodePoint(pointMul(z)),encodePoint(rhs))
  } catch { return false }
}

export const object = x => x !== null && typeof x === 'object' &&
  [Object.prototype,null].includes(Object.getPrototypeOf(x))
const format = ok => check(ok, 'E_JSON_FORMAT')
function canonical(v, depth) {
  if (typeof v === 'string') format(v.isWellFormed())
  else if (typeof v === 'number') check(Number.isSafeInteger(v), 'E_FLOAT_FORBIDDEN')
  else if (typeof v === 'bigint') return String(v)
  else if (v !== null && typeof v !== 'boolean') {
    format(depth < 64)
    if (Array.isArray(v)) return '[' + Array.from(v, x => canonical(x,depth+1)).join(',') + ']'
    format(object(v) && Object.getOwnPropertySymbols(v).length === 0)
    return '{' + Object.keys(v).sort().map(k =>
      canonical(k,depth) + ':' + canonical(v[k],depth+1)).join(',') + '}'
  }
  return JSON.stringify(v)
}
export const jcsBytes = value => Buffer.from(canonical(value,0))

// Parse tokens before constructing objects so duplicate escaped names cannot disappear.
export function strictJsonParse(raw, maxBytes = 262144) {
  format(typeof raw === 'string' || raw instanceof Uint8Array)
  check(Buffer.byteLength(raw) <= maxBytes, 'E_PAYLOAD_TOO_LARGE')
  let text
  try { text = typeof raw === 'string' ? raw : new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw) }
  catch { format(false) }
  let i = 0
  const space = () => { while (/[ \t\n\r]/.test(text[i])) i++ }
  const string = /"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y
  const literal = /true|false|null|-?(?:0|[1-9]\d*)/y
  function token(re) {
    re.lastIndex = i
    const match = re.exec(text)
    format(match)
    i = re.lastIndex
    return match[0]
  }
  function str() {
    const s = JSON.parse(token(string))
    format(s.isWellFormed())
    return s
  }
  function read(depth) {
    space()
    if (text[i] === '"') return str()
    if (text[i] !== '{' && text[i] !== '[') {
      check(!/^(?:NaN|-?Infinity)/.test(text.slice(i,i+9)), 'E_FLOAT_FORBIDDEN')
      const s = token(literal)
      if (/[tfn]/.test(s[0])) return JSON.parse(s)
      check(!/[.eE]/.test(text[i] ?? ''), 'E_FLOAT_FORBIDDEN')
      format(s.length <= 4301)
      return Number.isSafeInteger(Number(s)) ? Number(s) : BigInt(s)
    }
    format(depth < 64)
    const array = text[i++] === '[', end = array ? ']' : '}', out = array ? [] : {}
    space()
    if (text[i] !== end) for (;;) {
      if (array) out.push(read(depth+1))
      else {
        const k = str()
        check(!Object.hasOwn(out,k), 'E_DUPLICATE_JSON_KEY')
        space()
        format(text[i++] === ':')
        Object.defineProperty(out,k,{value:read(depth+1), enumerable:true, writable:true, configurable:true})
      }
      space()
      if (text[i] === end) break
      format(text[i++] === ',')
      space()
    }
    i++
    return out
  }
  const result = read(0)
  space()
  format(i === text.length)
  return result
}
export function domainHashJcsSha256(tag,obj) {
  check(typeof tag === 'string' && tag.isWellFormed() && !tag.includes('\0'))
  return sha256(cat(tag,'\0',jcsBytes(obj)))
}
export function computeSchemaSha256(schema) {
  check(object(schema))
  return hex(domainHashJcsSha256('valun-meta/schema/1',schema))
}
export const uint = x => (Number.isSafeInteger(x) || (typeof x === 'bigint' && x < 2n**63n)) && x >= 0
export function computeActionRef(name,args,{nowSec,bucketSec=60,idempotencyKey=null}={}) {
  check(typeof name === 'string' && name && !/[\p{C}\p{Z}]/u.test(name.replaceAll(' ','')) && object(args))
  const prefix = cat('valun-subcent/action-ref/1\0',name,'\0')
  if (idempotencyKey !== null) {
    check(typeof idempotencyKey === 'string' && /^[ -~]{1,128}$/.test(idempotencyKey))
    return hex(sha256(cat(prefix,'key\0',idempotencyKey)))
  }
  check(uint(nowSec) && uint(bucketSec) && bucketSec > 0)
  return hex(sha256(cat(prefix,jcsBytes(args),'\0',String(bucketSec),':',String(BigInt(nowSec)/BigInt(bucketSec)))))
}

// RFC 1951 streams vary between zlib builds. Settlement commits to the actual
// fragment, so retain the original only while the canonical bytes are unchanged.
const originalProofs = new WeakMap()
export function encodeProofFragment(bundle,{compress=true}={}) {
  check(object(bundle),'E_BUNDLE_FORMAT')
  const data = jcsBytes(bundle)
  check(data.length <= 131072,'E_BUNDLE_TOO_LARGE')
  const source = originalProofs.get(bundle)
  if (compress && source?.bytes.equals(data)) return source.fragment
  const f = compress ? 'v1z.' + deflateRawSync(data,{level:9,memLevel:9}).toString('base64url')
    : 'v1j.' + data.toString('base64url')
  check(f.length <= 98304,'E_FRAGMENT_TOO_LARGE')
  return f
}
const hostLabelRe = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/
function isValidHttpPrefix(before) {
  if (!/^https?:\/\//i.test(before)) return false
  if (!/^[\x21-\x7e]+$/.test(before) || before.includes('\\')) return false
  const rest = before.slice(before.indexOf('://') + 3)
  const auth = rest.split(/[/?]/, 1)[0]
  if (!auth || auth.includes('@')) return false
  let parsed
  try { parsed = new URL(before) } catch { return false }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname || parsed.hash) return false
  let portPart = ''
  if (auth.startsWith('[')) {
    const end = auth.indexOf(']')
    if (end < 0 || auth.slice(1, end).includes('%')) return false
    portPart = auth.slice(end + 1)
  } else {
    if (auth.includes('[') || auth.includes(']')) return false
    const colon = auth.indexOf(':')
    const hostInner = colon < 0 ? auth : auth.slice(0, colon)
    portPart = colon < 0 ? '' : auth.slice(colon)
    if (!hostInner || hostInner.length > 253) return false
    const labels = hostInner.split('.')
    if (!labels.every(l => hostLabelRe.test(l))) return false
    const last = labels[labels.length - 1]
    if (/^[0-9]+$/.test(last) || /^0x[0-9a-f]+$/i.test(last)) {
      if (labels.length !== 4 || !labels.every(l => /^(?:0|[1-9][0-9]{0,2})$/.test(l) && Number(l) <= 255))
        return false
    }
  }
  if (portPart) {
    if (!/^:[1-9][0-9]{0,4}$/.test(portPart)) return false
    const port = Number(portPart.slice(1))
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false
  }
  return true
}
function fragment(raw) {
  check(typeof raw === 'string' && raw.length <= 100352,'E_FRAGMENT_FORMAT')
  const [before, after, ...extra] = raw.split('#')
  const query = before.slice(before.indexOf('?')+1).replace(/%([a-f\d]{2})/gi,(_,s)=>String.fromCharCode(parseInt(s,16)))
  check(!before.includes('?') || !/(?:^|[&;?])proof=/i.test(query),'E_QUERY_LEAK_FORBIDDEN')
  check(!extra.length && raw === raw.trim() && !/[\p{C}]/u.test(raw),'E_FRAGMENT_FORMAT')
  let f
  if (after === undefined) {
    f = before
  } else {
    check(before === '' || isValidHttpPrefix(before),'E_FRAGMENT_FORMAT')
    check(after.startsWith('proof='),'E_FRAGMENT_FORMAT')
    f = after.slice(6)
  }
  check(f.length <= 98304,'E_FRAGMENT_TOO_LARGE')
  check(/^v1[zj]\.[A-Za-z0-9_-]+$/.test(f),'E_FRAGMENT_FORMAT')
  return f
}
export function decodeProofFragment(raw) {
  const f = fragment(raw)
  let data = Buffer.from(f.slice(4),'base64url')
  check(data.toString('base64url') === f.slice(4),'E_FRAGMENT_FORMAT')
  if (f.startsWith('v1z.')) {
    let result
    try { result = inflateRawSync(data,{info:true,maxOutputLength:131072}) }
    catch (e) { check(false,e.code === 'ERR_BUFFER_TOO_LARGE' ? 'E_BUNDLE_TOO_LARGE' : 'E_FRAGMENT_FORMAT') }
    check(result.engine.bytesWritten === data.length,'E_FRAGMENT_FORMAT')
    data = result.buffer
  }
  const bundle = strictJsonParse(data,131072)
  check(object(bundle),'E_BUNDLE_FORMAT')
  if (f.startsWith('v1z.')) originalProofs.set(bundle,{bytes:data,fragment:f})
  return bundle
}

export function advanceSeenMask(hwm,mask,seq,seqMax=2048) {
  check([hwm,seq,seqMax].every(Number.isSafeInteger) && hwm >= 0 && hwm <= seqMax &&
    typeof mask === 'bigint' && mask >= 0n && mask <= MASK && seq >= 1 && seq <= seqMax,'E_SEQ_OUT_OF_RANGE')
  if (seq > hwm) return [seq,seq-hwm >= 64 ? 1n : ((mask << BigInt(seq-hwm)) & MASK) | 1n]
  const age = hwm-seq
  check(age < 64,'E_SEQ_TOO_OLD')
  const bit = 1n << BigInt(age)
  check(!(mask & bit),'E_SEQ_REPLAY')
  return [hwm,mask | bit]
}

export const prices = Object.freeze({'/v1/extract':3000,'/v1/verify-domain':4000,'/v1/audit-diff':8000})
export const CALL = 'valun-subcent-call-receipt/1', L402 = 'valun-subcent-l402-receipt/1'
export const SETTLEMENT = 'valun-subcent-tab-settlement/1'
export const TELEMETRY = 'valun-subcent-telemetry-receipt/1'
const VOUCHER = 'valun-subcent-voucher/1'
const tabRails = ['x402','mpp','valun_tab','mcp']
const rails = [...tabRails,'l402']
const protocols = ['http','http402','rest',...rails]
const paymentRails = ['l402-mainnet','l402-testnet','l402-mock','x402-testnet']
const l402PaymentRails = ['l402-mainnet','l402-testnet','l402-mock']
const matches = (v,re) => typeof v === 'string' && re.test(v)
const digest = v => matches(v,/^[0-9a-f]{64}$/)
const key = v => matches(v,/^0[23][0-9a-f]{64}$/)
const signature = v => matches(v,/^[0-9a-f]{130}$/)
const fields = (o,names) => object(o) && Object.keys(o).length === names.length && names.every(k=>Object.hasOwn(o,k))
const route = (path,name) => matches(path,/^\/[A-Za-z0-9_./-]{1,255}$/) && matches(name,/^[A-Za-z0-9_.-]{1,128}$/)
export function checkRoute(path,name,amount) {
  check(route(path,name) && uint(amount) && amount > 0 && (!prices[path] ||
    (amount === prices[path] && name === path.slice(4).replaceAll('-','_'))))
}
export function checkNetwork(network) {
  check(matches(network,/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/),'E_VOUCHER_INVALID')
  check(!/mainnet|^eip155:0*1$|^bip122:000000000019d6689c085ae165831e93$/i.test(network),'E_MAINNET_BLOCKED')
}
const valid = ok => check(ok,'E_VOUCHER_INVALID')
function voucherDigest(v) {
  valid(object(v) && v.schema === VOUCHER)
  const required = ['schema','tab_id','seq','seq_max','endpoint','tool_name','amount_micro','unit',
    'rail','network','expected_schema_sha256','issued_at','payer_pubkey_hex','signature_hex']
  valid(fields(v,required.concat(['tab_cap_micro','action_ref'].filter(k=>Object.hasOwn(v,k)))))
  valid(matches(v.tab_id,/^[ -~]{1,128}$/) && route(v.endpoint,v.tool_name))
  valid(v.unit === 'USD_MICRO' && tabRails.includes(v.rail))
  checkNetwork(v.network)
  check(Number.isInteger(v.seq_max) && v.seq_max <= 1000000,'E_SEQ_OUT_OF_RANGE')
  advanceSeenMask(0,0n,v.seq,v.seq_max)
  valid(uint(v.amount_micro) && v.amount_micro > 0 && uint(v.issued_at))
  valid(!('tab_cap_micro' in v) || (uint(v.tab_cap_micro) && v.tab_cap_micro > 0))
  valid(digest(v.expected_schema_sha256) && (!('action_ref' in v) || digest(v.action_ref)) && key(v.payer_pubkey_hex))
  const {signature_hex,...unsigned} = v
  return blake2b256(cat(VOUCHER,'\0',jcsBytes(unsigned)))
}
export function signVoucher(kp,values) {
  valid(object(values) && !('signature_hex' in values))
  const v = {schema:VOUCHER,seq_max:2048,unit:'USD_MICRO',payer_pubkey_hex:kp.pubkeyHex,...values,signature_hex:null}
  valid(v.payer_pubkey_hex === hex(kp.pubkeyBytes))
  v.signature_hex = hex(schnorrSign(voucherDigest(v),kp.secretBytes,kp.pubkeyBytes))
  return v
}
export function signTabSettle(kp,tabId) {
  check(matches(tabId,/^[ -~]{1,128}$/))
  const payload = {tab_id:tabId,payer_pubkey_hex:kp.pubkeyHex}
  const digest = blake2b256(cat('valun-subcent-tab-settle/1\0',jcsBytes(payload)))
  return {...payload,signature_hex:hex(schnorrSign(digest,kp.secretBytes,kp.pubkeyBytes))}
}
export function verifyTabSettle(body) {
  check(object(body) && Object.keys(body).every(k=>['tab_id','payer_pubkey_hex','signature_hex'].includes(k)))
  check(matches(body.tab_id,/^[ -~]{1,128}$/))
  check(key(body.payer_pubkey_hex) && signature(body.signature_hex),'E_SETTLE_UNAUTHORIZED')
  const digest = blake2b256(cat('valun-subcent-tab-settle/1\0',jcsBytes({
    tab_id:body.tab_id,payer_pubkey_hex:body.payer_pubkey_hex})))
  check(schnorrVerify(Buffer.from(body.signature_hex,'hex'),digest,
    Buffer.from(body.payer_pubkey_hex,'hex')),'E_SETTLE_UNAUTHORIZED')
  return {tabId:body.tab_id,payerPubkeyHex:body.payer_pubkey_hex}
}
export function verifyVoucher(v,expected) {
  const hash = voucherDigest(v)
  valid(v.endpoint === (expected.expectedEndpoint ?? expected.endpoint) &&
    v.tool_name === (expected.expectedToolName ?? expected.toolName) &&
    v.amount_micro === (expected.expectedAmountMicro ?? expected.amountMicro))
  check(signature(v.signature_hex) && schnorrVerify(Buffer.from(v.signature_hex,'hex'),hash,
    Buffer.from(v.payer_pubkey_hex,'hex')),'E_VOUCHER_SIGNATURE')
  check(v.expected_schema_sha256 === (expected.expectedSchemaSha256 ?? expected.schemaSha256),'E_SCHEMA_DRIFT')
  return {...v}
}

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER)
const toSafeInt = x => (x >= -MAX_SAFE && x <= MAX_SAFE) ? Number(x) : x
export function feeMetrics(calls,tickets) {
  check(uint(calls) && uint(tickets))
  const c = BigInt(calls), t = BigInt(tickets), saved = c > t ? c - t : 0n
  return {
    fees_saved_vs_card_30c_micro:toSafeInt(saved*300000n),
    fees_saved_vs_mpp_50c_micro:toSafeInt(saved*500000n),
    gross_card_30c_floor_avoided_micro:toSafeInt(c*300000n),
    gross_mpp_50c_floor_avoided_micro:toSafeInt(c*500000n)
  }
}
const common = ['unit','custody_held_micro','leaked_micro']
const tab = [...common,'tab_id_sha256','calls_count','total_micro','tab_cap_micro']
const hashes = ['action_ref','input_sha256','output_sha256','schema_sha256']
const fees = Object.keys(feeMetrics(0,0))
const metrics = ['gross_micro_calls','gross_volume_micro','tabs_open','tabs_settled','calls_batched_total',
  'retry_loops_killed','replays_blocked','ssrf_blocked','card_30c_floor_micro','mpp_50c_floor_micro',
  'valun_per_call_fee_micro','effective_settlement_tickets']
const bundleCheck = ok => check(ok,'E_BUNDLE_FORMAT')
function checkFees(p,n,t) {
  for (const [k,v] of Object.entries(feeMetrics(n,t)))
    bundleCheck(uint(p[k]) && uint(v) && BigInt(p[k]) === BigInt(v))
}
function checkTelemetry(p) {
  bundleCheck(fields(p,[...common,...metrics,...fees,'calls_by_endpoint','calls_by_protocol','batch_compression']))
  bundleCheck(metrics.every(k=>uint(p[k])))
  const n = BigInt(p.gross_micro_calls), s = BigInt(p.tabs_settled),
    b = BigInt(p.calls_batched_total), o = BigInt(p.tabs_open)
  let volume = 0n
  for (const [counts,allowed] of [[p.calls_by_endpoint,Object.keys(prices)],[p.calls_by_protocol,protocols]]) {
    bundleCheck(object(counts))
    let total = 0n
    for (const [k,v] of Object.entries(counts)) {
      bundleCheck(allowed.includes(k) && uint(v))
      const count = BigInt(v)
      total += count
      if (Object.hasOwn(prices,k)) volume += BigInt(prices[k])*count
    }
    bundleCheck(total === n)
  }
  const l402Calls = Object.hasOwn(p.calls_by_protocol,'l402') ? BigInt(p.calls_by_protocol.l402) : 0n
  const tabCalls = n - l402Calls
  const tickets = o + s + l402Calls
  bundleCheck(tabCalls >= 0n && BigInt(p.gross_volume_micro) === volume && s <= b &&
    b <= tabCalls && b <= s*1000000n && o <= tabCalls-b && tabCalls-b <= o*1000000n)
  bundleCheck(p.batch_compression === b+' -> '+s && BigInt(p.effective_settlement_tickets) === tickets &&
    BigInt(p.valun_per_call_fee_micro) === 0n)
  checkFees(p,n,tickets)
  bundleCheck(BigInt(p.card_30c_floor_micro) === BigInt(p.gross_card_30c_floor_avoided_micro) &&
    BigInt(p.mpp_50c_floor_micro) === BigInt(p.gross_mpp_50c_floor_avoided_micro))
}
const l402Hashes = ['payment_hash','input_sha256','output_sha256','schema_sha256']
function checkL402(p) {
  bundleCheck(fields(p,[...common,...l402Hashes,'endpoint','tool_name','rail','protocol',
    'transport','payment_rail','amount_micro','amount_sats','hold_invoice','created_at']))
  bundleCheck(l402Hashes.every(k=>digest(p[k])))
  bundleCheck(p.rail === 'l402' && p.protocol === 'l402' && ['http','mcp'].includes(p.transport))
  bundleCheck(l402PaymentRails.includes(p.payment_rail) && typeof p.hold_invoice === 'boolean')
  bundleCheck(uint(p.amount_micro) && p.amount_micro > 0 && uint(p.amount_sats) && p.amount_sats > 0 && uint(p.created_at))
  bundleCheck(route(p.endpoint,p.tool_name))
  if (Object.hasOwn(prices,p.endpoint)) {
    bundleCheck(BigInt(p.amount_micro) === BigInt(prices[p.endpoint]) && p.tool_name === p.endpoint.slice(4).replaceAll('-','_'))
  }
}
function checkPayload(schema,p) {
  bundleCheck(object(p) && p.unit === 'USD_MICRO' && p.custody_held_micro === 0 && p.leaked_micro === 0)
  if (schema === TELEMETRY) return checkTelemetry(p)
  if (schema === L402) return checkL402(p)
  const {calls_count:n,total_micro:t,tab_cap_micro:cap,amount_micro:a,endpoint:path} = p
  bundleCheck([n,t,cap].every(uint) && n >= 1 && n <= 1000000 && n <= t && t <= cap && digest(p.tab_id_sha256))
  if (schema === SETTLEMENT) {
    bundleCheck(fields(p,[...tab,...fees,'settlement_tickets','net_settlement_micro','batch_compression','calls_sha256','settled_at']))
    bundleCheck(digest(p.calls_sha256) && uint(p.settled_at) && uint(p.settlement_tickets) &&
      BigInt(p.settlement_tickets) === 1n && uint(p.net_settlement_micro) &&
      BigInt(p.net_settlement_micro) === BigInt(t) && p.batch_compression === BigInt(n)+' -> 1')
    return checkFees(p,n,1)
  }
  const callFields = [...tab,...hashes,'seq','seq_max','endpoint','tool_name',
    'rail','protocol','amount_micro','created_at'].concat(Object.hasOwn(p,'payment_rail') ? ['payment_rail'] : [])
  bundleCheck(schema === CALL && fields(p,callFields))
  if (Object.hasOwn(p,'payment_rail')) bundleCheck(paymentRails.includes(p.payment_rail))
  bundleCheck(hashes.every(k=>digest(p[k])) && [p.seq,p.seq_max,a,p.created_at].every(uint))
  bundleCheck(p.seq >= 1 && p.seq <= p.seq_max && n <= p.seq_max && p.seq_max <= 1000000)
  bundleCheck(tabRails.includes(p.rail) && protocols.includes(p.protocol) && p.protocol !== 'l402' && route(path,p.tool_name))
  const remainder = BigInt(t)-BigInt(a)
  bundleCheck(a > 0 && remainder >= BigInt(n)-1n && (n > 1 || remainder === 0n))
  if (Object.hasOwn(prices,path)) {
    bundleCheck(BigInt(a) === BigInt(prices[path]) && p.tool_name === path.slice(4).replaceAll('-','_'))
    const m = BigInt(n)-1n, excess = remainder/1000n - 3n*m
    bundleCheck(remainder % 1000n === 0n && excess >= 0n && excess/5n + excess%5n <= m)
  }
}
function result(bundle,f) {
  return {ok:true,zero_rpc:true,schema:bundle.schema,bundle,payload:bundle.payload,proof_fragment:f,
    verify_url:'https://valun.tech/verify/#proof='+f,pii_present:false}
}
export function buildReceipt(schema,payload,kp) {
  checkPayload(schema,payload)
  const hash = domainHashJcsSha256(schema,payload)
  const bundle = {schema,payload,evidence_hash:hex(hash),server_pubkey_hex:hex(kp.pubkeyBytes),
    signature_hex:hex(schnorrSign(hash,kp.secretBytes,kp.pubkeyBytes))}
  return result(bundle,encodeProofFragment(bundle))
}
export function verifyReceiptOffline(raw,{expectedServerPubkeyHex}={}) {
  try {
    const f = fragment(raw)
    bundleCheck(f.startsWith('v1z.'))
    const b = decodeProofFragment(f)
    bundleCheck(originalProofs.get(b).bytes.equals(jcsBytes(b)))
    bundleCheck(fields(b,['schema','payload','server_pubkey_hex','evidence_hash','signature_hex']))
    checkPayload(b.schema,b.payload)
    bundleCheck(key(b.server_pubkey_hex) && signature(b.signature_hex) && digest(b.evidence_hash))
    if (expectedServerPubkeyHex != null) bundleCheck(b.server_pubkey_hex === expectedServerPubkeyHex)
    const hash = domainHashJcsSha256(b.schema,b.payload)
    bundleCheck(timingSafeEqual(hash,Buffer.from(b.evidence_hash,'hex')) &&
      schnorrVerify(Buffer.from(b.signature_hex,'hex'),hash,Buffer.from(b.server_pubkey_hex,'hex')))
    return result(b,f)
  } catch (e) {
    if (e.code === 'E_QUERY_LEAK_FORBIDDEN') throw e
    bundleCheck(false)
  }
}
