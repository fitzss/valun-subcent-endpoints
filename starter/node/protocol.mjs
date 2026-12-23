import { randomBytes } from 'node:crypto'
import { check, object, jcsBytes, strictJsonParse, uint } from './crypto_core.mjs'

const encode = (v,url=false) => jcsBytes(v).toString(url ? 'base64url' : 'base64')
const valid = ok => check(ok,'E_HTTP402_INVALID')
const id = v => typeof v === 'string' && /^[\x21-\x7e]{1,256}$/.test(v) && !/["\\]/.test(v)
const paymentNames = ['payment-signature','authorization','x-valun-voucher','x-mpp-session-id','x-valun-tab-id','x-valun-seq']

export function clientHeaders() {
  return {
    buildTabHeaders(v) {
      return {'X-Valun-Voucher':encode(v),'X-Valun-Tab-Id':v.tab_id,'X-Valun-Seq':String(v.seq)}
    },
    buildX402Headers(v,options={}) {
      const quoteId = typeof options === 'string' ? options : options.quoteId ?? 'local'
      return {'PAYMENT-SIGNATURE':encode({x402Version:2,scheme:'valun-netted',network:v.network,
        quoteId,tabId:v.tab_id,seq:v.seq,voucher:v})}
    },
    buildMppHeaders(v,options={},total) {
      const challenge_id = typeof options === 'string' ? options : options.challengeId ?? 'local'
      const cumulative_micro = total ?? options.cumulativeMicro ?? v.amount_micro
      return {Authorization:'Payment '+encode({voucher:v,challenge_id,seq:v.seq,session_tab_id:v.tab_id,
        amount_micro:v.amount_micro,cumulative_micro},true),'X-MPP-Session-Id':v.tab_id}
    }
  }
}

function decode(token,url=false) {
  valid(typeof token === 'string' && token.length > 0 && token.length <= 32768)
  const raw = Buffer.from(token,url ? 'base64url' : 'base64')
  const canonical = raw.toString('base64')
  const wire = url ? canonical.replaceAll('+','-').replaceAll('/','_') : canonical
  valid(token === wire || token === wire.replace(/=+$/,''))
  const data = strictJsonParse(raw)
  valid(object(data))
  return data
}

function envelope(data,x402) {
  const parts = [data]
  function include(part,name) {
    if (Object.hasOwn(part,name)) {
      valid(object(part[name]))
      parts.push(part[name])
    }
  }
  for (const k of x402 ? ['payload','accepted','extra'] : ['payload','challenge']) include(data,k)
  if (x402) for (const part of parts.slice(1)) include(part,'extra')
  function one(names,required=true) {
    const values = parts.flatMap(p => names.split(' ').filter(k=>Object.hasOwn(p,k)).map(k=>p[k]))
    if (!required && !values.length) return undefined
    valid(values[0] != null && values.every(v=>jcsBytes(v).equals(jcsBytes(values[0]))))
    return values[0]
  }
  const v = one('voucher'), seq = one('seq')
  valid(object(v))
  const network = one('network',x402)
  if (network !== undefined) valid(network === v.network)
  if (x402) {
    const quoteId = one('quoteId quote_id')
    valid(data.x402Version === 2 && id(quoteId) && id(network) && ['valun-netted','exact'].includes(one('scheme')))
    for (const [k,value] of Object.entries({asset:'USD_MICRO',amount:String(v.amount_micro),schemaSha256:v.expected_schema_sha256}))
      valid((one(k,false) ?? value) === value)
    return {protocol:'x402',voucher:v,tab:one('tabId tab_id'),seq,quoteId}
  }
  const challenge_id = one('challenge_id challengeId id'), cumulative_micro = one('cumulative_micro')
  valid(id(challenge_id) && one('amount_micro') === v.amount_micro && uint(cumulative_micro) && cumulative_micro >= v.amount_micro)
  return {protocol:'mpp',voucher:v,tab:one('session_tab_id sessionTabId'),seq,challenge_id,cumulative_micro}
}

export function parsePayment(h) {
  const keys = paymentNames.filter(k=>Object.hasOwn(h,k))
  if (!keys.length) return null
  valid(keys.every(k=>h[k]) && keys.filter(k=>paymentNames.indexOf(k)<3).length === 1)
  let ctx
  if (h['payment-signature']) ctx = envelope(decode(h['payment-signature']),true)
  else if (h.authorization) {
    valid(/^Payment /i.test(h.authorization))
    ctx = envelope(decode(h.authorization.slice(8),true),false)
  } else ctx = {protocol:'valun_tab',voucher:decode(h['x-valun-voucher']),tab:h['x-valun-tab-id'],seq:Number(h['x-valun-seq'])}
  const {tab,seq,voucher:v} = ctx
  valid(typeof tab === 'string' && tab.trim() === tab && v.tab_id === tab && seq === v.seq && uint(seq) && seq > 0)
  valid((h['x-valun-tab-id'] ?? tab) === tab && (h['x-valun-seq'] ?? String(seq)) === String(seq))
  if (h['x-mpp-session-id']) valid(ctx.protocol === 'mpp' && h['x-mpp-session-id'] === tab)
  return ctx
}

export function challenge(url,network,price,cap,pin,details,mpp=false) {
  const token = randomBytes(16).toString('base64url'), amount = String(price)
  const headers = {'X-Valun-Schema-Sha256':pin,'X-Valun-Amount-Micro':amount}
  if (mpp) {
    const request = encode({currency:'USD_MICRO',amount,intent:'session',network},true)
    const fields = {id:token,realm:'valun-subcent',method:'valun',intent:'session',request}
    headers['WWW-Authenticate'] = 'Payment '+Object.entries(fields).map(([k,v])=>k+'="'+v+'"').join(', ')
    headers['X-MPP-Challenge'] = encode(fields,true)
  } else {
    const extra = {quoteId:token,tabSupported:true,maxBatchMicro:cap,schemaSha256:pin}
    const accepts = ['valun-netted','exact'].map(scheme=>({scheme,network,asset:'USD_MICRO',amount,extra}))
    headers['PAYMENT-REQUIRED'] = encode({x402Version:2,resource:{url},accepts})
  }
  return {ok:false,status:402,error_code:'E_PAYMENT_REQUIRED',message:'Payment required',details,
    custody_held_micro:0,leaked_micro:0,headers}
}

export function responseHeaders(ctx,r) {
  const {tab,seq,protocol,quoteId,challenge_id} = ctx
  const {proof_fragment,amount_micro,cumulative_micro,verify_url} = r
  const fields = {seq,amount_micro,cumulative_micro,proof_fragment}
  const h = {'X-Valun-Verify-Url':verify_url,'X-Valun-Proof':proof_fragment,'X-Valun-Tab-Id':tab,
    'X-Valun-Seq':String(seq),'X-Valun-Amount-Micro':String(amount_micro),
    'X-Valun-Cumulative-Micro':String(cumulative_micro),'X-Valun-Schema-Sha256':r.payload.schema_sha256}
  if (protocol === 'x402') h['PAYMENT-RESPONSE'] = encode({...fields,x402Version:2,success:true,quoteId,tabId:tab})
  else if (protocol === 'mpp') h['Payment-Receipt'] = encode({...fields,status:'success',success:true,challenge_id,session_tab_id:tab},true)
  else h['X-Valun-Receipt'] = encode({...fields,status:'success',tab_id:tab},true)
  return h
}
