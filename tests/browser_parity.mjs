// Test-only import map for the unmodified Node verifier in a real browser.
// No signing, networking or receipt validation is implemented in this adapter.
class Bytes extends Uint8Array {
  static from(value, encoding) {
    if (encoding === 'hex') value = Uint8Array.fromHex(value)
    else if (encoding === 'base64url') value = Uint8Array.fromBase64(value, {alphabet: 'base64url'})
    else if (typeof value === 'string') value = new TextEncoder().encode(value)
    return new Bytes(value)
  }
  static alloc(n) { return new Bytes(n) }
  static byteLength(value) { return Bytes.from(value).length }
  static concat(parts) {
    const out = new Bytes(parts.reduce((size, part) => size + part.length, 0))
    let offset = 0
    for (const part of parts) { out.set(part, offset); offset += part.length }
    return out
  }
  toString(encoding) {
    if (encoding === 'hex') return this.toHex()
    if (encoding === 'base64url') return this.toBase64({alphabet: 'base64url', omitPadding: true})
    throw new Error('Unsupported byte encoding')
  }
  equals(other) { return timingSafeEqual(this, other) }
  copy(target, offset, start, end) {
    const part = this.subarray(start, end)
    target.set(part, offset)
    return part.length
  }
  readBigUInt64LE(offset) { return new DataView(this.buffer, this.byteOffset).getBigUint64(offset, true) }
  writeBigUInt64LE(n, offset) { new DataView(this.buffer, this.byteOffset).setBigUint64(offset, n, true) }
}

if (typeof window !== 'undefined') globalThis.Buffer = Bytes

export function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; ++i) diff |= a[i] ^ b[i]
  return diff === 0
}
export function randomBytes() { throw new Error('Unexpected signing operation') }
export function deflateRawSync() { throw new Error('Unexpected proof creation') }

// WebCrypto and DecompressionStream are async. On a cache miss, let the
// current call unwind, wait for the operation, then replay the *same* input.
// A rejection while work is pending never counts as a verifier verdict.
const results = new Map()
let pending
function bridge(key, operation) {
  if (results.has(key)) return results.get(key)
  pending = operation().then(value => results.set(key, value))
  throw new Error('Pending browser operation')
}

export function createHash(algorithm) {
  if (algorithm !== 'sha256') throw new Error('Unsupported hash')
  return {update: input => ({digest: () => bridge('sha256:' + input.toHex(),
    async () => new Bytes(await crypto.subtle.digest('SHA-256', input)))})}
}

export function inflateRawSync(input, {maxOutputLength}) {
  const expanded = bridge('inflate:' + maxOutputLength + ':' + input.toHex(), async () => {
    const reader = new Blob([input]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader()
    const chunks = []
    let size = 0
    try {
      for (;;) {
        const {value, done} = await reader.read()
        if (done) return Bytes.concat(chunks)
        size += value.length
        if (size > maxOutputLength) { await reader.cancel(); return null }
        chunks.push(value)
      }
    } catch (error) {
      if (error instanceof TypeError) return null // malformed stream
      throw error
    }
  })
  if (!expanded) throw new Error('Invalid DEFLATE stream')
  // DecompressionStream rejects trailing bytes and truncated streams.
  return {buffer: expanded, engine: {bytesWritten: input.length}}
}

export async function parity(core, vectors) {
  const canonical = core.jcsBytes({'\ue000': 2, '\u{10000}': 1})
  if (new TextDecoder().decode(canonical) !== '{"\u{10000}":1,"\ue000":2}')
    throw new Error('Expected UTF-16 key order')
  const verdicts = {}
  for (const [name, raw, pin] of vectors) {
    results.clear()
    for (;;) {
      pending = undefined
      try {
        const reply = core.verifyReceiptOffline(raw, {expectedServerPubkeyHex: pin})
        if (!reply.ok || !reply.zero_rpc) throw new Error('Missing offline success flags')
        verdicts[name] = true
      } catch (error) {
        if (!['E_BUNDLE_FORMAT', 'E_QUERY_LEAK_FORBIDDEN'].includes(error.code)) throw error
        verdicts[name] = false
      }
      if (!pending) break
      await pending
      if (results.size > 2) throw new Error('Unexpected extra browser operation')
    }
  }
  return verdicts
}
