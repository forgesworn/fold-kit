/**
 * Pure TypeScript FIPS 203 ML-KEM-768 implementation (zero dependencies).
 * Uses 32-bit split Keccak-f[1600] and Montgomery-reduced NTT over Int16Array.
 */

export const ML_KEM_768_EK_BYTES = 1184
export const ML_KEM_768_DK_BYTES = 2400
export const ML_KEM_768_CT_BYTES = 1088
export const ML_KEM_768_SS_BYTES = 32
export const ML_KEM_768_SEED_BYTES = 32

const Q = 3329
const N = 256
const K = 3
const ETA1 = 2
const ETA2 = 2
const DU = 10
const DV = 4
const QINV = -3327 // 16-bit signed
const BARRETT_V = 20159

// --- 32-bit split Keccak-f[1600] (FIPS 202) ---

const RC_LO = new Int32Array([
  0x00000001, 0x00008082, 0x0000808a, 0x80008000 | 0,
  0x0000808b, 0x80000001 | 0, 0x80008081 | 0, 0x00008009,
  0x0000008a, 0x00000088, 0x80008009 | 0, 0x8000000a | 0,
  0x8000808b | 0, 0x0000008b, 0x00008089, 0x00008003,
  0x00008002, 0x00000080, 0x0000800a, 0x8000000a | 0,
  0x80008081 | 0, 0x00008080, 0x80000001 | 0, 0x80008008 | 0,
])
const RC_HI = new Int32Array([
  0x00000000, 0x00000000, 0x80000000 | 0, 0x80000000 | 0,
  0x00000000, 0x00000000, 0x80000000 | 0, 0x80000000 | 0,
  0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x80000000 | 0, 0x80000000 | 0, 0x80000000 | 0,
  0x80000000 | 0, 0x80000000 | 0, 0x00000000, 0x80000000 | 0,
  0x80000000 | 0, 0x80000000 | 0, 0x00000000, 0x80000000 | 0,
])

const RHO = new Uint8Array([
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
])

const PI = new Uint8Array([
  0, 10, 20, 5, 15,
  16, 1, 11, 21, 6,
  7, 17, 2, 12, 22,
  23, 8, 18, 3, 13,
  14, 24, 9, 19, 4,
])

function keccakF1600(sLo: Int32Array, sHi: Int32Array): void {
  const bLo = new Int32Array(25)
  const bHi = new Int32Array(25)
  const cLo = new Int32Array(5)
  const cHi = new Int32Array(5)

  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      cLo[x] = sLo[x] ^ sLo[x + 5] ^ sLo[x + 10] ^ sLo[x + 15] ^ sLo[x + 20]
      cHi[x] = sHi[x] ^ sHi[x + 5] ^ sHi[x + 10] ^ sHi[x + 15] ^ sHi[x + 20]
    }
    for (let x = 0; x < 5; x++) {
      const prev = (x + 4) % 5
      const next = (x + 1) % 5
      const dLo = cLo[prev] ^ ((cLo[next] << 1) | (cHi[next] >>> 31))
      const dHi = cHi[prev] ^ ((cHi[next] << 1) | (cLo[next] >>> 31))
      for (let y = 0; y < 25; y += 5) {
        sLo[y + x] ^= dLo
        sHi[y + x] ^= dHi
      }
    }
    for (let i = 0; i < 25; i++) {
      const r = RHO[i]
      const dst = PI[i]
      const lo = sLo[i]
      const hi = sHi[i]
      if (r === 0) {
        bLo[dst] = lo
        bHi[dst] = hi
      } else if (r === 32) {
        bLo[dst] = hi
        bHi[dst] = lo
      } else if (r < 32) {
        bLo[dst] = (lo << r) | (hi >>> (32 - r))
        bHi[dst] = (hi << r) | (lo >>> (32 - r))
      } else {
        const s = r - 32
        bLo[dst] = (hi << s) | (lo >>> (32 - s))
        bHi[dst] = (lo << s) | (hi >>> (32 - s))
      }
    }
    for (let y = 0; y < 25; y += 5) {
      const l0 = bLo[y], l1 = bLo[y + 1], l2 = bLo[y + 2], l3 = bLo[y + 3], l4 = bLo[y + 4]
      const h0 = bHi[y], h1 = bHi[y + 1], h2 = bHi[y + 2], h3 = bHi[y + 3], h4 = bHi[y + 4]
      sLo[y] = l0 ^ (~l1 & l2)
      sLo[y + 1] = l1 ^ (~l2 & l3)
      sLo[y + 2] = l2 ^ (~l3 & l4)
      sLo[y + 3] = l3 ^ (~l4 & l0)
      sLo[y + 4] = l4 ^ (~l0 & l1)
      sHi[y] = h0 ^ (~h1 & h2)
      sHi[y + 1] = h1 ^ (~h2 & h3)
      sHi[y + 2] = h2 ^ (~h3 & h4)
      sHi[y + 3] = h3 ^ (~h4 & h0)
      sHi[y + 4] = h4 ^ (~h0 & h1)
    }
    sLo[0] ^= RC_LO[round]
    sHi[0] ^= RC_HI[round]
  }
}

class KeccakSponge {
  readonly sLo = new Int32Array(25)
  readonly sHi = new Int32Array(25)
  readonly buf: Uint8Array
  pos = 0
  squeezed = false
  readonly rate: number
  readonly delim: number

  constructor(rate: number, delim: number) {
    this.rate = rate
    this.delim = delim
    this.buf = new Uint8Array(rate)
  }

  private xorBlock(block: Uint8Array, offset: number): void {
    const words = this.rate >> 3
    for (let i = 0; i < words; i++) {
      const o = offset + (i << 3)
      this.sLo[i] ^= block[o] | (block[o + 1] << 8) | (block[o + 2] << 16) | (block[o + 3] << 24)
      this.sHi[i] ^= block[o + 4] | (block[o + 5] << 8) | (block[o + 6] << 16) | (block[o + 7] << 24)
    }
    keccakF1600(this.sLo, this.sHi)
  }

  absorb(input: Uint8Array): void {
    let off = 0
    if (this.pos > 0) {
      const take = Math.min(this.rate - this.pos, input.length)
      this.buf.set(input.subarray(0, take), this.pos)
      this.pos += take
      off += take
      if (this.pos === this.rate) {
        this.xorBlock(this.buf, 0)
        this.pos = 0
      }
    }
    while (off + this.rate <= input.length) {
      this.xorBlock(input, off)
      off += this.rate
    }
    if (off < input.length) {
      const rem = input.length - off
      this.buf.set(input.subarray(off), 0)
      this.pos = rem
    }
  }

  squeeze(out: Uint8Array): void {
    if (!this.squeezed) {
      this.buf.fill(0, this.pos)
      this.buf[this.pos] ^= this.delim
      this.buf[this.rate - 1] ^= 0x80
      this.xorBlock(this.buf, 0)
      this.pos = 0
      this.squeezed = true
    }
    const words = this.rate >> 3
    let outPos = 0
    while (outPos < out.length) {
      if (this.pos === 0) {
        for (let i = 0; i < words; i++) {
          const lo = this.sLo[i]
          const hi = this.sHi[i]
          const o = i << 3
          this.buf[o] = lo & 0xff
          this.buf[o + 1] = (lo >>> 8) & 0xff
          this.buf[o + 2] = (lo >>> 16) & 0xff
          this.buf[o + 3] = (lo >>> 24) & 0xff
          this.buf[o + 4] = hi & 0xff
          this.buf[o + 5] = (hi >>> 8) & 0xff
          this.buf[o + 6] = (hi >>> 16) & 0xff
          this.buf[o + 7] = (hi >>> 24) & 0xff
        }
      }
      const take = Math.min(this.rate - this.pos, out.length - outPos)
      out.set(this.buf.subarray(this.pos, this.pos + take), outPos)
      this.pos += take
      outPos += take
      if (this.pos === this.rate) {
        keccakF1600(this.sLo, this.sHi)
        this.pos = 0
      }
    }
  }

  wipe(): void {
    this.sLo.fill(0)
    this.sHi.fill(0)
    this.buf.fill(0)
  }
}

export function sha3_256(parts: readonly Uint8Array[]): Uint8Array {
  const s = new KeccakSponge(136, 0x06)
  for (const p of parts) s.absorb(p)
  const out = new Uint8Array(32)
  s.squeeze(out)
  s.wipe()
  return out
}

function sha3_512(parts: readonly Uint8Array[]): Uint8Array {
  const s = new KeccakSponge(72, 0x06)
  for (const p of parts) s.absorb(p)
  const out = new Uint8Array(64)
  s.squeeze(out)
  s.wipe()
  return out
}

function shake256_32(parts: readonly Uint8Array[]): Uint8Array {
  const s = new KeccakSponge(136, 0x1f)
  for (const p of parts) s.absorb(p)
  const out = new Uint8Array(32)
  s.squeeze(out)
  s.wipe()
  return out
}

// --- Field & NTT (FIPS 203) ---

const ZETAS_MONT = new Int16Array([
  -1044, -758, -359, -1517, 1493, 1422, 287, 202,
  -171, 622, 1577, 182, 962, -1202, -1474, 1468,
  573, -1325, 264, 383, -829, 1458, -1602, -130,
  -681, 1017, 732, 608, -1542, 411, -205, -1571,
  1223, 652, -552, 1015, -1293, 1491, -282, -1544,
  516, -8, -320, -666, -1618, -1162, 126, 1469,
  -853, -90, -271, 830, 107, -1421, -247, -951,
  -398, 961, -1508, -725, 448, -1065, 677, -1275,
  -1103, 430, 555, 843, -1251, 871, 1550, 105,
  422, 587, 177, -235, -291, -460, 1574, 1653,
  -246, 778, 1159, -147, -777, 1483, -602, 1119,
  -1590, 644, -872, 349, 418, 329, -156, -75,
  817, 1097, 603, 610, 1322, -1285, -1465, 384,
  -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
  -1185, -1530, -1278, 794, -1510, -854, -870, 478,
  -108, -308, 996, 991, 958, -1460, 1522, 1628,
])

function montgomeryReduce(a: number): number {
  const t = ((a << 16) >> 16) * QINV
  const t16 = (t << 16) >> 16
  return (a - t16 * Q) >> 16
}

function barrettReduce(a: number): number {
  const t = ((BARRETT_V * a + (1 << 25)) >> 26) * Q
  return a - t
}

function canonical(a: number): number {
  const r = barrettReduce(a)
  const m1 = r >> 31
  const nonneg = r + (m1 & Q)
  const sub = nonneg - Q
  const m2 = sub >> 31
  return sub + (m2 & Q)
}

function compress(x: number, d: number): number {
  const num = (x << d) + 1664
  return (((num * 1290168) / 4294967296) | 0) & ((1 << d) - 1)
}

function decompress(y: number, d: number): number {
  return ((y * Q + (1 << (d - 1))) >> d) | 0
}

function fqmul(a: number, b: number): number {
  return montgomeryReduce(a * b)
}

function polyNtt(p: Int16Array): void {
  let k = 1
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS_MONT[k++]
      for (let j = start; j < start + len; j++) {
        const t = fqmul(zeta, p[j + len])
        p[j + len] = p[j] - t
        p[j] = p[j] + t
      }
    }
  }
  for (let i = 0; i < N; i++) p[i] = barrettReduce(p[i])
}

function polyInvNttToMont(p: Int16Array): void {
  let k = 127
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS_MONT[k--]
      for (let j = start; j < start + len; j++) {
        const t = p[j]
        p[j] = barrettReduce(t + p[j + len])
        p[j + len] = fqmul(zeta, p[j + len] - t)
      }
    }
  }
  for (let i = 0; i < N; i++) p[i] = fqmul(p[i], 1441)
}

function polyToMont(p: Int16Array): void {
  for (let i = 0; i < N; i++) p[i] = fqmul(p[i], 1353)
}

function polyReduce(p: Int16Array): void {
  for (let i = 0; i < N; i++) p[i] = barrettReduce(p[i])
}

function basemulAddInto(dst: Int16Array, a: Int16Array, b: Int16Array): void {
  for (let i = 0; i < 64; i++) {
    const z = ZETAS_MONT[64 + i]
    const i0 = 4 * i
    let t0 = fqmul(a[i0 + 1], b[i0 + 1])
    t0 = fqmul(t0, z)
    t0 += fqmul(a[i0], b[i0])
    dst[i0] += t0
    dst[i0 + 1] += fqmul(a[i0], b[i0 + 1]) + fqmul(a[i0 + 1], b[i0])

    const i1 = i0 + 2
    let t1 = fqmul(a[i1 + 1], b[i1 + 1])
    t1 = fqmul(t1, -z)
    t1 += fqmul(a[i1], b[i1])
    dst[i1] += t1
    dst[i1 + 1] += fqmul(a[i1], b[i1 + 1]) + fqmul(a[i1 + 1], b[i1])
  }
}

function basemulAcc(a: readonly Int16Array[], b: readonly Int16Array[]): Int16Array {
  const r = new Int16Array(N)
  for (let p = 0; p < a.length; p++) basemulAddInto(r, a[p], b[p])
  polyReduce(r)
  return r
}

function byteEncode12(p: Int16Array, out: Uint8Array, off: number): void {
  for (let i = 0; i < 128; i++) {
    const t0 = canonical(p[2 * i])
    const t1 = canonical(p[2 * i + 1])
    out[off + 3 * i] = t0 & 0xff
    out[off + 3 * i + 1] = ((t0 >> 8) | (t1 << 4)) & 0xff
    out[off + 3 * i + 2] = (t1 >> 4) & 0xff
  }
}

function byteDecode12Checked(src: Uint8Array, off: number, out: Int16Array): boolean {
  let bad = 0
  for (let i = 0; i < 128; i++) {
    const b0 = src[off + 3 * i]
    const b1 = src[off + 3 * i + 1]
    const b2 = src[off + 3 * i + 2]
    const d0 = b0 | ((b1 & 0x0f) << 8)
    const d1 = (b1 >> 4) | (b2 << 4)
    bad |= ((Q - 1) - d0) >>> 31
    bad |= ((Q - 1) - d1) >>> 31
    out[2 * i] = d0
    out[2 * i + 1] = d1
  }
  return bad === 0
}

function byteDecode12Unchecked(src: Uint8Array, off: number, out: Int16Array): void {
  for (let i = 0; i < 128; i++) {
    const b0 = src[off + 3 * i]
    const b1 = src[off + 3 * i + 1]
    const b2 = src[off + 3 * i + 2]
    out[2 * i] = b0 | ((b1 & 0x0f) << 8)
    out[2 * i + 1] = (b1 >> 4) | (b2 << 4)
  }
}

function sampleNtt(rho: Uint8Array, idx1: number, idx2: number): Int16Array {
  const s = new KeccakSponge(168, 0x1f)
  s.absorb(rho)
  s.absorb(new Uint8Array([idx1, idx2]))
  const poly = new Int16Array(N)
  const buf = new Uint8Array(168)
  let ctr = 0
  while (ctr < N) {
    s.squeeze(buf)
    for (let pos = 0; pos + 3 <= 168 && ctr < N; pos += 3) {
      const b0 = buf[pos], b1 = buf[pos + 1], b2 = buf[pos + 2]
      const d1 = b0 | ((b1 & 0x0f) << 8)
      const d2 = (b1 >> 4) | (b2 << 4)
      if (d1 < Q) poly[ctr++] = d1
      if (d2 < Q && ctr < N) poly[ctr++] = d2
    }
  }
  s.wipe()
  return poly
}

function sampleCbd2(sigma: Uint8Array, nonce: number): Int16Array {
  const s = new KeccakSponge(136, 0x1f)
  s.absorb(sigma)
  s.absorb(new Uint8Array([nonce]))
  const buf = new Uint8Array(128)
  s.squeeze(buf)
  s.wipe()
  const poly = new Int16Array(N)
  for (let i = 0; i < 32; i++) {
    const o = 4 * i
    const t = (buf[o] | (buf[o + 1] << 8) | (buf[o + 2] << 16) | (buf[o + 3] << 24)) >>> 0
    let d = t & 0x55555555
    d = (d + ((t >>> 1) & 0x55555555)) >>> 0
    for (let j = 0; j < 8; j++) {
      const a = (d >>> (4 * j)) & 0x3
      const b = (d >>> (4 * j + 2)) & 0x3
      poly[8 * i + j] = a - b
    }
  }
  buf.fill(0)
  return poly
}

function compressU10(p: Int16Array, out: Uint8Array, off: number): void {
  for (let i = 0; i < 64; i++) {
    const t0 = compress(canonical(p[4 * i]), DU)
    const t1 = compress(canonical(p[4 * i + 1]), DU)
    const t2 = compress(canonical(p[4 * i + 2]), DU)
    const t3 = compress(canonical(p[4 * i + 3]), DU)
    out[off + 5 * i] = t0 & 0xff
    out[off + 5 * i + 1] = ((t0 >> 8) | (t1 << 2)) & 0xff
    out[off + 5 * i + 2] = ((t1 >> 6) | (t2 << 4)) & 0xff
    out[off + 5 * i + 3] = ((t2 >> 4) | (t3 << 6)) & 0xff
    out[off + 5 * i + 4] = (t3 >> 2) & 0xff
  }
}

function decompressU10(src: Uint8Array, off: number): Int16Array {
  const r = new Int16Array(N)
  for (let i = 0; i < 64; i++) {
    const b0 = src[off + 5 * i], b1 = src[off + 5 * i + 1], b2 = src[off + 5 * i + 2]
    const b3 = src[off + 5 * i + 3], b4 = src[off + 5 * i + 4]
    r[4 * i] = decompress((b0 | (b1 << 8)) & 0x3ff, DU)
    r[4 * i + 1] = decompress(((b1 >> 2) | (b2 << 6)) & 0x3ff, DU)
    r[4 * i + 2] = decompress(((b2 >> 4) | (b3 << 4)) & 0x3ff, DU)
    r[4 * i + 3] = decompress(((b3 >> 6) | (b4 << 2)) & 0x3ff, DU)
  }
  return r
}

function compressV4(p: Int16Array, out: Uint8Array, off: number): void {
  for (let i = 0; i < 128; i++) {
    const c0 = compress(canonical(p[2 * i]), DV)
    const c1 = compress(canonical(p[2 * i + 1]), DV)
    out[off + i] = c0 | (c1 << 4)
  }
}

function decompressV4(src: Uint8Array, off: number): Int16Array {
  const r = new Int16Array(N)
  for (let i = 0; i < 128; i++) {
    const b = src[off + i]
    r[2 * i] = decompress(b & 0x0f, DV)
    r[2 * i + 1] = decompress(b >> 4, DV)
  }
  return r
}

function polyFromMsg(msg: Uint8Array): Int16Array {
  const r = new Int16Array(N)
  for (let i = 0; i < 32; i++) {
    const byte = msg[i]
    for (let j = 0; j < 8; j++) {
      const bit = (byte >> j) & 1
      r[8 * i + j] = (-bit) & 1665
    }
  }
  return r
}

function polyToMsg(p: Int16Array): Uint8Array {
  const msg = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    let byte = 0
    for (let j = 0; j < 8; j++) {
      byte |= compress(canonical(p[8 * i + j]), 1) << j
    }
    msg[i] = byte
  }
  return msg
}

function ctEq(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return 0
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return (((diff - 1) >>> 8) & 1)
}

function ctSelect32(cond: number, a: Uint8Array, b: Uint8Array): Uint8Array {
  const mask = -cond & 0xff
  const out = new Uint8Array(32)
  for (let i = 0; i < 32; i++) out[i] = (a[i] & mask) | (b[i] & (~mask & 0xff))
  return out
}

export function pureCheckEk(ek: Uint8Array): boolean {
  if (ek.length !== ML_KEM_768_EK_BYTES) return false
  const tmp = new Int16Array(N)
  let ok = true
  for (let i = 0; i < K; i++) ok = byteDecode12Checked(ek, 384 * i, tmp) && ok
  return ok
}

function kpkeEncrypt(ek: Uint8Array, m: Uint8Array, r: Uint8Array): Uint8Array {
  const tHat = [new Int16Array(N), new Int16Array(N), new Int16Array(N)]
  for (let i = 0; i < K; i++) {
    if (!byteDecode12Checked(ek, 384 * i, tHat[i])) throw new Error('invalid ML-KEM-768 encapsulation key')
  }
  const rho = ek.subarray(384 * K)
  const yHat = new Array<Int16Array>(K)
  const e1 = new Array<Int16Array>(K)
  let nonce = 0
  for (let i = 0; i < K; i++) {
    yHat[i] = sampleCbd2(r, nonce++)
    polyNtt(yHat[i])
  }
  for (let i = 0; i < K; i++) e1[i] = sampleCbd2(r, nonce++)
  const e2 = sampleCbd2(r, nonce)

  const ct = new Uint8Array(ML_KEM_768_CT_BYTES)
  for (let i = 0; i < K; i++) {
    const col = [sampleNtt(rho, i, 0), sampleNtt(rho, i, 1), sampleNtt(rho, i, 2)]
    const u = basemulAcc(col, yHat)
    polyInvNttToMont(u)
    for (let j = 0; j < N; j++) u[j] += e1[i][j]
    polyReduce(u)
    compressU10(u, ct, i * 320)
  }
  const v = basemulAcc(tHat, yHat)
  polyInvNttToMont(v)
  const mu = polyFromMsg(m)
  for (let j = 0; j < N; j++) v[j] += e2[j] + mu[j]
  polyReduce(v)
  compressV4(v, ct, K * 320)

  for (const p of yHat) p.fill(0)
  for (const p of e1) p.fill(0)
  e2.fill(0)
  mu.fill(0)
  return ct
}

function kpkeDecrypt(dkPke: Uint8Array, ct: Uint8Array): Uint8Array {
  const uHat = new Array<Int16Array>(K)
  const sHat = [new Int16Array(N), new Int16Array(N), new Int16Array(N)]
  for (let i = 0; i < K; i++) {
    uHat[i] = decompressU10(ct, i * 320)
    polyNtt(uHat[i])
    byteDecode12Unchecked(dkPke, 384 * i, sHat[i])
  }
  const v = decompressV4(ct, K * 320)
  const w = basemulAcc(sHat, uHat)
  polyInvNttToMont(w)
  for (let j = 0; j < N; j++) v[j] -= w[j]
  polyReduce(v)
  const msg = polyToMsg(v)
  for (const p of sHat) p.fill(0)
  w.fill(0)
  v.fill(0)
  return msg
}

export function pureKeygenFromSeed(d: Uint8Array, z: Uint8Array): { ek: Uint8Array; dk: Uint8Array } {
  if (d.length !== 32 || z.length !== 32) throw new Error('ML-KEM-768 seeds must be 32 bytes')
  const gOut = sha3_512([d, new Uint8Array([K])])
  const rho = gOut.subarray(0, 32)
  const sigma = gOut.subarray(32, 64)

  const sHat = new Array<Int16Array>(K)
  const eHat = new Array<Int16Array>(K)
  let nonce = 0
  for (let i = 0; i < K; i++) {
    sHat[i] = sampleCbd2(sigma, nonce++)
    polyNtt(sHat[i])
  }
  for (let i = 0; i < K; i++) {
    eHat[i] = sampleCbd2(sigma, nonce++)
    polyNtt(eHat[i])
  }

  const ek = new Uint8Array(ML_KEM_768_EK_BYTES)
  const dk = new Uint8Array(ML_KEM_768_DK_BYTES)
  for (let i = 0; i < K; i++) {
    const row = [sampleNtt(rho, 0, i), sampleNtt(rho, 1, i), sampleNtt(rho, 2, i)]
    const acc = basemulAcc(row, sHat)
    polyToMont(acc)
    for (let j = 0; j < N; j++) acc[j] += eHat[i][j]
    polyReduce(acc)
    byteEncode12(acc, ek, 384 * i)
    byteEncode12(sHat[i], dk, 384 * i)
  }
  ek.set(rho, 384 * K)

  const h = sha3_256([ek])
  dk.set(ek, 384 * K)
  dk.set(h, 384 * K + ML_KEM_768_EK_BYTES)
  dk.set(z, 384 * K + ML_KEM_768_EK_BYTES + 32)

  gOut.fill(0)
  for (const p of sHat) p.fill(0)
  for (const p of eHat) p.fill(0)
  return { ek, dk }
}

export function pureEncapsDeterministic(ek: Uint8Array, m: Uint8Array): { ct: Uint8Array; ss: Uint8Array } {
  if (m.length !== 32) throw new Error('ML-KEM-768 encapsulation seed must be 32 bytes')
  if (!pureCheckEk(ek)) throw new Error('invalid ML-KEM-768 encapsulation key')
  const h = sha3_256([ek])
  const gOut = sha3_512([m, h])
  const ss = gOut.slice(0, 32)
  const r = gOut.subarray(32, 64)
  const ct = kpkeEncrypt(ek, m, r)
  gOut.fill(0)
  return { ct, ss }
}

export function pureDecaps(dk: Uint8Array, ct: Uint8Array): Uint8Array {
  if (dk.length !== ML_KEM_768_DK_BYTES || ct.length !== ML_KEM_768_CT_BYTES) {
    throw new Error('invalid ML-KEM-768 key or ciphertext length')
  }
  const dkPkeLen = 384 * K
  const ekPke = dk.subarray(dkPkeLen, dkPkeLen + ML_KEM_768_EK_BYTES)
  if (!pureCheckEk(ekPke)) throw new Error('invalid ML-KEM-768 decapsulation key')
  const h = dk.subarray(dkPkeLen + ML_KEM_768_EK_BYTES, dkPkeLen + ML_KEM_768_EK_BYTES + 32)
  if (ctEq(sha3_256([ekPke]), h) !== 1) throw new Error('invalid ML-KEM-768 decapsulation key hash')
  const z = dk.subarray(dkPkeLen + ML_KEM_768_EK_BYTES + 32)

  const mPrime = kpkeDecrypt(dk.subarray(0, dkPkeLen), ct)
  const gOut = sha3_512([mPrime, h])
  const kPrime = gOut.subarray(0, 32)
  const rPrime = gOut.subarray(32, 64)
  const kBar = shake256_32([z, ct])
  const ctPrime = kpkeEncrypt(ekPke, mPrime, rPrime)
  const out = ctSelect32(ctEq(ct, ctPrime), kPrime, kBar)

  mPrime.fill(0)
  gOut.fill(0)
  kBar.fill(0)
  ctPrime.fill(0)
  return out
}
