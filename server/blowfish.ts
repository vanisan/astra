/**
 * Pure TypeScript Blowfish ECB cipher matching Lineage II Chronicle 4 (L2J NewCrypt / BlowfishEngine).
 * Standard Bruce Schneier P-array (18 x uint32) and S-boxes (4 x 256 x uint32) are derived directly
 * from the hexadecimal fractional digits of pi via Machin's formula using BigInt, guaranteeing
 * mathematically exact constants with zero manual table typos.
 */

function arctanInv(x: bigint, scale: bigint): bigint {
  const x2 = x * x;
  let term = scale / x;
  let sum = term;
  let n = 1n;
  while (term !== 0n) {
    term = term / x2;
    const denom = 2n * n + 1n;
    const contrib = term / denom;
    if (contrib === 0n) break;
    if (n % 2n === 1n) sum -= contrib;
    else sum += contrib;
    n += 1n;
  }
  return sum;
}

let cachedInitTables: { p: Uint32Array; s: [Uint32Array, Uint32Array, Uint32Array, Uint32Array] } | null = null;

function getInitialBlowfishTables() {
  if (cachedInitTables) return cachedInitTables;

  // Need 18 + 4*256 = 1042 uint32 words = 4168 bytes = 8336 hex digits (33344 bits).
  // Add generous guard bits (128 bits).
  const totalWords = 18 + 4 * 256;
  const totalBits = BigInt(totalWords * 32 + 128);
  const scale = 1n << totalBits;

  // Machin's formula: pi = 4 * (4 * arctan(1/5) - arctan(1/239))
  const piScaled = 4n * (4n * arctanInv(5n, scale) - arctanInv(239n, scale));
  // Fractional part only (strip integer 3).
  let frac = piScaled - 3n * scale;

  const p = new Uint32Array(18);
  const s: [Uint32Array, Uint32Array, Uint32Array, Uint32Array] = [
    new Uint32Array(256),
    new Uint32Array(256),
    new Uint32Array(256),
    new Uint32Array(256),
  ];

  // Shift out 32 bits at a time from the MSB of frac.
  const mask32 = 0xffffffffn;
  let remainingShift = totalBits - 32n;

  for (let i = 0; i < 18; i++) {
    p[i] = Number((frac >> remainingShift) & mask32);
    remainingShift -= 32n;
  }

  for (let box = 0; box < 4; box++) {
    for (let i = 0; i < 256; i++) {
      s[box][i] = Number((frac >> remainingShift) & mask32);
      remainingShift -= 32n;
    }
  }

  cachedInitTables = { p, s };
  return cachedInitTables;
}

export class L2Blowfish {
  private readonly p: Uint32Array;
  private readonly s0: Uint32Array;
  private readonly s1: Uint32Array;
  private readonly s2: Uint32Array;
  private readonly s3: Uint32Array;

  constructor(key: Uint8Array) {
    if (key.length === 0) {
      throw new Error('Blowfish key cannot be empty');
    }
    const init = getInitialBlowfishTables();
    this.p = new Uint32Array(init.p);
    this.s0 = new Uint32Array(init.s[0]);
    this.s1 = new Uint32Array(init.s[1]);
    this.s2 = new Uint32Array(init.s[2]);
    this.s3 = new Uint32Array(init.s[3]);

    // Standard Blowfish key expansion (big-endian word assembly wrapping around key).
    let keyPos = 0;
    for (let i = 0; i < 18; i++) {
      let data = 0;
      for (let j = 0; j < 4; j++) {
        data = ((data << 8) | (key[keyPos] & 0xff)) >>> 0;
        keyPos = (keyPos + 1) % key.length;
      }
      this.p[i] = (this.p[i] ^ data) >>> 0;
    }

    let l = 0;
    let r = 0;

    for (let i = 0; i < 18; i += 2) {
      [l, r] = this.encryptPair(l, r);
      this.p[i] = l;
      this.p[i + 1] = r;
    }

    const boxes = [this.s0, this.s1, this.s2, this.s3];
    for (let b = 0; b < 4; b++) {
      const box = boxes[b];
      for (let i = 0; i < 256; i += 2) {
        [l, r] = this.encryptPair(l, r);
        box[i] = l;
        box[i + 1] = r;
      }
    }
  }

  private f(x: number): number {
    const a = (x >>> 24) & 0xff;
    const b = (x >>> 16) & 0xff;
    const c = (x >>> 8) & 0xff;
    const d = x & 0xff;
    let y = (this.s0[a] + this.s1[b]) >>> 0;
    y = (y ^ this.s2[c]) >>> 0;
    y = (y + this.s3[d]) >>> 0;
    return y;
  }

  private encryptPair(xl: number, xr: number): [number, number] {
    let l = xl >>> 0;
    let r = xr >>> 0;
    for (let i = 0; i < 16; i++) {
      l = (l ^ this.p[i]) >>> 0;
      r = (r ^ this.f(l)) >>> 0;
      const tmp = l;
      l = r;
      r = tmp;
    }
    const tmp = l;
    l = r;
    r = tmp;
    r = (r ^ this.p[16]) >>> 0;
    l = (l ^ this.p[17]) >>> 0;
    return [l, r];
  }

  private decryptPair(xl: number, xr: number): [number, number] {
    let l = xl >>> 0;
    let r = xr >>> 0;
    for (let i = 17; i > 1; i--) {
      l = (l ^ this.p[i]) >>> 0;
      r = (r ^ this.f(l)) >>> 0;
      const tmp = l;
      l = r;
      r = tmp;
    }
    const tmp = l;
    l = r;
    r = tmp;
    r = (r ^ this.p[1]) >>> 0;
    l = (l ^ this.p[0]) >>> 0;
    return [l, r];
  }

  /**
   * L2J Blowfish ECB encrypt in-place (little-endian 32-bit block words by default, or big-endian for diagnostics).
   */
  public encrypt(buf: Uint8Array, offset = 0, length = buf.length - offset, endian: 'le' | 'be' = 'le'): void {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const little = endian === 'le';
    const end = offset + (length & ~7);
    for (let i = offset; i < end; i += 8) {
      const xl = view.getUint32(i, little);
      const xr = view.getUint32(i + 4, little);
      const [nl, nr] = this.encryptPair(xl, xr);
      view.setUint32(i, nl, little);
      view.setUint32(i + 4, nr, little);
    }
  }

  /**
   * L2J Blowfish ECB decrypt in-place (little-endian 32-bit block words by default, or big-endian for diagnostics).
   */
  public decrypt(buf: Uint8Array, offset = 0, length = buf.length - offset, endian: 'le' | 'be' = 'le'): void {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const little = endian === 'le';
    const end = offset + (length & ~7);
    for (let i = offset; i < end; i += 8) {
      const xl = view.getUint32(i, little);
      const xr = view.getUint32(i + 4, little);
      const [nl, nr] = this.decryptPair(xl, xr);
      view.setUint32(i, nl, little);
      view.setUint32(i + 4, nr, little);
    }
  }
}

/**
 * Append L2J Login Server 4-byte XOR checksum at the end of a padded packet buffer.
 * Total buffer length must be a multiple of 8 bytes (and >= 8).
 */
export function appendChecksum(buf: Uint8Array, offset = 0, size = buf.length - offset): void {
  if (size < 4 || size % 4 !== 0) return;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let chksum = 0;
  const count = size - 4;
  for (let i = 0; i < count; i += 4) {
    chksum = (chksum ^ view.getUint32(offset + i, true)) >>> 0;
  }
  view.setUint32(offset + count, chksum, true);
}

/**
 * Verify L2J Login Server 4-byte XOR checksum.
 */
export function verifyChecksum(buf: Uint8Array, offset = 0, size = buf.length - offset): boolean {
  if (size < 8 || size % 4 !== 0) return false;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let chksum = 0;
  const count = size - 4;
  for (let i = 0; i < count; i += 4) {
    chksum = (chksum ^ view.getUint32(offset + i, true)) >>> 0;
  }
  return chksum === view.getUint32(offset + count, true);
}

/**
 * L2J dynamic XOR pass used by C4/C5 Init packet variant (0x0000c621).
 */
export function encXORPass(buf: Uint8Array, offset: number, size: number, key: number): void {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const stop = offset + size - 8;
  let pos = offset + 4;
  let ecx = key >>> 0;

  while (pos < stop) {
    let edx = view.getUint32(pos, true);
    ecx = (ecx + edx) >>> 0;
    edx = (edx ^ ecx) >>> 0;
    view.setUint32(pos, edx, true);
    pos += 4;
  }
  view.setUint32(pos, ecx, true);
}

/**
 * XOR all complete 32-bit little-endian words in buf[0..byteLength].
 */
export function xorWordsLe(buf: Uint8Array, byteLength = buf.length): number {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let acc = 0;
  const end = byteLength & ~3;
  for (let i = 0; i < end; i += 4) {
    acc = (acc ^ view.getUint32(i, true)) >>> 0;
  }
  return acc;
}

/**
 * Exact Scheme::C4 seal matching w3nder/lineage-rust (crates/l2-net/src/login/cipher.rs):
 * aligned = (len + 7) & ~7; total = aligned + 8; checksum at [aligned..aligned+4], trailing 4 bytes zero.
 */
export function sealC4(
  cipher: L2Blowfish,
  payload: Uint8Array,
  endian: 'le' | 'be' = 'le',
): Buffer {
  const aligned = (payload.length + 7) & ~7;
  const out = Buffer.alloc(aligned + 8, 0);
  out.set(payload, 0);
  const checksum = xorWordsLe(out, aligned);
  out.writeUInt32LE(checksum, aligned);
  cipher.encrypt(out, 0, out.length, endian);
  return out;
}

/**
 * Exact Scheme::C4 open matching w3nder/lineage-rust (crates/l2-net/src/login/cipher.rs):
 * decrypts 8-byte blocks, verifies xor_words(&out[..len-4]) == 0, strips trailing 8 bytes.
 */
export function openC4(
  cipher: L2Blowfish,
  encrypted: Uint8Array,
  endian: 'le' | 'be' = 'le',
): { ok: boolean; checksumOk: boolean; body: Buffer } {
  if (encrypted.length === 0 || encrypted.length % 8 !== 0) {
    return { ok: false, checksumOk: false, body: Buffer.alloc(0) };
  }
  const out = Buffer.from(encrypted);
  cipher.decrypt(out, 0, out.length, endian);
  const checksumOk = xorWordsLe(out, out.length - 4) === 0;
  const body = out.subarray(0, out.length - 8);
  return { ok: true, checksumOk, body };
}
