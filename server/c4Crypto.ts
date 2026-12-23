import crypto from 'node:crypto';
import { L2Blowfish } from './blowfish.ts';

export type BlowfishKeyPreset = 'il_16' | 'c4_20' | 'c4_21' | 'c1_21';

export const BLOWFISH_KEY_PRESETS: Record<BlowfishKeyPreset, Buffer> = {
  // Standard L2J C4/C5/Interlude static key (16 bytes)
  il_16: Buffer.from([
    0x6b, 0x60, 0xcb, 0x5b, 0x82, 0xce, 0x90, 0xb1,
    0xcc, 0x2b, 0x6c, 0x55, 0x6c, 0x6c, 0x6c, 0x6c,
  ]),
  // Classic C4 static key without trailing null byte (20 bytes: _;5.]94-31==-%xT!^[$)
  c4_20: Buffer.from([
    0x5f, 0x3b, 0x35, 0x2e, 0x5d, 0x39, 0x34, 0x2d,
    0x33, 0x31, 0x3d, 0x3d, 0x2d, 0x25, 0x78, 0x54,
    0x21, 0x5e, 0x5b, 0x24,
  ]),
  // Classic C4 static key with trailing null byte (21 bytes)
  c4_21: Buffer.from([
    0x5f, 0x3b, 0x35, 0x2e, 0x5d, 0x39, 0x34, 0x2d,
    0x33, 0x31, 0x3d, 0x3d, 0x2d, 0x25, 0x78, 0x54,
    0x21, 0x5e, 0x5b, 0x24, 0x00,
  ]),
  // Early C1/C2 static key (21 bytes: [;'.]94-31==-%&@!^+] + \0)
  c1_21: Buffer.from([
    0x5b, 0x3b, 0x27, 0x2e, 0x5d, 0x39, 0x34, 0x2d,
    0x33, 0x31, 0x3d, 0x3d, 0x2d, 0x25, 0x26, 0x40,
    0x21, 0x5e, 0x2b, 0x5d, 0x00,
  ]),
};

/**
 * Default static Blowfish key used by w3nder/lineage-rust (C4_KEY, 21 bytes).
 */
export const C4_STATIC_BLOWFISH_KEY = BLOWFISH_KEY_PRESETS.c4_21;

export function getBlowfishKeyByPreset(preset: BlowfishKeyPreset): Buffer {
  return BLOWFISH_KEY_PRESETS[preset] || BLOWFISH_KEY_PRESETS.c4_21;
}

/**
 * Exact L2J RSA public key modulus scrambling applied to the 128-byte modulus in the Init packet.
 */
export function scrambleModulus(modulus: Buffer): Buffer {
  const out = Buffer.from(modulus);
  // Step 1: swap 0x00..0x03 with 0x4d..0x50
  for (let i = 0; i < 4; i++) {
    const tmp = out[i];
    out[i] = out[0x4d + i];
    out[0x4d + i] = tmp;
  }
  // Step 2: first 0x40 bytes ^= last 0x40 bytes
  for (let i = 0; i < 0x40; i++) {
    out[i] ^= out[0x40 + i];
  }
  // Step 3: bytes 0x0d..0x10 ^= bytes 0x34..0x37
  for (let i = 0; i < 4; i++) {
    out[0x0d + i] ^= out[0x34 + i];
  }
  // Step 4: last 0x40 bytes ^= first 0x40 bytes
  for (let i = 0; i < 0x40; i++) {
    out[0x40 + i] ^= out[i];
  }
  return out;
}

/**
 * Inverse of scrambleModulus (used by diagnostic client and tests).
 */
export function unscrambleModulus(scrambled: Buffer): Buffer {
  const out = Buffer.from(scrambled);
  for (let i = 0; i < 0x40; i++) {
    out[0x40 + i] ^= out[i];
  }
  for (let i = 0; i < 4; i++) {
    out[0x0d + i] ^= out[0x34 + i];
  }
  for (let i = 0; i < 0x40; i++) {
    out[i] ^= out[0x40 + i];
  }
  for (let i = 0; i < 4; i++) {
    const tmp = out[i];
    out[i] = out[0x4d + i];
    out[0x4d + i] = tmp;
  }
  return out;
}

export interface ServerRsaKeyPair {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  rawModulus: Buffer; // 128 bytes big-endian
  scrambledModulus: Buffer; // 128 bytes scrambled for L2 Init packet
  fingerprint: string;
}

let cachedRsa: ServerRsaKeyPair | null = null;

export function getServerRsaKeyPair(): ServerRsaKeyPair {
  if (cachedRsa) return cachedRsa;
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 1024,
    publicExponent: 65537,
  });

  const jwk = publicKey.export({ format: 'jwk' });
  const nBytes = Buffer.from(jwk.n as string, 'base64url');
  const rawModulus = Buffer.alloc(128, 0);
  if (nBytes.length <= 128) {
    nBytes.copy(rawModulus, 128 - nBytes.length);
  } else {
    nBytes.subarray(nBytes.length - 128).copy(rawModulus, 0);
  }

  const scrambledModulus = scrambleModulus(rawModulus);
  const fingerprint = crypto.createHash('sha256').update(rawModulus).digest('hex').slice(0, 16);

  cachedRsa = { privateKey, publicKey, rawModulus, scrambledModulus, fingerprint };
  return cachedRsa;
}

/**
 * Decrypt a 128-byte RSA_NO_PADDING block sent inside RequestAuthLogin (0x00).
 */
export function decryptLoginRsaBlock(rsaPair: ServerRsaKeyPair, encrypted128: Buffer): Buffer {
  return crypto.privateDecrypt(
    {
      key: rsaPair.privateKey,
      padding: crypto.constants.RSA_NO_PADDING,
    },
    encrypted128,
  );
}

/**
 * Extract null-terminated ASCII login and password from decrypted C4 RequestAuthLogin RSA block.
 * Standard L2 C4 layout:
 * - bytes 0x5e..0x6b (14 bytes): username (null-terminated)
 * - bytes 0x6c..0x7b (16 bytes): password (null-terminated)
 */
export function extractCredentialsFromRsaBlock(decrypted: Buffer): { login: string; password: string } {
  const readCString = (buf: Buffer, start: number, maxLen: number): string => {
    const end = Math.min(buf.length, start + maxLen);
    let zeroIdx = end;
    for (let i = start; i < end; i++) {
      if (buf[i] === 0) {
        zeroIdx = i;
        break;
      }
    }
    return buf.subarray(start, zeroIdx).toString('utf8').trim();
  };

  let login = readCString(decrypted, 0x5e, 14);
  let password = readCString(decrypted, 0x6c, 16);

  // Fallback for newer C4/C5 clients (offset shifted by +0/+2 when PKCS padding is absent)
  if (!login) {
    const altLogin = readCString(decrypted, 0x62, 14);
    const altPass = readCString(decrypted, 0x70, 16);
    if (altLogin) {
      login = altLogin;
      password = altPass;
    }
  }

  // Fallback for simplified clients packing at byte 0x00
  if (!login) {
    const simpleLogin = readCString(decrypted, 0x00, 14);
    const simplePass = readCString(decrypted, 0x0e, 16);
    if (simpleLogin && /^[a-zA-Z0-9_.-]{1,14}$/.test(simpleLogin)) {
      login = simpleLogin;
      password = simplePass;
    }
  }

  return { login, password };
}

/**
 * L2 C4 Game Server stream XOR cipher matching w3nder/lineage-rust GameCrypt::from_key_packet.
 * Derives the 8-byte key from a 32-bit seed:
 *   key[0..4] = seed (LE)
 *   key[4..8] = (seed & 0x80000000) !== 0 ? 0xffffffff : 0x87546ca1 (LE)
 * Advances the key as a little-endian 64-bit wrapping integer.
 */
export class L2GameXorCrypt {
  private readonly seed: number;
  private readonly inKey: Uint8Array;
  private readonly outKey: Uint8Array;
  private enabled = false;

  constructor(seed?: number) {
    this.seed = seed !== undefined ? seed >>> 0 : crypto.randomInt(1, 0x7fffffff) >>> 0;
    const tail = (this.seed & 0x80000000) !== 0 ? 0xffffffff : 0x87546ca1;
    const initial = Buffer.alloc(8);
    initial.writeUInt32LE(this.seed, 0);
    initial.writeUInt32LE(tail >>> 0, 4);
    this.inKey = new Uint8Array(initial);
    this.outKey = new Uint8Array(initial);
  }

  public getSeed(): number {
    return this.seed;
  }

  public getKeyCopy(): Buffer {
    return Buffer.from(this.outKey);
  }

  public enable(): void {
    this.enabled = true;
  }

  public decrypt(buf: Uint8Array): void {
    if (!this.enabled) return;
    let temp = 0;
    for (let i = 0; i < buf.length; i++) {
      const cipherByte = buf[i] & 0xff;
      buf[i] = (cipherByte ^ this.inKey[i & 7] ^ temp) & 0xff;
      temp = cipherByte;
    }
    this.rollKey(this.inKey, buf.length);
  }

  public encrypt(buf: Uint8Array): void {
    if (!this.enabled) return;
    let temp = 0;
    for (let i = 0; i < buf.length; i++) {
      const plainByte = buf[i] & 0xff;
      temp = (plainByte ^ this.outKey[i & 7] ^ temp) & 0xff;
      buf[i] = temp;
    }
    this.rollKey(this.outKey, buf.length);
  }

  private rollKey(key: Uint8Array, size: number): void {
    const view = new DataView(key.buffer, key.byteOffset, 8);
    const val = (view.getBigUint64(0, true) + BigInt(size)) & 0xffffffffffffffffn;
    view.setBigUint64(0, val, true);
  }
}

export function createStaticLoginCipher(preset: BlowfishKeyPreset = 'c4_21'): L2Blowfish {
  return new L2Blowfish(getBlowfishKeyByPreset(preset));
}

/**
 * Secure password hashing via scrypt with random 16-byte salt.
 */
export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, hexKey] = parts;
  if (!salt || !hexKey) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(hexKey, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}
