/**
 * Browser-side Lineage II Chronicle 4 (Protocol 656) binary WebSocket client.
 * Performs the genuine C4 Login & Game handshake:
 * - Parses Init (0x00) and unscrambles the 128-byte RSA-1024 modulus
 * - Encrypts packets with Blowfish ECB (exact pi-derived tables) + XOR checksum
 * - Encrypts credentials with BigInt RSA modPow (exponent 65537)
 * - Switches to Game Server XOR stream cipher after ProtocolVersion (656) -> KeyPacket
 */

const C4_STATIC_BLOWFISH_KEY = new Uint8Array([
  0x5f, 0x3b, 0x35, 0x2e, 0x5d, 0x39, 0x34, 0x2d,
  0x33, 0x31, 0x3d, 0x3d, 0x2d, 0x25, 0x78, 0x54,
  0x21, 0x5e, 0x5b, 0x24, 0x00,
]);

function arctanInv(x: bigint, scale: bigint): bigint {
  const x2 = x * x;
  let term = scale / x;
  let sum = term;
  let n = 1n;
  while (term !== 0n) {
    term = term / x2;
    const contrib = term / (2n * n + 1n);
    if (contrib === 0n) break;
    if (n % 2n === 1n) sum -= contrib;
    else sum += contrib;
    n += 1n;
  }
  return sum;
}

let cachedPi: { p: Uint32Array; s: [Uint32Array, Uint32Array, Uint32Array, Uint32Array] } | null = null;

function getInitTables() {
  if (cachedPi) return cachedPi;
  const totalWords = 18 + 4 * 256;
  const totalBits = BigInt(totalWords * 32 + 128);
  const scale = 1n << totalBits;
  const piScaled = 4n * (4n * arctanInv(5n, scale) - arctanInv(239n, scale));
  const frac = piScaled - 3n * scale;
  const p = new Uint32Array(18);
  const s: [Uint32Array, Uint32Array, Uint32Array, Uint32Array] = [
    new Uint32Array(256),
    new Uint32Array(256),
    new Uint32Array(256),
    new Uint32Array(256),
  ];
  const mask32 = 0xffffffffn;
  let shift = totalBits - 32n;
  for (let i = 0; i < 18; i++) {
    p[i] = Number((frac >> shift) & mask32);
    shift -= 32n;
  }
  for (let b = 0; b < 4; b++) {
    for (let i = 0; i < 256; i++) {
      s[b][i] = Number((frac >> shift) & mask32);
      shift -= 32n;
    }
  }
  cachedPi = { p, s };
  return cachedPi;
}

class ClientBlowfish {
  private p: Uint32Array;
  private s0: Uint32Array;
  private s1: Uint32Array;
  private s2: Uint32Array;
  private s3: Uint32Array;

  constructor(key: Uint8Array) {
    const t = getInitTables();
    this.p = new Uint32Array(t.p);
    this.s0 = new Uint32Array(t.s[0]);
    this.s1 = new Uint32Array(t.s[1]);
    this.s2 = new Uint32Array(t.s[2]);
    this.s3 = new Uint32Array(t.s[3]);
    let pos = 0;
    for (let i = 0; i < 18; i++) {
      let data = 0;
      for (let j = 0; j < 4; j++) {
        data = ((data << 8) | key[pos]) >>> 0;
        pos = (pos + 1) % key.length;
      }
      this.p[i] = (this.p[i] ^ data) >>> 0;
    }
    let l = 0;
    let r = 0;
    for (let i = 0; i < 18; i += 2) {
      [l, r] = this.encPair(l, r);
      this.p[i] = l;
      this.p[i + 1] = r;
    }
    const boxes = [this.s0, this.s1, this.s2, this.s3];
    for (let b = 0; b < 4; b++) {
      for (let i = 0; i < 256; i += 2) {
        [l, r] = this.encPair(l, r);
        boxes[b][i] = l;
        boxes[b][i + 1] = r;
      }
    }
  }

  private f(x: number): number {
    let y = (this.s0[(x >>> 24) & 0xff] + this.s1[(x >>> 16) & 0xff]) >>> 0;
    y = (y ^ this.s2[(x >>> 8) & 0xff]) >>> 0;
    return (y + this.s3[x & 0xff]) >>> 0;
  }

  private encPair(xl: number, xr: number): [number, number] {
    let l = xl >>> 0;
    let r = xr >>> 0;
    for (let i = 0; i < 16; i++) {
      l = (l ^ this.p[i]) >>> 0;
      r = (r ^ this.f(l)) >>> 0;
      [l, r] = [r, l];
    }
    [l, r] = [r, l];
    r = (r ^ this.p[16]) >>> 0;
    l = (l ^ this.p[17]) >>> 0;
    return [l, r];
  }

  private decPair(xl: number, xr: number): [number, number] {
    let l = xl >>> 0;
    let r = xr >>> 0;
    for (let i = 17; i > 1; i--) {
      l = (l ^ this.p[i]) >>> 0;
      r = (r ^ this.f(l)) >>> 0;
      [l, r] = [r, l];
    }
    [l, r] = [r, l];
    r = (r ^ this.p[1]) >>> 0;
    l = (l ^ this.p[0]) >>> 0;
    return [l, r];
  }

  encrypt(buf: Uint8Array, endian: 'le' | 'be' = 'le'): void {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const little = endian === 'le';
    for (let i = 0; i + 8 <= buf.length; i += 8) {
      const [nl, nr] = this.encPair(view.getUint32(i, little), view.getUint32(i + 4, little));
      view.setUint32(i, nl, little);
      view.setUint32(i + 4, nr, little);
    }
  }

  decrypt(buf: Uint8Array, endian: 'le' | 'be' = 'le'): void {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const little = endian === 'le';
    for (let i = 0; i + 8 <= buf.length; i += 8) {
      const [nl, nr] = this.decPair(view.getUint32(i, little), view.getUint32(i + 4, little));
      view.setUint32(i, nl, little);
      view.setUint32(i + 4, nr, little);
    }
  }
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function appendChecksum(buf: Uint8Array): void {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let sum = 0;
  for (let i = 0; i < buf.length - 4; i += 4) {
    sum = (sum ^ view.getUint32(i, true)) >>> 0;
  }
  view.setUint32(buf.length - 4, sum, true);
}

function xorWordsLeClient(buf: Uint8Array, byteLength: number): number {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let acc = 0;
  const end = byteLength & ~3;
  for (let i = 0; i < end; i += 4) {
    acc = (acc ^ view.getUint32(i, true)) >>> 0;
  }
  return acc;
}

function sealC4Client(bf: ClientBlowfish, payload: Uint8Array, endian: 'le' | 'be'): Uint8Array {
  const aligned = (payload.length + 7) & ~7;
  const out = new Uint8Array(aligned + 8);
  out.set(payload, 0);
  const checksum = xorWordsLeClient(out, aligned);
  new DataView(out.buffer).setUint32(aligned, checksum, true);
  bf.encrypt(out, endian);
  return out;
}

function unscrambleModulus(scrambled: Uint8Array): Uint8Array {
  const out = new Uint8Array(scrambled);
  for (let i = 0; i < 0x40; i++) out[0x40 + i] ^= out[i];
  for (let i = 0; i < 4; i++) out[0x0d + i] ^= out[0x34 + i];
  for (let i = 0; i < 0x40; i++) out[i] ^= out[0x40 + i];
  for (let i = 0; i < 4; i++) {
    const tmp = out[i];
    out[i] = out[0x4d + i];
    out[0x4d + i] = tmp;
  }
  return out;
}

function decXORPass(buf: Uint8Array): void {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const stop = 4;
  let pos = buf.length - 12;
  let ecx = view.getUint32(buf.length - 8, true);
  while (pos >= stop) {
    let edx = view.getUint32(pos, true);
    edx = (edx ^ ecx) >>> 0;
    ecx = (ecx - edx) >>> 0;
    view.setUint32(pos, edx, true);
    pos -= 4;
  }
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let res = 0n;
  for (const b of bytes) {
    res = (res << 8n) | BigInt(b);
  }
  return res;
}

function bigIntTo128Bytes(n: bigint): Uint8Array {
  const out = new Uint8Array(128);
  let v = n;
  for (let i = 127; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function frame(payload: Uint8Array): ArrayBuffer {
  const out = new Uint8Array(2 + payload.length);
  const view = new DataView(out.buffer);
  view.setUint16(0, out.length, true);
  out.set(payload, 2);
  return out.buffer;
}

function encodeUtf16LeZ(text: string): Uint8Array {
  const out = new Uint8Array((text.length + 1) * 2);
  const view = new DataView(out.buffer);
  for (let i = 0; i < text.length; i++) {
    view.setUint16(i * 2, text.charCodeAt(i), true);
  }
  return out;
}

function readUtf16LeZ(view: DataView, start: number): [string, number] {
  let s = '';
  let off = start;
  while (off + 1 < view.byteLength) {
    const ch = view.getUint16(off, true);
    off += 2;
    if (ch === 0) break;
    s += String.fromCharCode(ch);
  }
  return [s, off];
}

class ClientGameXor {
  private inKey: Uint8Array;
  private outKey: Uint8Array;

  constructor(key8: Uint8Array) {
    this.inKey = new Uint8Array(key8);
    this.outKey = new Uint8Array(key8);
  }

  decrypt(buf: Uint8Array): void {
    let temp = 0;
    for (let i = 0; i < buf.length; i++) {
      const t2 = buf[i];
      buf[i] = (t2 ^ this.inKey[i & 7] ^ temp) & 0xff;
      temp = t2;
    }
    this.roll(this.inKey, buf.length);
  }

  encrypt(buf: Uint8Array): void {
    let temp = 0;
    for (let i = 0; i < buf.length; i++) {
      const t2 = buf[i];
      temp = (t2 ^ this.outKey[i & 7] ^ temp) & 0xff;
      buf[i] = temp;
    }
    this.roll(this.outKey, buf.length);
  }

  private roll(key: Uint8Array, size: number): void {
    const view = new DataView(key.buffer, key.byteOffset, 8);
    const val = (view.getBigUint64(0, true) + BigInt(size)) & 0xffffffffffffffffn;
    view.setBigUint64(0, val, true);
  }
}

export interface LobbyCharacter {
  slot: number;
  name: string;
  objId: number;
  sex: number;
  race: number;
  classId: number;
  level: number;
  hp: number;
  maxHp: number;
  mp: number;
  maxMp: number;
  x: number;
  y: number;
  z: number;
}

export interface ServerEntry {
  id: number;
  ip: string;
  port: number;
  online: number;
  maxPlayers: number;
  isOnline: boolean;
}

export interface ClientStepLog {
  ts: string;
  stage: 'LOGIN' | 'GAME' | 'INFO' | 'ERR';
  text: string;
}

export interface GameSessionBridge {
  sendCreateCharacter: (name: string, race: number, sex: number, classId: number) => void;
  sendDeleteCharacter: (slot: number) => void;
  sendSelectCharacter: (slot: number) => void;
  sendEnterWorld: () => void;
  sendChat: (text: string, shout?: boolean) => void;
  logout: () => void;
}

export function getWsUrl(path: string): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}${path}`;
}

export async function runC4LoginAndConnectGame(params: {
  username: string;
  password: string;
  onLog: (entry: ClientStepLog) => void;
  onServerList: (servers: ServerEntry[]) => void;
  onCharacters: (chars: LobbyCharacter[]) => void;
  onEnteredWorld: (char: LobbyCharacter) => void;
  onWorldChat: (sender: string, type: number, text: string) => void;
  onClosed: (reason: string) => void;
}): Promise<GameSessionBridge> {
  const push = (stage: ClientStepLog['stage'], text: string) => {
    params.onLog({ ts: new Date().toLocaleTimeString('uk-UA'), stage, text });
  };

  // Fetch active server Blowfish key, endianness & initFormat so the built-in test client stays synced with Settings.
  let bfKey: Uint8Array = C4_STATIC_BLOWFISH_KEY;
  let bfEndian: 'le' | 'be' = 'le';
  let initFormat: 'c4_killer' | 'c4_785a' | 'c4_c621' = 'c4_killer';
  try {
    const infoRes = await fetch('/api/gateway/info');
    if (infoRes.ok) {
      const infoJson = (await infoRes.json()) as {
        initFormat?: 'c4_killer' | 'c4_785a' | 'c4_c621';
        crypto?: { blowfishKeyHex?: string; blowfishEndian?: 'le' | 'be' };
      };
      if (infoJson.initFormat) initFormat = infoJson.initFormat;
      if (infoJson.crypto?.blowfishKeyHex) bfKey = hexToBytes(infoJson.crypto.blowfishKeyHex);
      if (infoJson.crypto?.blowfishEndian === 'be') bfEndian = 'be';
    }
  } catch {
    // Fall back to built-in default key
  }

  const keys = await new Promise<{
    loginOk1: number;
    loginOk2: number;
    playOk1: number;
    playOk2: number;
  }>((resolve, reject) => {
    const loginUrl = getWsUrl('/ws/login');
    push('LOGIN', `Відкриття WSS з'єднання: ${loginUrl}`);
    const ws = new WebSocket(loginUrl);
    ws.binaryType = 'arraybuffer';
    const bf = new ClientBlowfish(bfKey);
    const useKillerScheme = initFormat === 'c4_killer';
    let sessionId = 0;
    let modulusN = 0n;
    let loginOk1 = 0;
    let loginOk2 = 0;
    let settled = false;

    const sendEnc = (payload: Uint8Array) => {
      if (useKillerScheme) {
        ws.send(frame(sealC4Client(bf, payload, bfEndian)));
        return;
      }
      const paddedLen = Math.ceil((payload.length + 4) / 8) * 8;
      const block = new Uint8Array(paddedLen);
      block.set(payload, 0);
      appendChecksum(block);
      bf.encrypt(block, bfEndian);
      ws.send(frame(block));
    };

    const timeout = window.setTimeout(() => {
      if (!settled) {
        settled = true;
        ws.close();
        reject(new Error('Таймаут відповіді Login Server.'));
      }
    }, 10000);

    ws.onerror = () => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        reject(new Error('Помилка WebSocket при підключенні до /ws/login.'));
      }
    };

    ws.onmessage = (ev) => {
      const raw = new Uint8Array(ev.data as ArrayBuffer);
      if (raw.length < 3) return;
      const payload = raw.slice(2);

      // First message from server is Init (0x00)
      if (sessionId === 0) {
        if (payload.length === 9 && payload[0] === 0x00) {
          // Exact w3nder/lineage-rust C4 (L2Killer) plaintext 9-byte Init
          const v = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
          sessionId = v.getInt32(1, true);
          const proto = v.getInt32(5, true);
          push('LOGIN', `Отримано Init (0x00, 9B plaintext): sessionId=${sessionId}, protocol=${proto}.`);

          const reqAuth = new Uint8Array(32);
          const enc = new TextEncoder();
          reqAuth[0] = 0x00;
          reqAuth.set(enc.encode(params.username.trim()).slice(0, 14), 1);
          reqAuth.set(enc.encode(params.password).slice(0, 16), 15);
          reqAuth[31] = 8;
          sendEnc(reqAuth);
          push('LOGIN', `Відправлено RequestAuthLogin (0x00, 32B Scheme::C4) для «${params.username.trim()}».`);
          return;
        }

        if (payload.length % 8 !== 0) {
          settled = true;
          clearTimeout(timeout);
          ws.close();
          reject(new Error(`Init payload не кратний 8 байтам (${payload.length}B)`));
          return;
        }
        const initCopy = new Uint8Array(payload);
        bf.decrypt(initCopy, bfEndian);
        const view = new DataView(initCopy.buffer);
        const protoPeek = view.getUint32(5, true);
        if (protoPeek === 0x0000c621 || initCopy.length > 152) {
          decXORPass(initCopy);
        }
        const v2 = new DataView(initCopy.buffer);
        sessionId = v2.getInt32(1, true);
        const proto = v2.getUint32(5, true);
        const scrambled = initCopy.slice(9, 137);
        const rawMod = unscrambleModulus(scrambled);
        modulusN = bytesToBigInt(rawMod);
        push('LOGIN', `Отримано Init (0x00, ${payload.length}B): sessionId=${sessionId}, proto=0x${proto.toString(16)}, RSA-1024 розшифровано.`);

        // Send RequestGGAuth (0x07)
        const gg = new Uint8Array(5);
        const gv = new DataView(gg.buffer);
        gg[0] = 0x07;
        gv.setInt32(1, sessionId, true);
        sendEnc(gg);
        push('LOGIN', 'Відправлено RequestGGAuth (0x07).');
        return;
      }

      const dec = new Uint8Array(payload);
      bf.decrypt(dec, bfEndian);
      if (useKillerScheme) {
        const chkOk = xorWordsLeClient(dec, dec.length - 4) === 0;
        if (!chkOk) {
          push('ERR', 'Попередження: невірний checksum Scheme::C4 від сервера.');
        }
      }
      const dv = new DataView(dec.buffer);
      const op = dec[0];

      if (op === 0x0b) {
        push('LOGIN', 'Отримано GGAuth (0x0b). Шифруємо логін і пароль через RSA-1024...');
        const block = new Uint8Array(128);
        const enc = new TextEncoder();
        const uBytes = enc.encode(params.username.trim());
        const pBytes = enc.encode(params.password);
        block.set(uBytes.slice(0, 13), 0x5e);
        block.set(pBytes.slice(0, 15), 0x6c);
        const crypted = bigIntTo128Bytes(modPow(bytesToBigInt(block), 65537n, modulusN));
        const reqAuth = new Uint8Array(1 + 128 + 16);
        reqAuth[0] = 0x00;
        reqAuth.set(crypted, 1);
        sendEnc(reqAuth);
        push('LOGIN', `Відправлено RequestAuthLogin (0x00) для «${params.username.trim()}».`);
      } else if (op === 0x03) {
        loginOk1 = dv.getInt32(1, true);
        loginOk2 = dv.getInt32(5, true);
        push('LOGIN', `Отримано LoginOk (0x03): sessionKey1=(${loginOk1}, ${loginOk2}).`);
        const reqList = new Uint8Array(10);
        const rv = new DataView(reqList.buffer);
        reqList[0] = 0x05;
        rv.setInt32(1, loginOk1, true);
        rv.setInt32(5, loginOk2, true);
        reqList[9] = 4;
        sendEnc(reqList);
        push('LOGIN', 'Запитано список серверів RequestServerList (0x05).');
      } else if (op === 0x01) {
        const reason = dv.getInt32(1, true);
        const labels: Record<number, string> = {
          1: 'Системна помилка сервера',
          2: 'Невірний пароль для цього акаунта',
          3: 'Невірний логін або пароль',
          4: 'Доступ заборонено',
          9: 'Акаунт заблоковано адміністратором',
        };
        settled = true;
        clearTimeout(timeout);
        ws.close();
        reject(new Error(labels[reason] || `LoginFail (код ${reason})`));
      } else if (op === 0x04) {
        const count = dec[1];
        let off = 3;
        const servers: ServerEntry[] = [];
        for (let i = 0; i < count; i++) {
          const id = dec[off++];
          const ip = `${dec[off]}.${dec[off + 1]}.${dec[off + 2]}.${dec[off + 3]}`;
          off += 4;
          const port = dv.getInt32(off, true);
          off += 4;
          off += 2; // age + pvp
          const online = dv.getUint16(off, true);
          off += 2;
          const maxPlayers = dv.getUint16(off, true);
          off += 2;
          const isOnline = dec[off++] === 1;
          off += 5;
          servers.push({ id, ip, port, online, maxPlayers, isOnline });
        }
        params.onServerList(servers);
        const targetId = servers[0]?.id ?? 1;
        push('LOGIN', `Отримано ServerList (0x04): сервер #${targetId} (${servers[0]?.online ?? 0}/${servers[0]?.maxPlayers ?? 0}).`);
        const reqPlay = new Uint8Array(10);
        const pv = new DataView(reqPlay.buffer);
        reqPlay[0] = 0x02;
        pv.setInt32(1, loginOk1, true);
        pv.setInt32(5, loginOk2, true);
        reqPlay[9] = targetId;
        sendEnc(reqPlay);
      } else if (op === 0x07) {
        const playOk1 = dv.getInt32(1, true);
        const playOk2 = dv.getInt32(5, true);
        push('LOGIN', `Отримано PlayOk (0x07): sessionKey2=(${playOk1}, ${playOk2}). Перехід до Game Server...`);
        settled = true;
        clearTimeout(timeout);
        ws.close();
        resolve({ loginOk1, loginOk2, playOk1, playOk2 });
      }
    };
  });

  // --- Connect to Game Server (/ws/game) ---
  const gameUrl = getWsUrl('/ws/game');
  push('GAME', `Підключення до Game Server: ${gameUrl}`);
  const gws = new WebSocket(gameUrl);
  gws.binaryType = 'arraybuffer';
  let crypt: ClientGameXor | null = null;
  let currentChars: LobbyCharacter[] = [];
  let selectedChar: LobbyCharacter | null = null;

  const sendGame = (payload: Uint8Array, encrypt = true) => {
    if (gws.readyState !== WebSocket.OPEN) return;
    const copy = new Uint8Array(payload);
    if (encrypt && crypt) crypt.encrypt(copy);
    gws.send(frame(copy));
  };

  gws.onopen = () => {
    const pv = new Uint8Array(5);
    pv[0] = 0x00;
    new DataView(pv.buffer).setInt32(1, 656, true);
    sendGame(pv, false);
    push('GAME', 'Відправлено ProtocolVersion (656).');
  };

  gws.onmessage = (ev) => {
    const raw = new Uint8Array(ev.data as ArrayBuffer);
    if (raw.length < 3) return;
    const body = raw.slice(2);
    if (crypt) crypt.decrypt(body);
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    const op = body[0];

    if (op === 0x00 && !crypt) {
      let key8: Uint8Array;
      if (body.length === 14) {
        // Exact w3nder/lineage-rust GameCrypt::from_key_packet
        const seed = dv.getUint32(2, true);
        const tail = (seed & 0x80000000) !== 0 ? 0xffffffff : 0x87546ca1;
        key8 = new Uint8Array(8);
        const kv = new DataView(key8.buffer);
        kv.setUint32(0, seed, true);
        kv.setUint32(4, tail >>> 0, true);
        push('GAME', `Отримано KeyPacket (0x00, 14B): seed=0x${seed.toString(16)}, XOR ключ активовано.`);
      } else {
        key8 = body.slice(2, 10);
        push('GAME', `Отримано KeyPacket (0x00): XOR ключ активовано.`);
      }
      crypt = new ClientGameXor(key8);
      const nameBytes = encodeUtf16LeZ(params.username.trim().toLowerCase());
      const auth = new Uint8Array(1 + nameBytes.length + 16);
      auth[0] = 0x08;
      auth.set(nameBytes, 1);
      const av = new DataView(auth.buffer);
      const base = 1 + nameBytes.length;
      av.setInt32(base, keys.playOk2, true);
      av.setInt32(base + 4, keys.playOk1, true);
      av.setInt32(base + 8, keys.loginOk1, true);
      av.setInt32(base + 12, keys.loginOk2, true);
      sendGame(auth);
      push('GAME', 'Відправлено AuthLogin (0x08) із сесійними ключами.');
      return;
    }

    if (op === 0x13) {
      const count = dv.getInt32(1, true);
      let off = 5;
      const list: LobbyCharacter[] = [];
      for (let i = 0; i < count; i++) {
        const [name, o1] = readUtf16LeZ(dv, off);
        off = o1;
        const objId = dv.getInt32(off, true);
        off += 4;
        const [, o2] = readUtf16LeZ(dv, off); // account
        off = o2;
        off += 12; // sessionId, clanId, builder
        const sex = dv.getInt32(off, true);
        off += 4;
        const race = dv.getInt32(off, true);
        off += 4;
        const classId = dv.getInt32(off, true);
        off += 4;
        off += 4; // active
        const x = dv.getInt32(off, true);
        off += 4;
        const y = dv.getInt32(off, true);
        off += 4;
        const z = dv.getInt32(off, true);
        off += 4;
        const hp = dv.getFloat64(off, true);
        off += 8;
        const mp = dv.getFloat64(off, true);
        off += 8;
        off += 8; // sp, exp
        const level = dv.getInt32(off, true);
        off += 4;
        off += 40; // karma + 9 zeros
        off += 128; // 32 paperdoll ints
        off += 12; // hairStyle, hairColor, face
        const maxHp = dv.getFloat64(off, true);
        off += 8;
        const maxMp = dv.getFloat64(off, true);
        off += 8;
        off += 13; // deleteDays, classId, selected, enchant
        list.push({ slot: i, name, objId, sex, race, classId, level, hp, maxHp, mp, maxMp, x, y, z });
      }
      currentChars = list;
      params.onCharacters(list);
      push('GAME', `Отримано CharSelectInfo (0x13): ${list.length} персонаж(ів).`);
      return;
    }

    if (op === 0x19) {
      push('GAME', 'Персонажа успішно створено (CharCreateSuccess 0x19).');
      return;
    }

    if (op === 0x1a) {
      const reason = dv.getInt32(1, true);
      push('ERR', `Не вдалося створити персонажа (код ${reason}).`);
      return;
    }

    if (op === 0x23) {
      push('GAME', 'Персонажа видалено (CharDeleteOk 0x23).');
      return;
    }

    if (op === 0x15) {
      const [name] = readUtf16LeZ(dv, 1);
      push('GAME', `Обрано персонажа «${name}» (CharSelected 0x15). Вхід у світ...`);
      const enter = new Uint8Array([0x03]);
      sendGame(enter);
      return;
    }

    if (op === 0x04) {
      if (selectedChar) {
        params.onEnteredWorld(selectedChar);
      }
      push('GAME', 'Отримано UserInfo (0x04). Ви у світі!');
      return;
    }

    if (op === 0x4a) {
      const textType = dv.getInt32(5, true);
      const [sender, o1] = readUtf16LeZ(dv, 9);
      const [msg] = readUtf16LeZ(dv, o1);
      params.onWorldChat(sender, textType, msg);
      return;
    }

    if (op === 0x7e) {
      push('GAME', 'Сесію завершено (LogoutOk 0x7e).');
    }
  };

  gws.onclose = (ev) => {
    params.onClosed(ev.reason || 'З’єднання закрито.');
  };

  return {
    sendCreateCharacter(name: string, race: number, sex: number, classId: number) {
      const nameBuf = encodeUtf16LeZ(name.trim());
      const out = new Uint8Array(1 + nameBuf.length + 12 * 4);
      out[0] = 0x0b;
      out.set(nameBuf, 1);
      const dv = new DataView(out.buffer);
      let off = 1 + nameBuf.length;
      dv.setInt32(off, race, true);
      off += 4;
      dv.setInt32(off, sex, true);
      off += 4;
      dv.setInt32(off, classId, true);
      off += 4;
      // 6 base stats placeholders
      for (let i = 0; i < 6; i++) {
        dv.setInt32(off, 40, true);
        off += 4;
      }
      dv.setInt32(off, 0, true); // hairStyle
      off += 4;
      dv.setInt32(off, 0, true); // hairColor
      off += 4;
      dv.setInt32(off, 0, true); // face
      sendGame(out);
    },
    sendDeleteCharacter(slot: number) {
      const out = new Uint8Array(5);
      out[0] = 0x0c;
      new DataView(out.buffer).setInt32(1, slot, true);
      sendGame(out);
    },
    sendSelectCharacter(slot: number) {
      selectedChar = currentChars.find((c) => c.slot === slot) || null;
      const out = new Uint8Array(19);
      out[0] = 0x0d;
      new DataView(out.buffer).setInt32(1, slot, true);
      sendGame(out);
    },
    sendEnterWorld() {
      sendGame(new Uint8Array([0x03]));
    },
    sendChat(text: string, shout = false) {
      const txt = encodeUtf16LeZ(text);
      const out = new Uint8Array(1 + txt.length + 4);
      out[0] = 0x38;
      out.set(txt, 1);
      new DataView(out.buffer).setInt32(1 + txt.length, shout ? 1 : 0, true);
      sendGame(out);
    },
    logout() {
      if (gws.readyState === WebSocket.OPEN) {
        sendGame(new Uint8Array([0x09]));
        window.setTimeout(() => gws.close(), 150);
      }
    },
  };
}
