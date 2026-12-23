import crypto from 'node:crypto';
import type http from 'node:http';
import net from 'node:net';
import { WebSocket, WebSocketServer } from 'ws';
import { appendChecksum, openC4, sealC4, verifyChecksum } from './blowfish.ts';
import {
  createStaticLoginCipher,
  decryptLoginRsaBlock,
  extractCredentialsFromRsaBlock,
  getServerRsaKeyPair,
  L2GameXorCrypt,
} from './c4Crypto.ts';
import {
  buildCharCreateFailPacket,
  buildCharCreateSuccessPacket,
  buildCharDeleteOkPacket,
  buildCharSelectedPacket,
  buildCharSelectInfoPacket,
  buildCreatureSayPacket,
  buildGGAuthPacket,
  buildLoginFailPacket,
  buildLoginInitPacket,
  buildLoginOkPacket,
  buildLogoutOkPacket,
  buildMoveToLocationPacket,
  buildPlayFailPacket,
  buildPlayOkPacket,
  buildServerListPacket,
  buildUserInfoPacket,
  buildKeyPacket,
  formatHexPreview,
  framePacket,
  PacketReader,
} from './c4Packets.ts';
import { store, type ActiveConnectionInfo, type CharacterRecord } from './store.ts';

const MAX_WS_PAYLOAD = 64 * 1024;

function isPrivateOrLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.local')) return true;
  if (h === '::1' || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:')) return true;
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
  }
  return false;
}

export function parseUpstreamTarget(target: string): { host: string; port: number; error?: string } {
  const clean = target.trim();
  if (!clean) return { host: '', port: 0, error: 'Адресу upstream-сервера не задано.' };
  const lastColon = clean.lastIndexOf(':');
  if (lastColon === -1) return { host: '', port: 0, error: 'Формат має бути host:port (наприклад l2.example.com:2106).' };
  const host = clean.slice(0, lastColon).replace(/^\[|\]$/g, '').trim();
  const port = Number(clean.slice(lastColon + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    return { host: '', port: 0, error: 'Некоректний хост або порт upstream-сервера.' };
  }
  if (!/^[a-zA-Z0-9._:-]+$/.test(host)) {
    return { host: '', port: 0, error: 'Неприпустимі символи в імені хоста.' };
  }
  const allowPrivate = process.env.ALLOW_PRIVATE_UPSTREAM === 'true';
  if (!allowPrivate && isPrivateOrLoopbackHost(host)) {
    return {
      host: '',
      port: 0,
      error: 'Підключення до локальних/приватних IP заблоковано. Для довіреного локального сервера задайте ALLOW_PRIVATE_UPSTREAM=true.',
    };
  }
  return { host, port };
}

function isOriginAllowed(origin: string | undefined, reqHost: string | undefined): boolean {
  if (!origin) return true; // Native / CLI / server-to-server clients
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (reqHost && parsed.host.toLowerCase() === reqHost.toLowerCase()) {
    return true;
  }
  if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
    return true;
  }
  if (parsed.hostname.endsWith('.run.app')) {
    return true;
  }
  const cfg = store.getConfig();
  return cfg.allowedOrigins.some((allowed) => {
    try {
      return new URL(allowed).origin.toLowerCase() === parsed.origin.toLowerCase();
    } catch {
      return allowed.toLowerCase() === origin.toLowerCase();
    }
  });
}

function getClientIp(req: http.IncomingMessage): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || '0.0.0.0';
}

interface GameClientState {
  ws: WebSocket;
  conn: ActiveConnectionInfo;
  crypt: L2GameXorCrypt;
  account: string;
  activeChar: CharacterRecord | null;
}

const activeGameClients = new Map<string, GameClientState>();

export function broadcastGameChat(sender: string, type: 'ALL' | 'SHOUT' | 'SYSTEM', text: string): void {
  const msg = store.addChatMessage(sender, type, text);
  const typeCode = type === 'SYSTEM' ? 10 : type === 'SHOUT' ? 1 : 0;
  for (const client of activeGameClients.values()) {
    if (!client.activeChar || client.ws.readyState !== WebSocket.OPEN) continue;
    const raw = buildCreatureSayPacket(client.activeChar.objId, typeCode, sender, msg.text);
    const enc = Buffer.from(raw);
    client.crypt.encrypt(enc);
    const framed = framePacket(enc);
    client.ws.send(framed);
    client.conn.bytesOut += framed.length;
    client.conn.packetsOut += 1;
  }
}

export function kickAccountConnections(username: string): number {
  const key = username.toLowerCase();
  let kicked = 0;
  for (const [id, client] of activeGameClients.entries()) {
    if (client.account === key) {
      client.ws.close(4003, 'Disconnected by administrator');
      activeGameClients.delete(id);
      kicked += 1;
    }
  }
  return kicked;
}

function createPacketStreamDecoder(onPacket: (payload: Buffer) => void) {
  let pending = Buffer.alloc(0);
  return (chunk: Buffer) => {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 2) {
      const totalLen = pending.readUInt16LE(0);
      if (totalLen < 2 || totalLen > MAX_WS_PAYLOAD) {
        // Malformed stream header; reset buffer safely
        pending = Buffer.alloc(0);
        return;
      }
      if (pending.length < totalLen) return;
      const payload = Buffer.from(pending.subarray(2, totalLen));
      pending = pending.subarray(totalLen);
      onPacket(payload);
    }
  };
}

function attachEmbeddedLoginSession(ws: WebSocket, req: http.IncomingMessage): void {
  const id = `L-${crypto.randomBytes(3).toString('hex')}`;
  const remoteIp = getClientIp(req);
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
  const conn: ActiveConnectionInfo = {
    id,
    layer: 'LOGIN',
    remoteIp,
    origin,
    account: '',
    characterName: '',
    connectedAt: new Date().toISOString(),
    bytesIn: 0,
    bytesOut: 0,
    packetsIn: 0,
    packetsOut: 0,
  };
  store.activeConnections.set(id, conn);
  store.totalConnections += 1;
  store.emit('connection:open', conn);

  const rsaPair = getServerRsaKeyPair();
  const cfg = store.getConfig();
  const cipher = createStaticLoginCipher(cfg.blowfishKeyPreset);
  const bfEndian = cfg.blowfishEndian || 'le';
  const sessionId = crypto.randomInt(1, 0x7fffffff);
  let authedUser = '';
  let sessionKey = { loginOk1: 0, loginOk2: 0, playOk1: 0, playOk2: 0 };

  const useKillerScheme = cfg.initFormat === 'c4_killer';

  const sendEncrypted = (rawPayload: Buffer, opcodeName: string, summary: string) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    const opcodeHex = `0x${(rawPayload[0] ?? 0).toString(16).padStart(2, '0')}`;
    let block: Buffer;
    if (useKillerScheme) {
      // Exact w3nder/lineage-rust Scheme::C4:
      // aligned = (len + 7) & ~7, total = aligned + 8, checksum at [aligned..aligned+4], trailing 4B zero.
      block = sealC4(cipher, rawPayload, bfEndian);
    } else {
      // Standard L2J / Scheme::Modern: aligned = ceil((len + 4) / 8) * 8, checksum at [len - 4..len].
      const paddedSize = Math.ceil((rawPayload.length + 4) / 8) * 8;
      block = Buffer.alloc(paddedSize, 0);
      rawPayload.copy(block, 0);
      appendChecksum(block);
      cipher.encrypt(block, 0, block.length, bfEndian);
    }
    const framed = framePacket(block);
    ws.send(framed);
    conn.bytesOut += framed.length;
    conn.packetsOut += 1;
    store.recordPacket({
      direction: 'S->C',
      layer: 'LOGIN',
      opcode: opcodeHex,
      name: opcodeName,
      bytes: framed.length,
      sessionId: id,
      account: authedUser,
      summary,
      hexPreview: formatHexPreview(rawPayload),
    });
  };

  // Send Init (0x00) immediately upon WebSocket connect.
  const initPayload = buildLoginInitPacket(sessionId, rsaPair.scrambledModulus, cfg.initFormat);
  if (cfg.initFormat === 'c4_killer') {
    // Exact w3nder/lineage-rust C4 (L2Killer): 9-byte plaintext Init (0x00 + sessionId:i32 + 656:i32).
    // Client checks init_is_plaintext(&raw) (len == 9 && raw[0] == 0) and LoginFlow asserts body.len() == 9.
    const framed = framePacket(initPayload);
    ws.send(framed);
    conn.bytesOut += framed.length;
    conn.packetsOut += 1;
    store.recordPacket({
      direction: 'S->C',
      layer: 'LOGIN',
      opcode: '0x00',
      name: 'Init',
      bytes: framed.length,
      sessionId: id,
      account: '',
      summary: `sessionId=${sessionId} format=c4_killer plaintext=9B scheme=C4/${cfg.blowfishKeyPreset}/${bfEndian}`,
      hexPreview: formatHexPreview(initPayload),
    });
  } else if (cfg.initFormat === 'c4_c621') {
    // c4_c621 already includes encXORPass trailer and is padded to 8-byte boundary (184B).
    const block = Buffer.from(initPayload);
    cipher.encrypt(block, 0, block.length, bfEndian);
    const framed = framePacket(block);
    ws.send(framed);
    conn.bytesOut += framed.length;
    conn.packetsOut += 1;
    store.recordPacket({
      direction: 'S->C',
      layer: 'LOGIN',
      opcode: '0x00',
      name: 'Init',
      bytes: framed.length,
      sessionId: id,
      account: '',
      summary: `sessionId=${sessionId} format=${cfg.initFormat} key=${cfg.blowfishKeyPreset}/${bfEndian} payload=${block.length}B`,
      hexPreview: formatHexPreview(initPayload),
    });
  } else {
    // c4_785a: 137B raw -> 144B (18x8) with 4-byte XOR checksum -> Blowfish ECB -> 146B framed.
    sendEncrypted(
      initPayload,
      'Init',
      `sessionId=${sessionId} format=${cfg.initFormat} key=${cfg.blowfishKeyPreset}/${bfEndian} payload=144B`,
    );
  }

  const readCString = (data: Buffer, start: number, maxLen: number): string => {
    const end = Math.min(data.length, start + maxLen);
    let zeroIdx = end;
    for (let i = start; i < end; i++) {
      if (data[i] === 0) {
        zeroIdx = i;
        break;
      }
    }
    return data.subarray(start, zeroIdx).toString('utf8').trim();
  };

  const handlePacket = (encrypted: Buffer) => {
    if (encrypted.length < 8 || encrypted.length % 8 !== 0) {
      store.recordPacket({
        direction: 'C->S',
        layer: 'LOGIN',
        opcode: '0x??',
        name: 'MalformedFrame',
        bytes: encrypted.length,
        sessionId: id,
        account: authedUser,
        summary: `Очікувалось вирівнювання по 8 байтів, отримано ${encrypted.length}`,
        hexPreview: formatHexPreview(encrypted),
      });
      return;
    }

    let buf: Buffer;
    let checksumOk: boolean;
    if (useKillerScheme) {
      const opened = openC4(cipher, encrypted, bfEndian);
      if (!opened.ok) return;
      buf = opened.body;
      checksumOk = opened.checksumOk;
    } else {
      buf = Buffer.from(encrypted);
      cipher.decrypt(buf, 0, buf.length, bfEndian);
      checksumOk = verifyChecksum(buf);
    }

    const opcode = buf[0];
    const opcodeHex = `0x${opcode.toString(16).padStart(2, '0')}`;

    if (opcode === 0x07) {
      // RequestGGAuth
      store.recordPacket({
        direction: 'C->S',
        layer: 'LOGIN',
        opcode: opcodeHex,
        name: 'RequestGGAuth',
        bytes: encrypted.length + 2,
        sessionId: id,
        account: authedUser,
        summary: `checksum=${checksumOk ? 'OK' : 'WARN'}`,
        hexPreview: formatHexPreview(buf),
      });
      sendEncrypted(buildGGAuthPacket(sessionId), 'GGAuth', `sessionId=${sessionId}`);
      return;
    }

    if (opcode === 0x00) {
      // RequestAuthLogin: supports both w3nder/lineage-rust C4 32-byte layout and standard 128-byte RSA block
      let login = '';
      let password = '';
      if (buf.length >= 1 + 128) {
        const rsaBlock = buf.subarray(1, 129);
        try {
          const decrypted = decryptLoginRsaBlock(rsaPair, rsaBlock);
          const creds = extractCredentialsFromRsaBlock(decrypted);
          login = creds.login;
          password = creds.password;
        } catch {
          store.recordPacket({
            direction: 'C->S',
            layer: 'LOGIN',
            opcode: opcodeHex,
            name: 'RequestAuthLogin',
            bytes: encrypted.length + 2,
            sessionId: id,
            account: '',
            summary: 'Помилка розшифрування RSA-1024 блоку',
            hexPreview: formatHexPreview(buf),
          });
          sendEncrypted(buildLoginFailPacket(0x01), 'LoginFail', 'RSA decrypt error');
          return;
        }
      } else if (buf.length >= 31) {
        // Exact w3nder/lineage-rust request_auth_login: [0]=0x00, [1..15]=user, [15..31]=password, [31]=8
        login = readCString(buf, 1, 14);
        password = readCString(buf, 15, 16);
      } else {
        sendEncrypted(buildLoginFailPacket(0x01), 'LoginFail', `Занадто короткий пакет RequestAuthLogin (${buf.length}B)`);
        return;
      }

      const authResult = store.authenticateOrAutoRegister(login, password, remoteIp);
      const maskedLogin = login || '(empty)';

      store.recordPacket({
        direction: 'C->S',
        layer: 'LOGIN',
        opcode: opcodeHex,
        name: 'RequestAuthLogin',
        bytes: encrypted.length + 2,
        sessionId: id,
        account: maskedLogin,
        summary: `status=${authResult.status} checksum=${checksumOk ? 'OK' : 'WARN'}`,
        hexPreview: formatHexPreview(buf.subarray(0, 16)),
      });

      if (authResult.status === 'ok' || authResult.status === 'auto_registered') {
        authedUser = authResult.account!.username;
        conn.account = authedUser;
        store.emit('connection:update', conn);
        const keys = store.issueSessionKeys(authedUser);
        sessionKey = {
          loginOk1: keys.loginOk1,
          loginOk2: keys.loginOk2,
          playOk1: keys.playOk1,
          playOk2: keys.playOk2,
        };
        sendEncrypted(
          buildLoginOkPacket(keys.loginOk1, keys.loginOk2),
          'LoginOk',
          authResult.status === 'auto_registered'
            ? `Автореєстрація успішна (${authedUser})`
            : `Вхід успішний (${authedUser})`,
        );
      } else if (authResult.status === 'banned') {
        sendEncrypted(buildLoginFailPacket(0x09), 'LoginFail', `Акаунт заблоковано: ${maskedLogin}`);
      } else if (authResult.status === 'invalid_password') {
        sendEncrypted(buildLoginFailPacket(0x02), 'LoginFail', `Невірний пароль: ${maskedLogin}`);
      } else if (authResult.status === 'registration_disabled') {
        sendEncrypted(buildLoginFailPacket(0x03), 'LoginFail', `Акаунт не знайдено (автореєстрація вимкнена)`);
      } else {
        sendEncrypted(buildLoginFailPacket(0x03), 'LoginFail', 'Некоректний логін або пароль');
      }
      return;
    }

    if (opcode === 0x05) {
      // RequestServerList
      store.recordPacket({
        direction: 'C->S',
        layer: 'LOGIN',
        opcode: opcodeHex,
        name: 'RequestServerList',
        bytes: encrypted.length + 2,
        sessionId: id,
        account: authedUser,
        summary: `serverId=${store.getConfig().serverId}`,
        hexPreview: formatHexPreview(buf.subarray(0, 12)),
      });
      if (!authedUser) {
        sendEncrypted(buildLoginFailPacket(0x04), 'LoginFail', 'Потрібна авторизація');
        return;
      }
      const liveCfg = store.getConfig();
      sendEncrypted(
        buildServerListPacket(liveCfg, activeGameClients.size),
        'ServerList',
        `${liveCfg.serverName} (${activeGameClients.size}/${liveCfg.maxPlayers})`,
      );
      return;
    }

    if (opcode === 0x02) {
      // RequestServerLogin
      const reader = new PacketReader(buf.subarray(1));
      const ok1 = reader.readD();
      const ok2 = reader.readD();
      const serverId = reader.readC();
      store.recordPacket({
        direction: 'C->S',
        layer: 'LOGIN',
        opcode: opcodeHex,
        name: 'RequestServerLogin',
        bytes: encrypted.length + 2,
        sessionId: id,
        account: authedUser,
        summary: `serverId=${serverId}`,
        hexPreview: formatHexPreview(buf.subarray(0, 12)),
      });
      if (!authedUser || ok1 !== sessionKey.loginOk1 || ok2 !== sessionKey.loginOk2) {
        sendEncrypted(buildPlayFailPacket(0x04), 'PlayFail', 'Невірний LoginOk ключ');
        return;
      }
      sendEncrypted(
        buildPlayOkPacket(sessionKey.playOk1, sessionKey.playOk2),
        'PlayOk',
        `playOk1=${sessionKey.playOk1} playOk2=${sessionKey.playOk2}`,
      );
      return;
    }

    store.recordPacket({
      direction: 'C->S',
      layer: 'LOGIN',
      opcode: opcodeHex,
      name: 'UnknownLoginPacket',
      bytes: encrypted.length + 2,
      sessionId: id,
      account: authedUser,
      summary: `Необроблений opcode ${opcodeHex}`,
      hexPreview: formatHexPreview(buf),
    });
  };

  const decodeChunk = createPacketStreamDecoder(handlePacket);

  ws.on('message', (data, isBinary) => {
    const buf = Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data as ArrayBuffer);
    if (!isBinary) return;
    if (buf.length > MAX_WS_PAYLOAD) {
      ws.close(1009, 'Frame too large');
      return;
    }
    conn.bytesIn += buf.length;
    conn.packetsIn += 1;
    decodeChunk(buf);
  });

  ws.on('close', () => {
    store.activeConnections.delete(id);
    store.emit('connection:close', { id });
  });

  ws.on('error', () => {
    store.activeConnections.delete(id);
    store.emit('connection:close', { id });
  });
}

function attachEmbeddedGameSession(ws: WebSocket, req: http.IncomingMessage): void {
  const id = `G-${crypto.randomBytes(3).toString('hex')}`;
  const remoteIp = getClientIp(req);
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
  const conn: ActiveConnectionInfo = {
    id,
    layer: 'GAME',
    remoteIp,
    origin,
    account: '',
    characterName: '',
    connectedAt: new Date().toISOString(),
    bytesIn: 0,
    bytesOut: 0,
    packetsIn: 0,
    packetsOut: 0,
  };
  const crypt = new L2GameXorCrypt();
  const state: GameClientState = { ws, conn, crypt, account: '', activeChar: null };

  store.activeConnections.set(id, conn);
  store.totalConnections += 1;
  activeGameClients.set(id, state);
  store.emit('connection:open', conn);

  const sendPacket = (rawPayload: Buffer, name: string, summary: string, encryptAfter = true) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    const opcodeHex = `0x${(rawPayload[0] ?? 0).toString(16).padStart(2, '0')}`;
    const out = Buffer.from(rawPayload);
    if (encryptAfter) crypt.encrypt(out);
    const framed = framePacket(out);
    ws.send(framed);
    conn.bytesOut += framed.length;
    conn.packetsOut += 1;
    store.recordPacket({
      direction: 'S->C',
      layer: 'GAME',
      opcode: opcodeHex,
      name,
      bytes: framed.length,
      sessionId: id,
      account: state.account,
      summary,
      hexPreview: formatHexPreview(rawPayload),
    });
  };

  let playOk1Cache = 0;

  const handlePacket = (raw: Buffer) => {
    const buf = Buffer.from(raw);
    crypt.decrypt(buf);
    if (buf.length === 0) return;

    const opcode = buf[0];
    const opcodeHex = `0x${opcode.toString(16).padStart(2, '0')}`;
    const reader = new PacketReader(buf.subarray(1));

    if (opcode === 0x00) {
      // ProtocolVersion
      const proto = reader.readD();
      const expected = store.getConfig().protocolVersion;
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'ProtocolVersion',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: `client=${proto} expected=${expected}`,
        hexPreview: formatHexPreview(buf),
      });
      const seed = crypt.getSeed();
      sendPacket(
        buildKeyPacket(seed, store.getConfig().serverId),
        'KeyPacket',
        `protocol=${proto} seed=0x${seed.toString(16)}`,
        false,
      );
      crypt.enable();
      return;
    }

    if (opcode === 0x08) {
      // AuthLogin
      const loginName = reader.readS();
      const playOk2 = reader.readD();
      const playOk1 = reader.readD();
      const loginOk1 = reader.readD();
      const loginOk2 = reader.readD();

      const valid = store.verifyGameSession(loginName, playOk1, playOk2, loginOk1, loginOk2);
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'AuthLogin',
        bytes: raw.length + 2,
        sessionId: id,
        account: loginName,
        summary: `session=${valid ? 'VERIFIED' : 'REJECTED'}`,
        hexPreview: formatHexPreview(buf),
      });

      if (!valid) {
        ws.close(4001, 'Invalid game session keys');
        return;
      }

      state.account = loginName.trim().toLowerCase();
      conn.account = state.account;
      playOk1Cache = playOk1;
      store.emit('connection:update', conn);
      const chars = store.getCharactersByAccount(state.account);
      sendPacket(buildCharSelectInfoPacket(chars, playOk1Cache), 'CharSelectInfo', `characters=${chars.length}`);
      return;
    }

    if (!state.account) {
      ws.close(4001, 'Not authenticated');
      return;
    }

    if (opcode === 0x0b) {
      // CharacterCreate
      const name = reader.readS();
      const race = reader.readD();
      const sex = reader.readD();
      const classId = reader.readD();
      // skip 6 base stats
      for (let i = 0; i < 6; i++) reader.readD();
      const hairStyle = reader.readD();
      const hairColor = reader.readD();
      const face = reader.readD();

      const res = store.createCharacter({
        account: state.account,
        name,
        race,
        classId,
        sex,
        face,
        hairStyle,
        hairColor,
      });

      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'CharacterCreate',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: res.ok ? `name=${name} race=${race}` : `fail=${res.error}`,
        hexPreview: formatHexPreview(buf),
      });

      if (res.ok) {
        sendPacket(buildCharCreateSuccessPacket(), 'CharCreateSuccess', name);
        const chars = store.getCharactersByAccount(state.account);
        sendPacket(buildCharSelectInfoPacket(chars, playOk1Cache), 'CharSelectInfo', `characters=${chars.length}`);
      } else {
        sendPacket(buildCharCreateFailPacket(res.reason || 0x01), 'CharCreateFail', res.error || 'Помилка створення');
      }
      return;
    }

    if (opcode === 0x0c) {
      // CharacterDelete
      const slot = reader.readD();
      store.deleteCharacterBySlot(state.account, slot);
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'CharacterDelete',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: `slot=${slot}`,
        hexPreview: formatHexPreview(buf),
      });
      sendPacket(buildCharDeleteOkPacket(), 'CharDeleteOk', `slot=${slot}`);
      const chars = store.getCharactersByAccount(state.account);
      sendPacket(buildCharSelectInfoPacket(chars, playOk1Cache), 'CharSelectInfo', `characters=${chars.length}`);
      return;
    }

    if (opcode === 0x0d) {
      // CharacterSelected
      const slot = reader.readD();
      const ch = store.getCharacterBySlot(state.account, slot);
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'CharacterSelected',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: ch ? `slot=${slot} name=${ch.name}` : `slot=${slot} (missing)`,
        hexPreview: formatHexPreview(buf),
      });
      if (ch) {
        state.activeChar = ch;
        conn.characterName = ch.name;
        store.emit('connection:update', conn);
        sendPacket(buildCharSelectedPacket(ch, playOk1Cache), 'CharSelected', ch.name);
      }
      return;
    }

    if (opcode === 0x03) {
      // EnterWorld
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'EnterWorld',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: state.activeChar ? state.activeChar.name : 'no-char',
        hexPreview: formatHexPreview(buf),
      });
      if (state.activeChar) {
        sendPacket(buildUserInfoPacket(state.activeChar), 'UserInfo', `${state.activeChar.name} Lv.${state.activeChar.level}`);
        const cfg = store.getConfig();
        sendPacket(
          buildCreatureSayPacket(
            0,
            10,
            'Server',
            `Вітаємо на ${cfg.serverName} (C4 Protocol ${cfg.protocolVersion}). Онлайн: ${activeGameClients.size}.`,
          ),
          'CreatureSay',
          'Welcome announcement',
        );
        store.addChatMessage('SYSTEM', 'SYSTEM', `${state.activeChar.name} увійшов у світ.`);
      }
      return;
    }

    if (opcode === 0x38) {
      // Say2
      const text = reader.readS();
      const type = reader.readD();
      const sender = state.activeChar?.name || state.account;
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'Say2',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: `${sender}: ${text.slice(0, 60)}`,
        hexPreview: formatHexPreview(buf),
      });
      if (text.trim()) {
        broadcastGameChat(sender, type === 1 ? 'SHOUT' : 'ALL', text.trim());
      }
      return;
    }

    if (opcode === 0x01) {
      // MoveBackwardToLocation
      const toX = reader.readD();
      const toY = reader.readD();
      const toZ = reader.readD();
      const fromX = reader.readD();
      const fromY = reader.readD();
      const fromZ = reader.readD();
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'MoveBackwardToLocation',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: `(${toX}, ${toY}, ${toZ})`,
        hexPreview: formatHexPreview(buf),
      });
      if (state.activeChar) {
        store.updateCharacterPosition(state.activeChar.objId, toX, toY, toZ);
        sendPacket(
          buildMoveToLocationPacket(state.activeChar.objId, toX, toY, toZ, fromX, fromY, fromZ),
          'MoveToLocation',
          `(${toX}, ${toY}, ${toZ})`,
        );
      }
      return;
    }

    if (opcode === 0x09) {
      // Logout
      store.recordPacket({
        direction: 'C->S',
        layer: 'GAME',
        opcode: opcodeHex,
        name: 'Logout',
        bytes: raw.length + 2,
        sessionId: id,
        account: state.account,
        summary: 'Завершення сесії',
        hexPreview: formatHexPreview(buf),
      });
      sendPacket(buildLogoutOkPacket(), 'LogoutOk', 'bye');
      ws.close(1000, 'Logout');
      return;
    }

    store.recordPacket({
      direction: 'C->S',
      layer: 'GAME',
      opcode: opcodeHex,
      name: 'UnknownGamePacket',
      bytes: raw.length + 2,
      sessionId: id,
      account: state.account,
      summary: `Необроблений opcode ${opcodeHex}`,
      hexPreview: formatHexPreview(buf),
    });
  };

  const decodeChunk = createPacketStreamDecoder(handlePacket);

  ws.on('message', (data, isBinary) => {
    const buf = Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data as ArrayBuffer);
    if (!isBinary) return;
    if (buf.length > MAX_WS_PAYLOAD) {
      ws.close(1009, 'Frame too large');
      return;
    }
    conn.bytesIn += buf.length;
    conn.packetsIn += 1;
    decodeChunk(buf);
  });

  ws.on('close', () => {
    activeGameClients.delete(id);
    store.activeConnections.delete(id);
    store.emit('connection:close', { id });
  });

  ws.on('error', () => {
    activeGameClients.delete(id);
    store.activeConnections.delete(id);
    store.emit('connection:close', { id });
  });
}

function attachTcpProxySession(
  ws: WebSocket,
  req: http.IncomingMessage,
  kind: 'login' | 'game',
): void {
  const cfg = store.getConfig();
  const targetStr = kind === 'login' ? cfg.loginTarget : cfg.gameTarget;
  const parsed = parseUpstreamTarget(targetStr);
  if (parsed.error) {
    ws.close(1011, parsed.error.slice(0, 120));
    return;
  }

  const id = `P-${crypto.randomBytes(3).toString('hex')}`;
  const conn: ActiveConnectionInfo = {
    id,
    layer: 'PROXY',
    remoteIp: getClientIp(req),
    origin: typeof req.headers.origin === 'string' ? req.headers.origin : '',
    account: `${kind}->${parsed.host}:${parsed.port}`,
    characterName: '',
    connectedAt: new Date().toISOString(),
    bytesIn: 0,
    bytesOut: 0,
    packetsIn: 0,
    packetsOut: 0,
  };
  store.activeConnections.set(id, conn);
  store.totalConnections += 1;
  store.emit('connection:open', conn);

  const socket = net.createConnection({ host: parsed.host, port: parsed.port });
  socket.setNoDelay(true);
  socket.setTimeout(10 * 60 * 1000);

  socket.on('data', (chunk) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    ws.send(chunk);
    conn.bytesOut += chunk.length;
    conn.packetsOut += 1;
    store.recordPacket({
      direction: 'S->C',
      layer: 'PROXY',
      opcode: `0x${(chunk[2] ?? 0).toString(16).padStart(2, '0')}`,
      name: `Proxy(${kind.toUpperCase()})`,
      bytes: chunk.length,
      sessionId: id,
      account: conn.account,
      summary: `${parsed.host}:${parsed.port}`,
      hexPreview: formatHexPreview(chunk),
    });
  });

  ws.on('message', (data, isBinary) => {
    if (!isBinary) return;
    const buf = Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data as ArrayBuffer);
    if (buf.length > MAX_WS_PAYLOAD) {
      ws.close(1009, 'Frame too large');
      return;
    }
    if (socket.writable) socket.write(buf);
    conn.bytesIn += buf.length;
    conn.packetsIn += 1;
    store.recordPacket({
      direction: 'C->S',
      layer: 'PROXY',
      opcode: `0x${(buf[2] ?? 0).toString(16).padStart(2, '0')}`,
      name: `Proxy(${kind.toUpperCase()})`,
      bytes: buf.length,
      sessionId: id,
      account: conn.account,
      summary: `${parsed.host}:${parsed.port}`,
      hexPreview: formatHexPreview(buf),
    });
  });

  const cleanup = () => {
    socket.destroy();
    store.activeConnections.delete(id);
    store.emit('connection:close', { id });
  };

  socket.on('error', () => {
    if (ws.readyState === WebSocket.OPEN) ws.close(1011, 'Upstream TCP error');
    cleanup();
  });
  socket.on('timeout', () => {
    if (ws.readyState === WebSocket.OPEN) ws.close(1001, 'Upstream timeout');
    cleanup();
  });
  socket.on('close', () => {
    if (ws.readyState === WebSocket.OPEN) ws.close(1000, 'Upstream closed');
    cleanup();
  });
  ws.on('close', cleanup);
  ws.on('error', cleanup);
}

function attachConsoleStream(ws: WebSocket): void {
  const send = (type: string, payload: unknown) => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type, payload }));
    }
  };

  // Initial snapshot
  send('snapshot', {
    stats: store.getStatsSnapshot(),
    connections: Array.from(store.activeConnections.values()),
    packets: store.packetTrace.slice(0, 80),
    chat: store.chatLog.slice(-40),
  });

  const unsub = store.subscribe((ev) => send(ev.type, ev.payload));

  const heartbeat = setInterval(() => {
    send('stats', store.getStatsSnapshot());
  }, 5000);

  ws.on('close', () => {
    clearInterval(heartbeat);
    unsub();
  });
  ws.on('error', () => {
    clearInterval(heartbeat);
    unsub();
  });
}

export function attachGatewayServer(server: http.Server): void {
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_WS_PAYLOAD,
  });

  server.on('upgrade', (req, socket, head) => {
    let urlObj: URL;
    try {
      urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const pathname = urlObj.pathname.replace(/\/+$/, '') || '/';
    const isConsole = pathname === '/ws/console';
    const isLogin =
      pathname === '/ws/login' ||
      pathname === '/login' ||
      pathname === '/gw/login' ||
      pathname === '/ws/login/login' ||
      pathname === '/login/login';
    const isGame =
      pathname === '/ws/game' ||
      pathname === '/game' ||
      pathname === '/gw/game' ||
      pathname === '/ws/login/game' ||
      pathname === '/ws/game/game' ||
      pathname === '/login/game';
    const isGenericGw = pathname === '/gw' || pathname === '/ws/gw' || pathname === '/gateway' || pathname === '/ws';

    if (!isConsole && !isLogin && !isGame && !isGenericGw) {
      // Leave unhandled upgrades alone (e.g. if any external proxy uses another path)
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }

    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    if (!isOriginAllowed(origin, req.headers.host)) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      if (isConsole) {
        attachConsoleStream(ws);
        return;
      }

      let kind: 'login' | 'game' = 'login';
      if (isGame) kind = 'game';
      else if (isGenericGw) {
        const targetParam = (
          urlObj.searchParams.get('target') ||
          urlObj.searchParams.get('type') ||
          urlObj.searchParams.get('service') ||
          ''
        ).toLowerCase();
        if (targetParam === 'game') kind = 'game';
      }

      const mode = store.getConfig().mode;
      if (mode === 'proxy') {
        attachTcpProxySession(ws, req, kind);
      } else if (kind === 'game') {
        attachEmbeddedGameSession(ws, req);
      } else {
        attachEmbeddedLoginSession(ws, req);
      }
    });
  });
}
