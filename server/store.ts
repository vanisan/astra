import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { hashPassword, verifyPassword, type BlowfishKeyPreset } from './c4Crypto.ts';

export type GatewayMode = 'embedded' | 'proxy';
export type InitFormat = 'c4_killer' | 'c4_785a' | 'c4_c621';
export type BlowfishEndian = 'le' | 'be';

export interface ServerConfig {
  mode: GatewayMode;
  autoCreateAccounts: boolean;
  protocolVersion: number;
  serverName: string;
  serverId: number;
  maxPlayers: number;
  rateXp: number;
  rateSp: number;
  rateAdena: number;
  allowedOrigins: string[];
  loginTarget: string;
  gameTarget: string;
  initFormat: InitFormat;
  blowfishKeyPreset: BlowfishKeyPreset;
  blowfishEndian: BlowfishEndian;
  publicGameIp: string;
  publicGamePort: number;
}

export interface AccountRecord {
  username: string;
  passwordHash: string;
  accessLevel: number;
  createdAt: string;
  lastLoginAt: string;
  lastIp: string;
  banned: boolean;
  loginCount: number;
}

export interface CharacterRecord {
  objId: number;
  account: string;
  name: string;
  race: number; // 0 Human, 1 Elf, 2 Dark Elf, 3 Orc, 4 Dwarf
  classId: number;
  sex: number; // 0 Male, 1 Female
  face: number;
  hairStyle: number;
  hairColor: number;
  level: number;
  hp: number;
  maxHp: number;
  mp: number;
  maxMp: number;
  sp: number;
  exp: number;
  x: number;
  y: number;
  z: number;
  karma: number;
  pvpKills: number;
  pkKills: number;
  createdAt: string;
}

export interface PublicAccount {
  username: string;
  accessLevel: number;
  createdAt: string;
  lastLoginAt: string;
  lastIp: string;
  banned: boolean;
  loginCount: number;
  characterCount: number;
  online: boolean;
}

export interface SessionKeyEntry {
  username: string;
  loginOk1: number;
  loginOk2: number;
  playOk1: number;
  playOk2: number;
  createdAt: number;
}

export interface PacketTraceEntry {
  id: string;
  ts: string;
  direction: 'C->S' | 'S->C';
  layer: 'LOGIN' | 'GAME' | 'PROXY';
  opcode: string;
  name: string;
  bytes: number;
  sessionId: string;
  account: string;
  summary: string;
  hexPreview: string;
}

export interface ActiveConnectionInfo {
  id: string;
  layer: 'LOGIN' | 'GAME' | 'PROXY';
  remoteIp: string;
  origin: string;
  account: string;
  characterName: string;
  connectedAt: string;
  bytesIn: number;
  bytesOut: number;
  packetsIn: number;
  packetsOut: number;
}

export interface WorldChatMessage {
  id: string;
  ts: string;
  sender: string;
  type: 'ALL' | 'SHOUT' | 'SYSTEM';
  text: string;
}

interface PersistedData {
  adminClaimHash: string | null;
  nextObjId: number;
  config: ServerConfig;
  accounts: Record<string, AccountRecord>;
  characters: CharacterRecord[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DATA_FILE = path.join(DATA_DIR, 'server-store.json');

function getDefaultAllowedOrigins(): string[] {
  const fromEnv = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const base = ['https://l2-web.libertastra.workers.dev'];
  for (const origin of fromEnv) {
    if (!base.includes(origin)) base.push(origin);
  }
  return base;
}

function defaultPersistedData(): PersistedData {
  return {
    adminClaimHash: null,
    nextObjId: 268435457,
    config: {
      mode: 'embedded',
      autoCreateAccounts: true,
      protocolVersion: 656,
      serverName: 'Libertastra C4',
      serverId: 1,
      maxPlayers: 1000,
      rateXp: 7,
      rateSp: 7,
      rateAdena: 5,
      allowedOrigins: getDefaultAllowedOrigins(),
      loginTarget: (process.env.KILLER_LOGIN_TARGET || '').trim(),
      gameTarget: (process.env.KILLER_GAME_TARGET || '').trim(),
      initFormat: 'c4_killer',
      blowfishKeyPreset: 'c4_21',
      blowfishEndian: 'le',
      publicGameIp: '127.0.0.1',
      publicGamePort: 7777,
    },
    accounts: {},
    characters: [],
  };
}

class ServerStore {
  private data: PersistedData;
  public readonly sessionKeys = new Map<string, SessionKeyEntry>();
  public readonly adminTokens = new Map<string, { createdAt: number; expiresAt: number }>();
  public readonly activeConnections = new Map<string, ActiveConnectionInfo>();
  public readonly packetTrace: PacketTraceEntry[] = [];
  public readonly chatLog: WorldChatMessage[] = [];
  public readonly startedAt = new Date().toISOString();
  public totalConnections = 0;
  public totalPacketsIn = 0;
  public totalPacketsOut = 0;
  public totalAutoRegistered = 0;

  private readonly listeners = new Set<(event: { type: string; payload: unknown }) => void>();

  constructor() {
    this.data = this.load();
    // Ensure env-configured origins and targets stay synchronized when explicitly provided.
    const envOrigins = (process.env.ALLOWED_ORIGINS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const o of envOrigins) {
      if (!this.data.config.allowedOrigins.includes(o)) {
        this.data.config.allowedOrigins.push(o);
      }
    }
    if (!this.data.config.allowedOrigins.includes('https://l2-web.libertastra.workers.dev')) {
      this.data.config.allowedOrigins.unshift('https://l2-web.libertastra.workers.dev');
    }
    if (process.env.KILLER_LOGIN_TARGET && !this.data.config.loginTarget) {
      this.data.config.loginTarget = process.env.KILLER_LOGIN_TARGET.trim();
    }
    if (process.env.KILLER_GAME_TARGET && !this.data.config.gameTarget) {
      this.data.config.gameTarget = process.env.KILLER_GAME_TARGET.trim();
    }
  }

  private load(): PersistedData {
    try {
      if (fs.existsSync(DATA_FILE)) {
        const raw = fs.readFileSync(DATA_FILE, 'utf8');
        const parsed = JSON.parse(raw) as Partial<PersistedData>;
        const defaults = defaultPersistedData();
        return {
          adminClaimHash: typeof parsed.adminClaimHash === 'string' ? parsed.adminClaimHash : null,
          nextObjId: typeof parsed.nextObjId === 'number' && parsed.nextObjId > 1000 ? parsed.nextObjId : defaults.nextObjId,
          config: { ...defaults.config, ...(parsed.config || {}) },
          accounts: parsed.accounts && typeof parsed.accounts === 'object' ? parsed.accounts : {},
          characters: Array.isArray(parsed.characters) ? parsed.characters : [],
        };
      }
    } catch {
      // Fall back to fresh defaults if file is unreadable
    }
    return defaultPersistedData();
  }

  private persist(): void {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      const tmpPath = `${DATA_FILE}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.data, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmpPath, DATA_FILE);
    } catch {
      // Ignore write failures in read-only sandboxes; keep in-memory state consistent.
    }
  }

  public subscribe(fn: (event: { type: string; payload: unknown }) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  public emit(type: string, payload: unknown): void {
    for (const fn of this.listeners) {
      try {
        fn({ type, payload });
      } catch {
        // Never let a subscriber error interrupt gateway IO.
      }
    }
  }

  public getConfig(): ServerConfig {
    return { ...this.data.config, allowedOrigins: [...this.data.config.allowedOrigins] };
  }

  public updateConfig(patch: Partial<ServerConfig>): ServerConfig {
    this.data.config = {
      ...this.data.config,
      ...patch,
      allowedOrigins: patch.allowedOrigins ? [...patch.allowedOrigins] : this.data.config.allowedOrigins,
    };
    this.persist();
    const snap = this.getConfig();
    this.emit('config', snap);
    return snap;
  }

  // --- Admin Auth ---
  public isAdminConfigured(): boolean {
    return Boolean((process.env.ADMIN_PASSCODE || '').trim()) || Boolean(this.data.adminClaimHash);
  }

  public isEnvAdminPasscode(): boolean {
    return Boolean((process.env.ADMIN_PASSCODE || '').trim());
  }

  public claimAdminPassword(password: string): { ok: boolean; error?: string } {
    if (this.isEnvAdminPasscode()) {
      return { ok: false, error: 'Пароль адміністратора вже задано через змінну ADMIN_PASSCODE.' };
    }
    if (this.data.adminClaimHash) {
      return { ok: false, error: 'Пароль адміністратора вже встановлено.' };
    }
    if (typeof password !== 'string' || password.length < 6 || password.length > 128) {
      return { ok: false, error: 'Пароль має містити від 6 до 128 символів.' };
    }
    this.data.adminClaimHash = hashPassword(password);
    this.persist();
    return { ok: true };
  }

  public verifyAdminPassword(password: string): boolean {
    if (typeof password !== 'string' || !password) return false;
    const envPass = (process.env.ADMIN_PASSCODE || '').trim();
    if (envPass) {
      const a = crypto.createHash('sha256').update(password).digest();
      const b = crypto.createHash('sha256').update(envPass).digest();
      return crypto.timingSafeEqual(a, b);
    }
    if (!this.data.adminClaimHash) return false;
    return verifyPassword(password, this.data.adminClaimHash);
  }

  public issueAdminToken(): string {
    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    this.adminTokens.set(token, { createdAt: now, expiresAt: now + 12 * 60 * 60 * 1000 });
    return token;
  }

  public verifyAdminToken(token: string | undefined): boolean {
    if (!token || token.length < 32) return false;
    const entry = this.adminTokens.get(token);
    if (!entry) return false;
    if (Date.now() > entry.expiresAt) {
      this.adminTokens.delete(token);
      return false;
    }
    return true;
  }

  public revokeAdminToken(token: string | undefined): void {
    if (token) this.adminTokens.delete(token);
  }

  // --- Accounts & Auto-Registration ---
  public authenticateOrAutoRegister(
    rawUsername: string,
    rawPassword: string,
    remoteIp: string,
  ): {
    status: 'ok' | 'auto_registered' | 'invalid_password' | 'banned' | 'invalid_credentials' | 'registration_disabled';
    account?: AccountRecord;
  } {
    const username = rawUsername.trim().toLowerCase();
    if (!/^[a-z0-9_.-]{3,14}$/.test(username) || !rawPassword || rawPassword.length < 1 || rawPassword.length > 32) {
      return { status: 'invalid_credentials' };
    }

    const now = new Date().toISOString();
    const existing = this.data.accounts[username];

    if (!existing) {
      if (!this.data.config.autoCreateAccounts) {
        return { status: 'registration_disabled' };
      }
      const created: AccountRecord = {
        username,
        passwordHash: hashPassword(rawPassword),
        accessLevel: 0,
        createdAt: now,
        lastLoginAt: now,
        lastIp: remoteIp,
        banned: false,
        loginCount: 1,
      };
      this.data.accounts[username] = created;
      this.totalAutoRegistered += 1;
      this.persist();
      this.emit('account', this.toPublicAccount(created));
      this.addChatMessage('SYSTEM', 'SYSTEM', `Зареєстровано новий акаунт: ${username}`);
      return { status: 'auto_registered', account: created };
    }

    if (existing.banned) {
      return { status: 'banned' };
    }

    if (!verifyPassword(rawPassword, existing.passwordHash)) {
      return { status: 'invalid_password' };
    }

    existing.lastLoginAt = now;
    existing.lastIp = remoteIp;
    existing.loginCount += 1;
    this.persist();
    this.emit('account', this.toPublicAccount(existing));
    return { status: 'ok', account: existing };
  }

  public issueSessionKeys(username: string): SessionKeyEntry {
    const key: SessionKeyEntry = {
      username,
      loginOk1: crypto.randomInt(1, 0x7fffffff),
      loginOk2: crypto.randomInt(1, 0x7fffffff),
      playOk1: crypto.randomInt(1, 0x7fffffff),
      playOk2: crypto.randomInt(1, 0x7fffffff),
      createdAt: Date.now(),
    };
    this.sessionKeys.set(username, key);
    return key;
  }

  public verifyGameSession(
    username: string,
    playOk1: number,
    playOk2: number,
    loginOk1: number,
    loginOk2: number,
  ): boolean {
    const normalized = username.trim().toLowerCase();
    const entry = this.sessionKeys.get(normalized);
    if (!entry) return false;
    if (Date.now() - entry.createdAt > 15 * 60 * 1000) {
      this.sessionKeys.delete(normalized);
      return false;
    }
    return (
      entry.playOk1 === playOk1 &&
      entry.playOk2 === playOk2 &&
      entry.loginOk1 === loginOk1 &&
      entry.loginOk2 === loginOk2
    );
  }

  public toPublicAccount(acc: AccountRecord): PublicAccount {
    let online = false;
    for (const conn of this.activeConnections.values()) {
      if (conn.account === acc.username) {
        online = true;
        break;
      }
    }
    const charCount = this.data.characters.filter((c) => c.account === acc.username).length;
    return {
      username: acc.username,
      accessLevel: acc.accessLevel,
      createdAt: acc.createdAt,
      lastLoginAt: acc.lastLoginAt,
      lastIp: acc.lastIp,
      banned: acc.banned,
      loginCount: acc.loginCount,
      characterCount: charCount,
      online,
    };
  }

  public listAccounts(): PublicAccount[] {
    return Object.values(this.data.accounts)
      .map((a) => this.toPublicAccount(a))
      .sort((a, b) => b.lastLoginAt.localeCompare(a.lastLoginAt));
  }

  public setAccountBanned(username: string, banned: boolean): PublicAccount | null {
    const acc = this.data.accounts[username.toLowerCase()];
    if (!acc) return null;
    acc.banned = banned;
    this.persist();
    const pub = this.toPublicAccount(acc);
    this.emit('account', pub);
    return pub;
  }

  public deleteAccount(username: string): boolean {
    const key = username.toLowerCase();
    if (!this.data.accounts[key]) return false;
    delete this.data.accounts[key];
    this.data.characters = this.data.characters.filter((c) => c.account !== key);
    this.sessionKeys.delete(key);
    this.persist();
    this.emit('account:deleted', { username: key });
    return true;
  }

  // --- Characters ---
  public getCharactersByAccount(username: string): CharacterRecord[] {
    const key = username.toLowerCase();
    return this.data.characters.filter((c) => c.account === key);
  }

  public listAllCharacters(): CharacterRecord[] {
    return [...this.data.characters];
  }

  public createCharacter(params: {
    account: string;
    name: string;
    race: number;
    classId: number;
    sex: number;
    face: number;
    hairStyle: number;
    hairColor: number;
  }): { ok: boolean; character?: CharacterRecord; reason?: number; error?: string } {
    const account = params.account.toLowerCase();
    const name = params.name.trim();
    if (!/^[a-zA-Z0-9]{3,16}$/.test(name)) {
      return { ok: false, reason: 0x03, error: 'Ім’я має містити 3–16 латинських літер або цифр.' };
    }
    const existingAccountChars = this.getCharactersByAccount(account);
    if (existingAccountChars.length >= 7) {
      return { ok: false, reason: 0x01, error: 'Досягнуто ліміт персонажів на акаунті (7).' };
    }
    if (this.data.characters.some((c) => c.name.toLowerCase() === name.toLowerCase())) {
      return { ok: false, reason: 0x02, error: 'Персонаж із таким ім’ям уже існує.' };
    }

    // Starting village coordinates (Talking Island / Elven / Dark Elf / Orc / Dwarf)
    const spawns: Record<number, { x: number; y: number; z: number; hp: number; mp: number }> = {
      0: { x: -84318, y: 244579, z: -3730, hp: 112, mp: 39 }, // Human - Talking Island
      1: { x: 46934, y: 51467, z: -2977, hp: 105, mp: 46 }, // Elf - Elven Village
      2: { x: 9745, y: 15606, z: -4574, hp: 102, mp: 49 }, // Dark Elf
      3: { x: -45142, y: -112584, z: -240, hp: 128, mp: 35 }, // Orc
      4: { x: 115113, y: -178212, z: -901, hp: 122, mp: 33 }, // Dwarf
    };
    const race = Math.max(0, Math.min(4, params.race | 0));
    const spawn = spawns[race] || spawns[0];

    const char: CharacterRecord = {
      objId: this.data.nextObjId++,
      account,
      name,
      race,
      classId: params.classId | 0,
      sex: params.sex ? 1 : 0,
      face: Math.max(0, Math.min(2, params.face | 0)),
      hairStyle: Math.max(0, Math.min(6, params.hairStyle | 0)),
      hairColor: Math.max(0, Math.min(3, params.hairColor | 0)),
      level: 1,
      hp: spawn.hp,
      maxHp: spawn.hp,
      mp: spawn.mp,
      maxMp: spawn.mp,
      sp: 0,
      exp: 0,
      x: spawn.x,
      y: spawn.y,
      z: spawn.z,
      karma: 0,
      pvpKills: 0,
      pkKills: 0,
      createdAt: new Date().toISOString(),
    };

    this.data.characters.push(char);
    this.persist();
    this.emit('character', char);
    return { ok: true, character: char };
  }

  public deleteCharacterBySlot(account: string, slot: number): boolean {
    const chars = this.getCharactersByAccount(account);
    const target = chars[slot];
    if (!target) return false;
    this.data.characters = this.data.characters.filter((c) => c.objId !== target.objId);
    this.persist();
    this.emit('character:deleted', { objId: target.objId });
    return true;
  }

  public getCharacterBySlot(account: string, slot: number): CharacterRecord | undefined {
    return this.getCharactersByAccount(account)[slot];
  }

  public updateCharacterPosition(objId: number, x: number, y: number, z: number): void {
    const char = this.data.characters.find((c) => c.objId === objId);
    if (!char) return;
    char.x = x;
    char.y = y;
    char.z = z;
  }

  // --- Packet Trace & Chat ---
  public recordPacket(entry: Omit<PacketTraceEntry, 'id' | 'ts'>): void {
    if (entry.direction === 'C->S') this.totalPacketsIn += 1;
    else this.totalPacketsOut += 1;

    const full: PacketTraceEntry = {
      id: crypto.randomUUID().slice(0, 8),
      ts: new Date().toISOString(),
      ...entry,
    };
    this.packetTrace.unshift(full);
    if (this.packetTrace.length > 160) this.packetTrace.length = 160;
    this.emit('packet', full);
  }

  public clearPacketTrace(): void {
    this.packetTrace.length = 0;
    this.emit('packet:clear', {});
  }

  public addChatMessage(sender: string, type: 'ALL' | 'SHOUT' | 'SYSTEM', text: string): WorldChatMessage {
    const msg: WorldChatMessage = {
      id: crypto.randomUUID().slice(0, 8),
      ts: new Date().toISOString(),
      sender,
      type,
      text: text.slice(0, 240),
    };
    this.chatLog.push(msg);
    if (this.chatLog.length > 80) this.chatLog.shift();
    this.emit('chat', msg);
    return msg;
  }

  public getStatsSnapshot() {
    let loginConns = 0;
    let gameConns = 0;
    let proxyConns = 0;
    for (const c of this.activeConnections.values()) {
      if (c.layer === 'LOGIN') loginConns += 1;
      else if (c.layer === 'GAME') gameConns += 1;
      else proxyConns += 1;
    }
    return {
      mode: this.data.config.mode,
      protocolVersion: this.data.config.protocolVersion,
      serverName: this.data.config.serverName,
      autoCreateAccounts: this.data.config.autoCreateAccounts,
      startedAt: this.startedAt,
      uptimeSec: Math.floor((Date.now() - Date.parse(this.startedAt)) / 1000),
      activeConnections: this.activeConnections.size,
      loginConnections: loginConns,
      gameConnections: gameConns,
      proxyConnections: proxyConns,
      totalConnections: this.totalConnections,
      totalAccounts: Object.keys(this.data.accounts).length,
      totalCharacters: this.data.characters.length,
      totalAutoRegistered: this.totalAutoRegistered,
      totalPacketsIn: this.totalPacketsIn,
      totalPacketsOut: this.totalPacketsOut,
    };
  }
}

export const store = new ServerStore();
