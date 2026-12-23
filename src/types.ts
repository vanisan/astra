export type TabKey = 'overview' | 'client' | 'packets' | 'accounts' | 'settings';

export interface ServerStats {
  mode: 'embedded' | 'proxy';
  protocolVersion: number;
  serverName: string;
  autoCreateAccounts: boolean;
  startedAt: string;
  uptimeSec: number;
  activeConnections: number;
  loginConnections: number;
  gameConnections: number;
  proxyConnections: number;
  totalConnections: number;
  totalAccounts: number;
  totalCharacters: number;
  totalAutoRegistered: number;
  totalPacketsIn: number;
  totalPacketsOut: number;
}

export interface GatewayInfo {
  ok: boolean;
  name: string;
  protocol: number;
  mode: 'embedded' | 'proxy';
  initFormat: 'c4_killer' | 'c4_785a' | 'c4_c621';
  autoCreateAccounts: boolean;
  webClientOrigin: string;
  manifestUrl: string;
  endpoints: {
    http: string;
    gateway: string;
    login: string;
    game: string;
    loginAlias: string;
    gameAlias: string;
    console: string;
  };
  crypto: {
    rsaBits: number;
    rsaFingerprint: string;
    blowfishKeyPreset: 'il_16' | 'c4_20' | 'c4_21' | 'c1_21';
    blowfishEndian: 'le' | 'be';
    blowfishKeyHex: string;
  };
  stats: ServerStats;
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

export interface CharacterRecord {
  objId: number;
  account: string;
  name: string;
  race: number;
  classId: number;
  sex: number;
  level: number;
  hp: number;
  maxHp: number;
  mp: number;
  maxMp: number;
  x: number;
  y: number;
  z: number;
  createdAt: string;
}

export interface AdminConfig {
  mode: 'embedded' | 'proxy';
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
  initFormat: 'c4_killer' | 'c4_785a' | 'c4_c621';
  blowfishKeyPreset: 'il_16' | 'c4_20' | 'c4_21' | 'c1_21';
  blowfishEndian: 'le' | 'be';
  publicGameIp: string;
  publicGamePort: number;
}

export interface ManifestCheckResult {
  ok: boolean;
  url: string;
  fileCount?: number;
  totalBytes?: number;
  samplePaths?: string[];
  checkedAt?: string;
  error?: string;
}
