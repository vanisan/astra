import { encXORPass } from './blowfish.ts';
import { C4_STATIC_BLOWFISH_KEY } from './c4Crypto.ts';
import type { CharacterRecord, InitFormat, ServerConfig } from './store.ts';

export class PacketWriter {
  private chunks: Buffer[] = [];

  public writeC(value: number): this {
    const b = Buffer.alloc(1);
    b.writeUInt8(value & 0xff, 0);
    this.chunks.push(b);
    return this;
  }

  public writeH(value: number): this {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(value & 0xffff, 0);
    this.chunks.push(b);
    return this;
  }

  public writeD(value: number): this {
    const b = Buffer.alloc(4);
    b.writeInt32LE(value | 0, 0);
    this.chunks.push(b);
    return this;
  }

  public writeQ(value: bigint | number): this {
    const b = Buffer.alloc(8);
    b.writeBigInt64LE(BigInt(value), 0);
    this.chunks.push(b);
    return this;
  }

  public writeF(value: number): this {
    const b = Buffer.alloc(8);
    b.writeDoubleLE(value, 0);
    this.chunks.push(b);
    return this;
  }

  public writeS(value: string): this {
    // L2 Game Server UTF-16LE null-terminated string
    const strBuf = Buffer.from(value, 'utf16le');
    this.chunks.push(strBuf);
    this.chunks.push(Buffer.from([0, 0]));
    return this;
  }

  public writeB(bytes: Uint8Array): this {
    this.chunks.push(Buffer.from(bytes));
    return this;
  }

  public toBuffer(): Buffer {
    return Buffer.concat(this.chunks);
  }
}

export class PacketReader {
  private offset = 0;
  private readonly buf: Buffer;

  constructor(buf: Buffer) {
    this.buf = buf;
  }

  public remaining(): number {
    return Math.max(0, this.buf.length - this.offset);
  }

  public readC(): number {
    if (this.offset + 1 > this.buf.length) return 0;
    return this.buf.readUInt8(this.offset++);
  }

  public readH(): number {
    if (this.offset + 2 > this.buf.length) return 0;
    const v = this.buf.readUInt16LE(this.offset);
    this.offset += 2;
    return v;
  }

  public readD(): number {
    if (this.offset + 4 > this.buf.length) return 0;
    const v = this.buf.readInt32LE(this.offset);
    this.offset += 4;
    return v;
  }

  public readB(len: number): Buffer {
    const actual = Math.min(len, this.remaining());
    const slice = this.buf.subarray(this.offset, this.offset + actual);
    this.offset += actual;
    return Buffer.from(slice);
  }

  public readS(): string {
    const start = this.offset;
    while (this.offset + 1 < this.buf.length) {
      const ch = this.buf.readUInt16LE(this.offset);
      this.offset += 2;
      if (ch === 0) {
        return this.buf.subarray(start, this.offset - 2).toString('utf16le');
      }
    }
    return this.buf.subarray(start, this.offset).toString('utf16le');
  }
}

/**
 * Wrap any raw packet payload with the standard L2 2-byte little-endian total length header.
 */
export function framePacket(payload: Buffer): Buffer {
  const out = Buffer.alloc(2 + payload.length);
  out.writeUInt16LE(out.length, 0);
  payload.copy(out, 2);
  return out;
}

export function formatHexPreview(buf: Buffer, maxBytes = 24): string {
  const slice = buf.subarray(0, maxBytes);
  const hex = Array.from(slice)
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(' ');
  return buf.length > maxBytes ? `${hex} ...` : hex;
}

// --- Login Server Packets (Protocol 656) ---

export function buildLoginInitPacket(
  sessionId: number,
  scrambledModulus: Buffer,
  initFormat: InitFormat,
): Buffer {
  if (initFormat === 'c4_killer') {
    // Exact w3nder/lineage-rust C4 (L2Killer) plaintext 9-byte Init packet:
    // opcode(0x00) + sessionId(i32le) + protocol(i32le = 656)
    return new PacketWriter()
      .writeC(0x00)
      .writeD(sessionId)
      .writeD(656)
      .toBuffer();
  }

  if (initFormat === 'c4_c621') {
    const w = new PacketWriter()
      .writeC(0x00)
      .writeD(sessionId)
      .writeD(0x0000c621)
      .writeB(scrambledModulus) // 128 bytes
      // 16 bytes GameGuard fields
      .writeD(0x29dd954e)
      .writeD(0x77c39cfc)
      .writeD(0x97adb620)
      .writeD(0x07bde0f7)
      // 16 bytes Blowfish key (C4 static truncated to 16 bytes)
      .writeB(C4_STATIC_BLOWFISH_KEY.subarray(0, 16))
      .writeC(0x00);

    const payload = w.toBuffer();
    // Reserve 8 bytes for XOR pass trailer & checksum and align to 8 bytes
    const paddedSize = Math.ceil((payload.length + 8) / 8) * 8;
    const padded = Buffer.alloc(paddedSize, 0);
    payload.copy(padded, 0);
    encXORPass(padded, 0, padded.length, 0x12345678);
    return padded;
  }

  // Classic C4 0x0000785a Init packet (matches L2J C4 / Scions of Destiny protocol 656)
  return new PacketWriter()
    .writeC(0x00)
    .writeD(sessionId)
    .writeD(0x0000785a)
    .writeB(scrambledModulus)
    .toBuffer();
}

export function buildGGAuthPacket(sessionId: number): Buffer {
  return new PacketWriter()
    .writeC(0x0b)
    .writeD(sessionId)
    .writeD(0x00)
    .writeD(0x00)
    .writeD(0x00)
    .writeD(0x00)
    .toBuffer();
}

export function buildLoginOkPacket(loginOk1: number, loginOk2: number): Buffer {
  return new PacketWriter()
    .writeC(0x03)
    .writeD(loginOk1)
    .writeD(loginOk2)
    .writeD(0x00)
    .writeD(0x00)
    .writeD(0x000003ea)
    .writeD(0x00)
    .writeD(0x00)
    .writeD(0x00)
    .writeB(Buffer.alloc(16, 0))
    .toBuffer();
}

/**
 * LoginFail reasons:
 * 0x01 SYSTEM_ERROR_LOGIN_LATER
 * 0x02 PASSWORD_DOES_NOT_MATCH_THIS_ACCOUNT
 * 0x03 USER_OR_PASS_WRONG
 * 0x04 ACCESS_FAILED_TRY_LATER
 * 0x07 ACCOUNT_IN_USE
 * 0x09 ACCOUNT_BANNED
 */
export function buildLoginFailPacket(reason: number): Buffer {
  return new PacketWriter().writeC(0x01).writeD(reason).toBuffer();
}

function parseIpv4Bytes(ip: string): [number, number, number, number] {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (!m) return [127, 0, 0, 1];
  return [
    Math.min(255, Number(m[1])),
    Math.min(255, Number(m[2])),
    Math.min(255, Number(m[3])),
    Math.min(255, Number(m[4])),
  ];
}

export function buildServerListPacket(config: ServerConfig, onlinePlayers: number): Buffer {
  const [ip1, ip2, ip3, ip4] = parseIpv4Bytes(config.publicGameIp);
  return new PacketWriter()
    .writeC(0x04) // ServerList
    .writeC(1) // server count
    .writeC(config.serverId) // lastServer
    .writeC(config.serverId) // serverId
    .writeC(ip1)
    .writeC(ip2)
    .writeC(ip3)
    .writeC(ip4)
    .writeD(config.publicGamePort)
    .writeC(0x00) // age limit
    .writeC(0x01) // PvP server
    .writeH(onlinePlayers)
    .writeH(config.maxPlayers)
    .writeC(0x01) // online status
    .writeD(0x00) // extra flags (normal)
    .writeC(0x00) // brackets
    .toBuffer();
}

export function buildPlayOkPacket(playOk1: number, playOk2: number): Buffer {
  return new PacketWriter()
    .writeC(0x07)
    .writeD(playOk1)
    .writeD(playOk2)
    .toBuffer();
}

export function buildPlayFailPacket(reason: number): Buffer {
  return new PacketWriter().writeC(0x06).writeC(reason).toBuffer();
}

// --- Game Server Packets (Protocol 656) ---

export function buildKeyPacket(seed: number, serverId = 1): Buffer {
  // Exact 14-byte KeyPacket matching w3nder/lineage-rust GameCrypt::from_key_packet:
  // [0]=0x00, [1]=0x01, [2..6]=seed(u32le), [6..10]=1(i32le), [10..14]=serverId(i32le)
  return new PacketWriter()
    .writeC(0x00)
    .writeC(0x01)
    .writeD(seed | 0)
    .writeD(0x01)
    .writeD(serverId | 0)
    .toBuffer();
}

export function buildCharSelectInfoPacket(chars: CharacterRecord[], playOk1: number): Buffer {
  const w = new PacketWriter().writeC(0x13).writeD(chars.length);

  for (const ch of chars) {
    w.writeS(ch.name)
      .writeD(ch.objId)
      .writeS(ch.account)
      .writeD(playOk1)
      .writeD(0) // clanId
      .writeD(0) // builder level
      .writeD(ch.sex)
      .writeD(ch.race)
      .writeD(ch.classId)
      .writeD(1) // active
      .writeD(ch.x)
      .writeD(ch.y)
      .writeD(ch.z)
      .writeF(ch.hp)
      .writeF(ch.mp)
      .writeD(ch.sp)
      .writeD(ch.exp)
      .writeD(ch.level)
      .writeD(ch.karma)
      .writeD(0)
      .writeD(0)
      .writeD(0)
      .writeD(0)
      .writeD(0)
      .writeD(0)
      .writeD(0)
      .writeD(0)
      .writeD(0);

    // 16 paperdoll objIds + 16 paperdoll itemIds (simplified C4 slots)
    for (let i = 0; i < 16; i++) w.writeD(0);
    for (let i = 0; i < 16; i++) w.writeD(0);

    w.writeD(ch.hairStyle)
      .writeD(ch.hairColor)
      .writeD(ch.face)
      .writeF(ch.maxHp)
      .writeF(ch.maxMp)
      .writeD(0) // delete days
      .writeD(ch.classId)
      .writeD(1) // selected
      .writeC(0); // enchant effect
  }

  return w.toBuffer();
}

export function buildCharCreateSuccessPacket(): Buffer {
  return new PacketWriter().writeC(0x19).writeD(0x01).toBuffer();
}

export function buildCharCreateFailPacket(reason: number): Buffer {
  return new PacketWriter().writeC(0x1a).writeD(reason).toBuffer();
}

export function buildCharDeleteOkPacket(): Buffer {
  return new PacketWriter().writeC(0x23).toBuffer();
}

export function buildCharSelectedPacket(ch: CharacterRecord, sessionId: number): Buffer {
  const w = new PacketWriter()
    .writeC(0x15)
    .writeS(ch.name)
    .writeD(ch.objId)
    .writeS('') // title
    .writeD(sessionId)
    .writeD(0) // clanId
    .writeD(0)
    .writeD(ch.sex)
    .writeD(ch.race)
    .writeD(ch.classId)
    .writeD(1) // active
    .writeD(ch.x)
    .writeD(ch.y)
    .writeD(ch.z)
    .writeF(ch.hp)
    .writeF(ch.mp)
    .writeD(ch.sp)
    .writeD(ch.exp)
    .writeD(ch.level)
    .writeD(ch.karma);

  // 40 x i32 middle block (matches w3nder/lineage-rust read_character_selected)
  for (let i = 0; i < 40; i++) {
    if (i === 1) w.writeD(40); // INT
    else if (i === 2) w.writeD(40); // STR
    else if (i === 3) w.writeD(40); // CON
    else if (i === 4) w.writeD(40); // MEN
    else if (i === 5) w.writeD(40); // DEX
    else if (i === 6) w.writeD(40); // WIT
    else w.writeD(0);
  }
  w.writeD(0); // inspector count
  w.writeD(0); // tail_head
  for (let i = 0; i < 4; i++) w.writeD(0); // tail[4]
  return w.toBuffer();
}

export function buildUserInfoPacket(ch: CharacterRecord): Buffer {
  const w = new PacketWriter()
    .writeC(0x04)
    .writeD(ch.x)
    .writeD(ch.y)
    .writeD(ch.z)
    .writeD(0) // heading
    .writeD(ch.objId)
    .writeS(ch.name)
    .writeD(ch.race)
    .writeD(ch.sex)
    .writeD(ch.classId)
    .writeD(ch.level)
    .writeD(ch.exp)
    .writeD(40) // STR
    .writeD(40) // DEX
    .writeD(40) // CON
    .writeD(40) // INT
    .writeD(40) // WIT
    .writeD(40) // MEN
    .writeD(ch.maxHp)
    .writeD(ch.hp)
    .writeD(ch.maxMp)
    .writeD(ch.mp)
    .writeD(ch.sp)
    .writeD(0) // current load
    .writeD(80000) // max load
    .writeD(20); // attack_range / active weapon item

  // 16 paperdoll objIds + 16 paperdoll itemIds
  for (let i = 0; i < 16; i++) w.writeD(0);
  for (let i = 0; i < 16; i++) w.writeD(0);

  // p_atk, atk_spd, p_def, evasion, accuracy, critical, m_atk, cast_spd, atk_reuse, m_def
  w.writeD(20).writeD(300).writeD(50).writeD(30).writeD(30).writeD(40).writeD(15).writeD(300).writeD(0).writeD(40);
  w.writeD(0); // pvp_flag
  w.writeD(ch.karma);
  // run, walk, swimRun, swimWalk, flyRun x2, flyWalk x2
  w.writeD(115).writeD(80).writeD(50).writeD(50).writeD(0).writeD(0).writeD(0).writeD(0);
  // speed_multiplier, atk_speed_multiplier, collision_radius, collision_height
  w.writeF(1.0).writeF(1.0).writeF(9.0).writeF(23.0);
  w.writeD(ch.hairStyle).writeD(ch.hairColor).writeD(ch.face);
  w.writeD(0); // builder_level
  w.writeS(''); // title
  w.writeD(0).writeD(0).writeD(0).writeD(0).writeD(0); // clan/crest/ally/crest/relation
  w.writeC(0).writeC(0).writeC(0); // mount, private_store, dwarven_craft
  w.writeD(ch.pkKills).writeD(ch.pvpKills);
  w.writeH(0); // cubics count
  w.writeC(0); // looking for party
  w.writeD(0); // abnormal_effect
  w.writeC(0); // unk
  w.writeB(Buffer.alloc(32, 0)); // privileges (32B)
  w.writeH(0).writeH(0); // recom_left, recom_have
  w.writeD(0);
  w.writeH(80); // inventory_limit
  w.writeD(0).writeD(0);
  w.writeD(40).writeD(40); // max_cp, cp
  w.writeC(0).writeC(0); // enchant_effect, unk
  w.writeD(0);
  w.writeC(0).writeC(0).writeC(0); // noble, hero, unk
  w.writeD(0).writeD(0).writeD(0);
  w.writeD(0xffffff); // name_color
  return w.toBuffer();
}

export function buildCreatureSayPacket(objId: number, textType: number, sender: string, message: string): Buffer {
  return new PacketWriter()
    .writeC(0x4a)
    .writeD(objId)
    .writeD(textType) // 0=ALL, 1=SHOUT, 10=ANNOUNCEMENT
    .writeS(sender)
    .writeS(message)
    .toBuffer();
}

export function buildMoveToLocationPacket(
  objId: number,
  toX: number,
  toY: number,
  toZ: number,
  fromX: number,
  fromY: number,
  fromZ: number,
): Buffer {
  return new PacketWriter()
    .writeC(0x01)
    .writeD(objId)
    .writeD(toX)
    .writeD(toY)
    .writeD(toZ)
    .writeD(fromX)
    .writeD(fromY)
    .writeD(fromZ)
    .toBuffer();
}

export function buildLogoutOkPacket(): Buffer {
  return new PacketWriter().writeC(0x7e).toBuffer();
}
