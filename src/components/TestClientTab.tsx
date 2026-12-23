import { useEffect, useRef, useState } from 'react';
import { LogOut, Plus, Send, Trash2 } from 'lucide-react';
import {
  runC4LoginAndConnectGame,
  type ClientStepLog,
  type GameSessionBridge,
  type LobbyCharacter,
  type ServerEntry,
} from '../lib/c4Client';

const RACES = [
  { id: 0, label: 'Людина', fighterClass: 0, mysticClass: 10 },
  { id: 1, label: 'Ельф', fighterClass: 18, mysticClass: 25 },
  { id: 2, label: 'Темний Ельф', fighterClass: 31, mysticClass: 38 },
  { id: 3, label: 'Орк', fighterClass: 44, mysticClass: 49 },
  { id: 4, label: 'Гном', fighterClass: 53, mysticClass: 53 },
];

const CLASS_NAMES: Record<number, string> = {
  0: 'Human Fighter',
  10: 'Human Mystic',
  18: 'Elven Fighter',
  25: 'Elven Mystic',
  31: 'Dark Fighter',
  38: 'Dark Mystic',
  44: 'Orc Fighter',
  49: 'Orc Mystic',
  53: 'Dwarven Fighter',
};

interface ChatLine {
  id: string;
  sender: string;
  type: number;
  text: string;
}

export function TestClientTab() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [status, setStatus] = useState<'idle' | 'connecting' | 'lobby' | 'world'>('idle');
  const [error, setError] = useState('');
  const [logs, setLogs] = useState<ClientStepLog[]>([]);
  const [servers, setServers] = useState<ServerEntry[]>([]);
  const [characters, setCharacters] = useState<LobbyCharacter[]>([]);
  const [activeChar, setActiveChar] = useState<LobbyCharacter | null>(null);
  const [chatLines, setChatLines] = useState<ChatLine[]>([]);
  const [chatInput, setChatInput] = useState('');

  // Create character form
  const [newCharName, setNewCharName] = useState('');
  const [newRace, setNewRace] = useState(0);
  const [newSex, setNewSex] = useState(0);
  const [newArchetype, setNewArchetype] = useState<'fighter' | 'mystic'>('fighter');

  const bridgeRef = useRef<GameSessionBridge | null>(null);
  const logEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  useEffect(() => {
    return () => {
      bridgeRef.current?.logout();
    };
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!/^[a-zA-Z0-9_.-]{3,14}$/.test(username.trim())) {
      setError('Логін має містити 3–14 латинських літер, цифр або _ . -');
      return;
    }
    if (password.length < 1) {
      setError('Введіть пароль.');
      return;
    }

    setStatus('connecting');
    setLogs([]);
    setCharacters([]);
    setServers([]);
    setActiveChar(null);
    setChatLines([]);

    try {
      const bridge = await runC4LoginAndConnectGame({
        username: username.trim(),
        password,
        onLog: (entry) => setLogs((prev) => [...prev.slice(-60), entry]),
        onServerList: (list) => setServers(list),
        onCharacters: (list) => {
          setCharacters(list);
          setStatus((curr) => (curr === 'world' ? 'world' : 'lobby'));
        },
        onEnteredWorld: (ch) => {
          setActiveChar(ch);
          setStatus('world');
        },
        onWorldChat: (sender, type, text) => {
          setChatLines((prev) => [
            ...prev.slice(-80),
            { id: `${Date.now()}-${Math.random()}`, sender, type, text },
          ]);
        },
        onClosed: (reason) => {
          bridgeRef.current = null;
          setStatus('idle');
          setLogs((prev) => [
            ...prev,
            { ts: new Date().toLocaleTimeString('uk-UA'), stage: 'INFO', text: `Сесію завершено: ${reason}` },
          ]);
        },
      });
      bridgeRef.current = bridge;
    } catch (err) {
      setStatus('idle');
      setError(err instanceof Error ? err.message : 'Не вдалося підключитися до сервера.');
    }
  };

  const handleCreateChar = (e: React.FormEvent) => {
    e.preventDefault();
    if (!bridgeRef.current) return;
    if (!/^[a-zA-Z0-9]{3,16}$/.test(newCharName.trim())) {
      setError('Ім’я персонажа: 3–16 латинських літер або цифр.');
      return;
    }
    setError('');
    const raceInfo = RACES[newRace] || RACES[0];
    const classId = newArchetype === 'mystic' ? raceInfo.mysticClass : raceInfo.fighterClass;
    bridgeRef.current.sendCreateCharacter(newCharName.trim(), raceInfo.id, newSex, classId);
    setNewCharName('');
  };

  const handleSendChat = (e: React.FormEvent) => {
    e.preventDefault();
    if (!bridgeRef.current || !chatInput.trim()) return;
    bridgeRef.current.sendChat(chatInput.trim(), false);
    setChatInput('');
  };

  const handleLogout = () => {
    bridgeRef.current?.logout();
    bridgeRef.current = null;
    setStatus('idle');
    setActiveChar(null);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      {/* Left Interactive Panel */}
      <div className="lg:col-span-7 bg-[#111827] border border-[#1E293B] rounded-lg p-6 space-y-6">
        <div className="flex items-start justify-between gap-4 border-b border-[#1E293B] pb-4">
          <div>
            <h2 className="text-xl font-semibold text-[#F1F5F9]">Вхід у C4 через WSS (Автореєстрація)</h2>
            <p className="text-sm text-[#94A3B8] mt-1">
              Справжній бінарний обмін пакетами Protocol 656 по <span className="font-mono text-[#CBD5E1]">/ws/login</span> і <span className="font-mono text-[#CBD5E1]">/ws/game</span>. Новий логін створює акаунт автоматично.
            </p>
          </div>
          {status !== 'idle' && (
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#2D3B52] text-[#CBD5E1] hover:bg-[#192234] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              Вийти
            </button>
          )}
        </div>

        {error && (
          <div className="rounded-md border border-red-900/60 bg-red-950/30 px-4 py-3 text-sm text-red-300">
            {error}
          </div>
        )}

        {status === 'idle' || status === 'connecting' ? (
          <form onSubmit={handleLogin} className="space-y-4 max-w-md">
            <div>
              <label htmlFor="l2-login" className="block text-xs font-medium text-[#CBD5E1] mb-1.5">
                Логін (якщо не існує — буде створено)
              </label>
              <input
                id="l2-login"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="hero_c4"
                maxLength={14}
                autoComplete="username"
                disabled={status === 'connecting'}
                className="w-full px-3.5 py-2.5 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A] font-mono"
              />
            </div>

            <div>
              <label htmlFor="l2-password" className="block text-xs font-medium text-[#CBD5E1] mb-1.5">
                Пароль (зберігається як scrypt-хеш)
              </label>
              <input
                id="l2-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                maxLength={32}
                autoComplete="current-password"
                disabled={status === 'connecting'}
                className="w-full px-3.5 py-2.5 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A] font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={status === 'connecting'}
              className="px-5 py-2.5 text-sm font-semibold rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] transition-colors disabled:opacity-60 cursor-pointer"
            >
              {status === 'connecting' ? 'Шифрування та підключення...' : 'Увійти / Зареєструватися'}
            </button>
          </form>
        ) : status === 'lobby' ? (
          <div className="space-y-6">
            {servers.length > 0 && (
              <div className="text-xs text-[#94A3B8] font-mono">
                Сервер #{servers[0].id} · {servers[0].ip}:{servers[0].port} · Онлайн {servers[0].online}/{servers[0].maxPlayers}
              </div>
            )}

            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-[#F1F5F9]">Вибір персонажа ({characters.length}/7)</h3>
              {characters.length === 0 ? (
                <p className="text-sm text-[#64748B] py-4">На цьому акаунті ще немає персонажів. Створіть першого нижче.</p>
              ) : (
                <div className="divide-y divide-[#1E293B] border border-[#1E293B] rounded-md bg-[#0B0F17]">
                  {characters.map((ch) => (
                    <div key={ch.objId} className="px-4 py-3 flex items-center justify-between gap-4">
                      <div>
                        <p className="text-sm font-semibold text-[#F1F5F9]">{ch.name}</p>
                        <p className="text-xs text-[#94A3B8] font-mono">
                          Рівень {ch.level} · {CLASS_NAMES[ch.classId] || `Class ${ch.classId}`} · HP {Math.round(ch.hp)}/{Math.round(ch.maxHp)}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => bridgeRef.current?.sendSelectCharacter(ch.slot)}
                          className="px-3.5 py-1.5 text-xs font-semibold rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] cursor-pointer"
                        >
                          Увійти в світ
                        </button>
                        <button
                          type="button"
                          onClick={() => bridgeRef.current?.sendDeleteCharacter(ch.slot)}
                          aria-label={`Видалити ${ch.name}`}
                          className="p-1.5 rounded-md border border-[#273449] text-[#94A3B8] hover:text-red-400 hover:border-red-900/60 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {characters.length < 7 && (
              <form onSubmit={handleCreateChar} className="pt-4 border-t border-[#1E293B] space-y-4">
                <h3 className="text-sm font-semibold text-[#F1F5F9]">Новий персонаж</h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <input
                    type="text"
                    value={newCharName}
                    onChange={(e) => setNewCharName(e.target.value)}
                    placeholder="Ім'я (латиницею)"
                    maxLength={16}
                    className="px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A] font-mono"
                  />
                  <select
                    value={newRace}
                    onChange={(e) => setNewRace(Number(e.target.value))}
                    className="px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
                  >
                    {RACES.map((r) => (
                      <option key={r.id} value={r.id}>{r.label}</option>
                    ))}
                  </select>
                  <select
                    value={newArchetype}
                    onChange={(e) => setNewArchetype(e.target.value as 'fighter' | 'mystic')}
                    className="px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
                  >
                    <option value="fighter">Воїн (Fighter)</option>
                    {newRace !== 4 && <option value="mystic">Маг (Mystic)</option>}
                  </select>
                  <select
                    value={newSex}
                    onChange={(e) => setNewSex(Number(e.target.value))}
                    className="px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
                  >
                    <option value={0}>Чоловік</option>
                    <option value={1}>Жінка</option>
                  </select>
                </div>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md border border-[#D4A14A] text-[#D4A14A] hover:bg-[#D4A14A]/10 transition-colors cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Створити персонажа
                </button>
              </form>
            )}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="rounded-md border border-[#1E293B] bg-[#0B0F17] p-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="text-base font-semibold text-[#F1F5F9]">{activeChar?.name}</p>
                <p className="text-xs text-[#94A3B8] font-mono tabular-nums">
                  Lv.{activeChar?.level} · {CLASS_NAMES[activeChar?.classId ?? 0]} · ({activeChar?.x}, {activeChar?.y}, {activeChar?.z})
                </p>
              </div>
              <p className="text-xs text-emerald-400">Сесія у світі активна</p>
            </div>

            <div className="rounded-md border border-[#1E293B] bg-[#0B0F17] h-64 overflow-y-auto p-3 space-y-1.5 font-mono text-xs">
              {chatLines.length === 0 ? (
                <p className="text-[#475569]">Очікування повідомлень із сервера...</p>
              ) : (
                chatLines.map((line) => (
                  <div key={line.id} className={line.type === 10 ? 'text-[#D4A14A]' : 'text-[#E5E9F0]'}>
                    <span className="text-[#64748B]">[{line.sender}]</span> {line.text}
                  </div>
                ))
              )}
            </div>

            <form onSubmit={handleSendChat} className="flex gap-2">
              <input
                type="text"
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                placeholder="Написати в ігровий чат (Say2 0x38)..."
                maxLength={200}
                className="flex-1 px-3.5 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A]"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] cursor-pointer"
              >
                <Send className="w-4 h-4" />
                Надіслати
              </button>
            </form>
          </div>
        )}
      </div>

      {/* Right Protocol Log */}
      <div className="lg:col-span-5 bg-[#111827] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1E293B] flex items-center justify-between">
          <h3 className="text-sm font-semibold text-[#F1F5F9]">Журнал рукостискання (Protocol 656)</h3>
          <span className="text-xs text-[#64748B] font-mono tabular-nums">{logs.length} подій</span>
        </div>
        <div className="p-4 bg-[#0B0F17] h-[420px] overflow-y-auto font-mono text-xs space-y-2">
          {logs.length === 0 ? (
            <p className="text-[#475569]">
              Тут відображатиметься реальний обмін зашифрованими C4 пакетами (Init, GGAuth, RSA AuthLogin, LoginOk, ServerList, PlayOk, KeyPacket, CharSelectInfo).
            </p>
          ) : (
            logs.map((entry, idx) => (
              <div key={`${entry.ts}-${idx}`} className="leading-relaxed">
                <span className="text-[#475569]">{entry.ts}</span>{' '}
                <span
                  className={
                    entry.stage === 'ERR'
                      ? 'text-red-400'
                      : entry.stage === 'LOGIN'
                        ? 'text-[#D4A14A]'
                        : entry.stage === 'GAME'
                          ? 'text-emerald-400'
                          : 'text-[#94A3B8]'
                  }
                >
                  [{entry.stage}]
                </span>{' '}
                <span className="text-[#CBD5E1]">{entry.text}</span>
              </div>
            ))
          )}
          <div ref={logEndRef} />
        </div>
      </div>
    </div>
  );
}
