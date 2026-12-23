import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Send, Trash2 } from 'lucide-react';
import type { CharacterRecord, PublicAccount } from '../types';
import { AdminGate } from './AdminGate';

interface AccountsTabProps {
  adminToken: string | null;
  adminConfigured: boolean;
  adminEnvManaged: boolean;
  onAuthenticated: (token: string) => void;
}

export function AccountsTab({
  adminToken,
  adminConfigured,
  adminEnvManaged,
  onAuthenticated,
}: AccountsTabProps) {
  const [accounts, setAccounts] = useState<PublicAccount[]>([]);
  const [characters, setCharacters] = useState<CharacterRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [announce, setAnnounce] = useState('');
  const [feedback, setFeedback] = useState('');

  const load = useCallback(async () => {
    if (!adminToken) return;
    setLoading(true);
    try {
      const r = await fetch('/api/admin/accounts', {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      if (!r.ok) return;
      const data = (await r.json()) as { accounts: PublicAccount[]; characters: CharacterRecord[] };
      setAccounts(data.accounts);
      setCharacters(data.characters);
    } finally {
      setLoading(false);
    }
  }, [adminToken]);

  useEffect(() => {
    load();
  }, [load]);

  if (!adminToken) {
    return (
      <AdminGate
        configured={adminConfigured}
        envManaged={adminEnvManaged}
        onAuthenticated={onAuthenticated}
        title="Керування акаунтами"
        subtitle="Увійдіть як адміністратор, щоб переглядати акаунти, блокувати порушників і розсилати оголошення у світ."
      />
    );
  }

  const toggleBan = async (acc: PublicAccount) => {
    await fetch(`/api/admin/accounts/${encodeURIComponent(acc.username)}/ban`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ banned: !acc.banned }),
    });
    load();
  };

  const kick = async (username: string) => {
    await fetch(`/api/admin/accounts/${encodeURIComponent(username)}/kick`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    load();
  };

  const remove = async (username: string) => {
    await fetch(`/api/admin/accounts/${encodeURIComponent(username)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    load();
  };

  const sendAnnouncement = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!announce.trim()) return;
    const r = await fetch('/api/admin/announce', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ text: announce.trim() }),
    });
    if (r.ok) {
      setAnnounce('');
      setFeedback('Оголошення надіслано всім гравцям онлайн.');
      window.setTimeout(() => setFeedback(''), 2500);
    }
  };

  return (
    <div className="space-y-6">
      {/* Global announcement bar */}
      <form onSubmit={sendAnnouncement} className="bg-[#111827] border border-[#1E293B] rounded-lg p-5 flex flex-wrap items-center gap-3">
        <input
          type="text"
          value={announce}
          onChange={(e) => setAnnounce(e.target.value)}
          placeholder="Оголошення у світ для всіх підключених клієнтів C4..."
          maxLength={200}
          className="flex-1 min-w-[260px] px-3.5 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A]"
        />
        <button
          type="submit"
          className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Send className="w-4 h-4" />
          Оголосити
        </button>
        {feedback && <span className="text-xs text-emerald-400">{feedback}</span>}
      </form>

      {/* Accounts Table */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1E293B] flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-[#F1F5F9]">Акаунти ({accounts.length})</h2>
            <p className="text-xs text-[#64748B] mt-0.5">Усі паролі зберігаються виключно як scrypt-хеші з унікальною сіллю.</p>
          </div>
          <button
            type="button"
            onClick={load}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#2D3B52] text-[#CBD5E1] hover:bg-[#192234] cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Оновити
          </button>
        </div>

        {accounts.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-[#64748B]">
            Ще жодного акаунта не створено. Спробуйте увійти у вкладці «Тест-клієнт» — акаунт зареєструється автоматично.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-[#64748B] border-b border-[#1E293B]">
                  <th className="px-6 py-3 font-medium">Логін</th>
                  <th className="px-4 py-3 font-medium">Стан</th>
                  <th className="px-4 py-3 font-medium">Останній IP</th>
                  <th className="px-4 py-3 font-medium text-right">Входів</th>
                  <th className="px-4 py-3 font-medium text-right">Персонажів</th>
                  <th className="px-4 py-3 font-medium">Останній вхід</th>
                  <th className="px-6 py-3 font-medium text-right">Дії</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {accounts.map((acc) => (
                  <tr key={acc.username} className="hover:bg-[#161F30] transition-colors">
                    <td className="px-6 py-3 font-mono text-[#F1F5F9]">{acc.username}</td>
                    <td className="px-4 py-3 text-xs">
                      {acc.banned ? (
                        <span className="text-red-400">Заблокований</span>
                      ) : acc.online ? (
                        <span className="text-emerald-400">Онлайн</span>
                      ) : (
                        <span className="text-[#94A3B8]">Офлайн</span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-[#94A3B8]">{acc.lastIp}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#CBD5E1] text-right tabular-nums">{acc.loginCount}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#CBD5E1] text-right tabular-nums">{acc.characterCount}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#64748B]">
                      {new Date(acc.lastLoginAt).toLocaleString('uk-UA')}
                    </td>
                    <td className="px-6 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        {acc.online && (
                          <button
                            type="button"
                            onClick={() => kick(acc.username)}
                            className="px-2.5 py-1 text-xs rounded border border-[#2D3B52] text-[#CBD5E1] hover:bg-[#192234] cursor-pointer"
                          >
                            Відключити
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => toggleBan(acc)}
                          className="px-2.5 py-1 text-xs rounded border border-[#2D3B52] text-[#CBD5E1] hover:bg-[#192234] cursor-pointer"
                        >
                          {acc.banned ? 'Розблокувати' : 'Блокувати'}
                        </button>
                        <button
                          type="button"
                          onClick={() => remove(acc.username)}
                          aria-label={`Видалити акаунт ${acc.username}`}
                          className="p-1.5 rounded border border-[#2D3B52] text-[#94A3B8] hover:text-red-400 hover:border-red-900/60 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Characters Table */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1E293B]">
          <h2 className="text-base font-semibold text-[#F1F5F9]">Персонажі ({characters.length})</h2>
        </div>
        {characters.length === 0 ? (
          <div className="px-6 py-8 text-center text-sm text-[#64748B]">Персонажів поки немає.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-[#64748B] border-b border-[#1E293B]">
                  <th className="px-6 py-3 font-medium">Ім’я</th>
                  <th className="px-4 py-3 font-medium">Акаунт</th>
                  <th className="px-4 py-3 font-medium text-right">Рівень</th>
                  <th className="px-4 py-3 font-medium text-right">HP / MP</th>
                  <th className="px-6 py-3 font-medium text-right">Координати</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {characters.map((ch) => (
                  <tr key={ch.objId} className="hover:bg-[#161F30] transition-colors">
                    <td className="px-6 py-3 font-medium text-[#F1F5F9]">{ch.name}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#94A3B8]">{ch.account}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#D4A14A] text-right tabular-nums">{ch.level}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#CBD5E1] text-right tabular-nums">
                      {Math.round(ch.hp)} / {Math.round(ch.mp)}
                    </td>
                    <td className="px-6 py-3 font-mono text-xs text-[#64748B] text-right tabular-nums">
                      {ch.x}, {ch.y}, {ch.z}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
