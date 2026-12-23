import { useState } from 'react';
import { Lock } from 'lucide-react';

interface AdminGateProps {
  configured: boolean;
  envManaged: boolean;
  onAuthenticated: (token: string) => void;
  title: string;
  subtitle: string;
}

export function AdminGate({ configured, envManaged, onAuthenticated, title, subtitle }: AdminGateProps) {
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const isClaimMode = !configured && !envManaged;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (isClaimMode) {
      if (password.length < 6) {
        setError('Пароль адміністратора має містити щонайменше 6 символів.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Паролі не співпадають.');
        return;
      }
    }

    setBusy(true);
    try {
      const endpoint = isClaimMode ? '/api/admin/claim' : '/api/admin/login';
      const r = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      const data = (await r.json()) as { ok?: boolean; token?: string; error?: string };
      if (!r.ok || !data.token) {
        setError(data.error || 'Помилка авторизації.');
        return;
      }
      setPassword('');
      setConfirmPassword('');
      onAuthenticated(data.token);
    } catch {
      setError('Не вдалося зв’язатися з сервером.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="max-w-lg mx-auto bg-[#111827] border border-[#1E293B] rounded-lg p-8 space-y-5">
      <div className="flex items-start gap-3">
        <div className="p-2 rounded-md bg-[#0B0F17] border border-[#1E293B] text-[#D4A14A] shrink-0">
          <Lock className="w-5 h-5" />
        </div>
        <div>
          <h2 className="text-lg font-semibold text-[#F1F5F9]">
            {isClaimMode ? 'Первинне налаштування пароля адміністратора' : title}
          </h2>
          <p className="text-sm text-[#94A3B8] mt-1">
            {isClaimMode
              ? 'Змінну ADMIN_PASSCODE не задано. Створіть пароль адміністратора зараз — він збережеться у вигляді scrypt-хешу і захистить керування акаунтами та проксі.'
              : subtitle}
          </p>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-red-900/60 bg-red-950/30 px-3.5 py-2.5 text-sm text-red-300">
          {error}
        </div>
      )}

      <form onSubmit={submit} className="space-y-4">
        <div>
          <label htmlFor="admin-pass" className="block text-xs font-medium text-[#CBD5E1] mb-1.5">
            {isClaimMode ? 'Новий пароль адміністратора' : 'Пароль адміністратора'}
          </label>
          <input
            id="admin-pass"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••"
            autoComplete={isClaimMode ? 'new-password' : 'current-password'}
            className="w-full px-3.5 py-2.5 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A] font-mono"
          />
        </div>

        {isClaimMode && (
          <div>
            <label htmlFor="admin-pass-confirm" className="block text-xs font-medium text-[#CBD5E1] mb-1.5">
              Підтвердіть пароль
            </label>
            <input
              id="admin-pass-confirm"
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="••••••••"
              autoComplete="new-password"
              className="w-full px-3.5 py-2.5 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A] font-mono"
            />
          </div>
        )}

        <button
          type="submit"
          disabled={busy}
          className="px-5 py-2.5 text-sm font-semibold rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] transition-colors disabled:opacity-60 cursor-pointer"
        >
          {busy ? 'Перевірка...' : isClaimMode ? 'Встановити пароль і увійти' : 'Увійти'}
        </button>
      </form>
    </div>
  );
}
