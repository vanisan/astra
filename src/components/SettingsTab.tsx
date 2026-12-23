import { useEffect, useState } from 'react';
import { Save } from 'lucide-react';
import type { AdminConfig } from '../types';
import { AdminGate } from './AdminGate';

interface SettingsTabProps {
  adminToken: string | null;
  adminConfigured: boolean;
  adminEnvManaged: boolean;
  onAuthenticated: (token: string) => void;
  onConfigSaved: () => void;
}

export function SettingsTab({
  adminToken,
  adminConfigured,
  adminEnvManaged,
  onAuthenticated,
  onConfigSaved,
}: SettingsTabProps) {
  const [config, setConfig] = useState<AdminConfig | null>(null);
  const [originsText, setOriginsText] = useState('');
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    if (!adminToken) return;
    fetch('/api/admin/config', {
      headers: { Authorization: `Bearer ${adminToken}` },
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((data: AdminConfig | null) => {
        if (data) {
          setConfig(data);
          setOriginsText(data.allowedOrigins.join('\n'));
        }
      })
      .catch(() => {});
  }, [adminToken]);

  if (!adminToken) {
    return (
      <AdminGate
        configured={adminConfigured}
        envManaged={adminEnvManaged}
        onAuthenticated={onAuthenticated}
        title="Налаштування шлюзу та сервера"
        subtitle="Увійдіть як адміністратор, щоб перемикати режим Embedded / TCP-Proxy, змінювати CORS-домени та параметри протоколу 656."
      />
    );
  }

  if (!config) {
    return <p className="text-sm text-[#94A3B8]">Завантаження конфігурації...</p>;
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    setMessage('');
    try {
      const allowedOrigins = originsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const r = await fetch('/api/admin/config', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({ ...config, allowedOrigins }),
      });
      const data = await r.json();
      if (!r.ok) {
        setError(data.error || 'Не вдалося зберегти налаштування.');
        return;
      }
      setConfig(data as AdminConfig);
      setOriginsText((data as AdminConfig).allowedOrigins.join('\n'));
      setMessage('Налаштування збережено та застосовано без перезапуску.');
      onConfigSaved();
    } catch {
      setError('Помилка з’єднання з сервером.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={handleSave} className="max-w-3xl space-y-6">
      {error && (
        <div className="rounded-md border border-red-900/60 bg-red-950/30 px-4 py-3 text-sm text-red-300">
          {error}
        </div>
      )}
      {message && (
        <div className="rounded-md border border-emerald-900/60 bg-emerald-950/30 px-4 py-3 text-sm text-emerald-300">
          {message}
        </div>
      )}

      {/* Mode */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg p-6 space-y-4">
        <h2 className="text-base font-semibold text-[#F1F5F9]">Режим роботи WSS-шлюзу</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <button
            type="button"
            onClick={() => setConfig({ ...config, mode: 'embedded' })}
            className={`p-4 rounded-md border text-left transition-colors cursor-pointer ${
              config.mode === 'embedded'
                ? 'border-[#D4A14A] bg-[#D4A14A]/10'
                : 'border-[#273449] bg-[#0B0F17] hover:border-[#3B4C68]'
            }`}
          >
            <p className="text-sm font-semibold text-[#F1F5F9]">Вбудований C4 Сервер</p>
            <p className="text-xs text-[#94A3B8] mt-1">
              Login + Game сервер протоколу 656 з автореєстрацією при вході, Blowfish/RSA і збереженням персонажів.
            </p>
          </button>
          <button
            type="button"
            onClick={() => setConfig({ ...config, mode: 'proxy' })}
            className={`p-4 rounded-md border text-left transition-colors cursor-pointer ${
              config.mode === 'proxy'
                ? 'border-[#D4A14A] bg-[#D4A14A]/10'
                : 'border-[#273449] bg-[#0B0F17] hover:border-[#3B4C68]'
            }`}
          >
            <p className="text-sm font-semibold text-[#F1F5F9]">TCP Проксі-шлюз</p>
            <p className="text-xs text-[#94A3B8] mt-1">
              Прозоро передає бінарні WSS-фрейми на зовнішній Login/Game TCP-сервер (як killer-gateway).
            </p>
          </button>
        </div>

        {config.mode === 'proxy' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-[#1E293B]">
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">KILLER_LOGIN_TARGET</label>
              <input
                type="text"
                value={config.loginTarget}
                onChange={(e) => setConfig({ ...config, loginTarget: e.target.value })}
                placeholder="login.example.com:2106"
                className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] font-mono focus:outline-none focus:border-[#D4A14A]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">KILLER_GAME_TARGET</label>
              <input
                type="text"
                value={config.gameTarget}
                onChange={(e) => setConfig({ ...config, gameTarget: e.target.value })}
                placeholder="game.example.com:7777"
                className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] font-mono focus:outline-none focus:border-[#D4A14A]"
              />
            </div>
          </div>
        )}
      </section>

      {/* Embedded Server Options */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg p-6 space-y-4">
        <h2 className="text-base font-semibold text-[#F1F5F9]">Параметри протоколу C4</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">Назва світу</label>
            <input
              type="text"
              value={config.serverName}
              onChange={(e) => setConfig({ ...config, serverName: e.target.value })}
              className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">Версія протоколу</label>
            <input
              type="number"
              value={config.protocolVersion}
              onChange={(e) => setConfig({ ...config, protocolVersion: Number(e.target.value) })}
              className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] font-mono focus:outline-none focus:border-[#D4A14A]"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">Формат Init-пакета Login</label>
            <select
              value={config.initFormat}
              onChange={(e) =>
                setConfig({
                  ...config,
                  initFormat: e.target.value as 'c4_killer' | 'c4_785a' | 'c4_c621',
                })
              }
              className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
            >
              <option value="c4_killer">w3nder/lineage-rust C4 (9B Init + Scheme::C4)</option>
              <option value="c4_785a">C4 Classic L2J (0x0000785a, 144B)</option>
              <option value="c4_c621">C4 Extended XOR (0x0000c621, 184B)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">Статичний ключ Blowfish</label>
            <select
              value={config.blowfishKeyPreset}
              onChange={(e) =>
                setConfig({
                  ...config,
                  blowfishKeyPreset: e.target.value as 'il_16' | 'c4_20' | 'c4_21' | 'c1_21',
                })
              }
              className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
            >
              <option value="il_16">L2J 16B (6B 60 CB 5B ... 6C 6C)</option>
              <option value="c4_20">C4 20B без \0 (5F 3B 35 2E ... 24)</option>
              <option value="c4_21">C4 21B з \0 (5F 3B 35 2E ... 24 00)</option>
              <option value="c1_21">C1/C2 21B (5B 3B 27 2E ... 5D 00)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">Порядок слів Blowfish</label>
            <select
              value={config.blowfishEndian}
              onChange={(e) => setConfig({ ...config, blowfishEndian: e.target.value as 'le' | 'be' })}
              className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
            >
              <option value="le">Little-Endian (L2J NewCrypt)</option>
              <option value="be">Big-Endian (стандартний Blowfish)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] mb-1.5">Макс. онлайн</label>
            <input
              type="number"
              value={config.maxPlayers}
              onChange={(e) => setConfig({ ...config, maxPlayers: Number(e.target.value) })}
              className="w-full px-3 py-2 text-sm rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] font-mono focus:outline-none focus:border-[#D4A14A]"
            />
          </div>
        </div>

        <label className="flex items-center gap-3 pt-2 cursor-pointer">
          <input
            type="checkbox"
            checked={config.autoCreateAccounts}
            onChange={(e) => setConfig({ ...config, autoCreateAccounts: e.target.checked })}
            className="w-4 h-4 accent-[#D4A14A]"
          />
          <span className="text-sm text-[#E5E9F0]">
            Автоматична реєстрація акаунтів при першому логіні
          </span>
        </label>
      </section>

      {/* CORS Origins */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg p-6 space-y-3">
        <h2 className="text-base font-semibold text-[#F1F5F9]">Дозволені Origin (CORS для WSS)</h2>
        <p className="text-xs text-[#94A3B8]">По одному домену на рядок. Ваш Cloudflare Worker уже додано за замовчуванням.</p>
        <textarea
          rows={4}
          value={originsText}
          onChange={(e) => setOriginsText(e.target.value)}
          className="w-full px-3 py-2 text-xs font-mono rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] focus:outline-none focus:border-[#D4A14A]"
        />
      </section>

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] transition-colors disabled:opacity-60 cursor-pointer"
        >
          <Save className="w-4 h-4" />
          {saving ? 'Збереження...' : 'Зберегти зміни'}
        </button>
      </div>
    </form>
  );
}
