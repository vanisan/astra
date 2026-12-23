import { useState } from 'react';
import { Check, Copy, ExternalLink, RefreshCw, ShieldCheck } from 'lucide-react';
import type { ActiveConnectionInfo, GatewayInfo, ManifestCheckResult, ServerStats } from '../types';

interface OverviewTabProps {
  info: GatewayInfo | null;
  stats: ServerStats | null;
  connections: ActiveConnectionInfo[];
  onOpenClient: () => void;
  onOpenSettings: () => void;
}

const CITADEL_IMG = '/src/assets/images/c4_citadel_gateway_1798051992123.jpg';

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} ГБ`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
  return `${bytes} Б`;
}

function formatUptime(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h}г ${m}хв`;
  if (m > 0) return `${m}хв ${s}с`;
  return `${s}с`;
}

export function OverviewTab({ info, stats, connections, onOpenClient, onOpenSettings }: OverviewTabProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [manifest, setManifest] = useState<ManifestCheckResult | null>(null);
  const [checkingManifest, setCheckingManifest] = useState(false);

  const copy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard API fallback ignored inside restricted iframes
    }
  };

  const runManifestCheck = async () => {
    setCheckingManifest(true);
    try {
      const r = await fetch('/api/manifest/check');
      const data = (await r.json()) as ManifestCheckResult;
      setManifest(data);
    } catch (err) {
      setManifest({
        ok: false,
        url: info?.manifestUrl || '',
        error: err instanceof Error ? err.message : 'Помилка запиту до R2',
      });
    } finally {
      setCheckingManifest(false);
    }
  };

  const gwUrl = info?.endpoints.gateway || '';
  const loginUrl = info?.endpoints.login || '';
  const gameUrl = info?.endpoints.game || '';
  const workerFlag = `--gateway ${gwUrl || 'wss://YOUR_HOST/gw'}`;

  return (
    <div className="space-y-8">
      {/* Hero Split */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-7 flex flex-col justify-between bg-[#111827] border border-[#1E293B] rounded-lg p-6 lg:p-8">
          <div className="space-y-4">
            <p className="text-xs font-medium text-[#D4A14A] tracking-wide">
              Lineage II Chronicle 4 · Протокол {stats?.protocolVersion ?? 656} · {stats?.mode === 'proxy' ? 'Режим TCP-проксі' : 'Вбудований сервер'}
            </p>
            <h1 className="text-3xl lg:text-4xl font-semibold text-[#F1F5F9] leading-tight" style={{ textWrap: 'balance' }}>
              WebSocket-шлюз і сервер з автореєстрацією при логіні
            </h1>
            <p className="text-[15px] text-[#94A3B8] leading-relaxed max-w-2xl">
              Живий WSS-шлюз для веб-клієнта <span className="font-mono text-[#E5E9F0]">l2-web.libertastra.workers.dev</span>.
              Замість помилки підключення клієнт проходить повне C4 шифрування (Blowfish ECB, RSA-1024, XOR) та автоматично створює акаунт при першому вході.
            </p>
          </div>

          <div className="mt-8 space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={onOpenClient}
                className="px-5 py-2.5 text-sm font-semibold rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Перевірити вхід зараз
              </button>
              <button
                type="button"
                onClick={onOpenSettings}
                className="px-4 py-2.5 text-sm font-medium rounded-md border border-[#2D3B52] text-[#E5E9F0] hover:bg-[#192234] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Налаштувати проксі / CORS
              </button>
              <a
                href="https://l2-web.libertastra.workers.dev"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-2 text-sm text-[#94A3B8] hover:text-[#E5E9F0] transition-colors whitespace-nowrap shrink-0"
              >
                Відкрити веб-клієнт
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            </div>
          </div>
        </div>

        <div className="lg:col-span-5 relative rounded-lg overflow-hidden border border-[#1E293B] bg-[#0F172A] min-h-[260px]">
          <img
            src={CITADEL_IMG}
            alt="Кам'яні ворота цитаделі у сутінках"
            referrerPolicy="no-referrer"
            className="w-full h-full object-cover lg:absolute lg:inset-0"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#0B0F17]/95 via-[#0B0F17]/40 to-transparent" />
          <div className="relative lg:absolute lg:inset-x-0 lg:bottom-0 p-6 flex flex-col justify-end h-full">
            <p className="text-xs text-[#CBD5E1] font-mono">
              {info?.initFormat === 'c4_killer'
                ? 'Scheme::C4 · 9B Init · C4_KEY 21B'
                : `RSA-1024 · ${info?.crypto.rsaFingerprint ?? '...'} · ${info?.initFormat === 'c4_c621' ? 'Init c621' : 'Init 785a'}`}
            </p>
            <p className="text-lg font-semibold text-[#F8FAFC] mt-1">
              {stats?.serverName ?? 'Libertastra C4'}
            </p>
            <p className="text-xs text-[#94A3B8] mt-1">
              Автореєстрація: {stats?.autoCreateAccounts !== false ? 'Увімкнено' : 'Вимкнено'} · Час роботи: {formatUptime(stats?.uptimeSec ?? 0)}
            </p>
          </div>
        </div>
      </section>

      {/* 4-column Live KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-[#1E293B] rounded-lg bg-[#111827] divide-y lg:divide-y-0 lg:divide-x divide-[#1E293B]">
        <div className="p-5">
          <p className="text-xs text-[#94A3B8]">Активні WSS-сесії</p>
          <p className="text-2xl font-semibold text-[#F1F5F9] font-mono mt-1.5 tabular-nums">
            {stats?.activeConnections ?? 0}
          </p>
          <p className="text-xs text-[#64748B] mt-1 font-mono tabular-nums">
            Login {stats?.loginConnections ?? 0} · Game {stats?.gameConnections ?? 0} · Proxy {stats?.proxyConnections ?? 0}
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-[#94A3B8]">Зареєстровані акаунти</p>
          <p className="text-2xl font-semibold text-[#F1F5F9] font-mono mt-1.5 tabular-nums">
            {stats?.totalAccounts ?? 0}
          </p>
          <p className="text-xs text-[#64748B] mt-1 font-mono tabular-nums">
            Нових за сесію: {stats?.totalAutoRegistered ?? 0}
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-[#94A3B8]">Створені персонажі</p>
          <p className="text-2xl font-semibold text-[#F1F5F9] font-mono mt-1.5 tabular-nums">
            {stats?.totalCharacters ?? 0}
          </p>
          <p className="text-xs text-[#64748B] mt-1">
            Макс. 7 на акаунт
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-[#94A3B8]">Оброблені пакети</p>
          <p className="text-2xl font-semibold text-[#F1F5F9] font-mono mt-1.5 tabular-nums">
            {(stats?.totalPacketsIn ?? 0) + (stats?.totalPacketsOut ?? 0)}
          </p>
          <p className="text-xs text-[#64748B] mt-1 font-mono tabular-nums">
            Вх {stats?.totalPacketsIn ?? 0} · Вих {stats?.totalPacketsOut ?? 0}
          </p>
        </div>
      </section>

      {/* Endpoints & R2 Integration */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-[#111827] border border-[#1E293B] rounded-lg p-6 space-y-5">
          <div>
            <h2 className="text-lg font-semibold text-[#F1F5F9]">Адреси WSS-шлюзу для w3nder/lineage-rust</h2>
            <p className="text-sm text-[#94A3B8] mt-1">
              У <span className="font-mono text-[#CBD5E1]">worker.js</span> клієнт сам додає <span className="font-mono text-[#CBD5E1]">/login</span> і <span className="font-mono text-[#CBD5E1]">/game</span>, тому вказуйте базовий шлях <span className="font-mono text-[#CBD5E1]">/gw</span> (без <span className="font-mono text-[#CBD5E1]">/login</span> у кінці).
            </p>
            {gwUrl.includes('ais-dev-') && (
              <p className="mt-3 rounded-md border border-[#D4A14A]/40 bg-[#D4A14A]/10 px-3.5 py-2.5 text-xs text-[#E8C882] leading-relaxed">
                Увага: адреса <span className="font-mono">ais-dev-*</span> захищена авторизацією Google AI Studio (повертає HTTP 302 зовнішнім сайтам).
                Вона працює у вкладці «Тест-клієнт» усередині цього вікна, але для зовнішнього <span className="font-mono">l2-web.libertastra.workers.dev</span> потрібно опублікувати застосунок або розгорнути шлюз на публічному домені без cookie-авторизації.
              </p>
            )}
          </div>

          <div className="divide-y divide-[#1E293B]">
            {[
              { key: 'gw', label: 'Базовий URL для l2-web (рекомендовано)', value: gwUrl, note: 'worker.js додасть /login і /game' },
              { key: 'login', label: 'Login Server (прямий WSS)', value: loginUrl, note: 'Для ручного тесту /ws/login' },
              { key: 'game', label: 'Game Server (прямий WSS)', value: gameUrl, note: 'Для ручного тесту /ws/game' },
              { key: 'cli', label: 'Параметр збірки клієнта', value: workerFlag, note: 'Для статичного деплою' },
            ].map((row) => (
              <div key={row.key} className="py-3 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-xs text-[#94A3B8]">
                    {row.label} <span className="text-[#475569]">·</span> <span className="text-[#64748B]">{row.note}</span>
                  </p>
                  <p className="text-sm font-mono text-[#E5E9F0] truncate mt-0.5">{row.value || 'Завантаження...'}</p>
                </div>
                <button
                  type="button"
                  onClick={() => copy(row.key, row.value)}
                  disabled={!row.value}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#2D3B52] text-[#CBD5E1] hover:bg-[#192234] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
                >
                  {copiedKey === row.key ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedKey === row.key ? 'Скопійовано' : 'Копіювати'}
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#111827] border border-[#1E293B] rounded-lg p-6 flex flex-col justify-between space-y-5">
          <div className="space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-lg font-semibold text-[#F1F5F9]">Асети Cloudflare R2</h2>
                <p className="text-sm text-[#94A3B8] mt-1">
                  Жива перевірка вашого маніфесту клієнта C4.
                </p>
              </div>
              <button
                type="button"
                onClick={runManifestCheck}
                disabled={checkingManifest}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#2D3B52] text-[#E5E9F0] hover:bg-[#192234] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${checkingManifest ? 'animate-spin' : ''}`} />
                Перевірити
              </button>
            </div>

            <div className="py-3 border-y border-[#1E293B] space-y-1.5">
              <p className="text-xs text-[#94A3B8]">Manifest URL</p>
              <p className="text-xs font-mono text-[#CBD5E1] break-all">
                {info?.manifestUrl || 'https://pub-8c2193b529ae49f386b9b389d8e5c672.r2.dev/folder/manifest.json'}
              </p>
            </div>

            {manifest ? (
              manifest.ok ? (
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-sm text-emerald-400">
                    <ShieldCheck className="w-4 h-4 shrink-0" />
                    <span>Маніфест доступний · {manifest.fileCount ?? 0} файлів ({formatBytes(manifest.totalBytes ?? 0)})</span>
                  </div>
                  {manifest.samplePaths && manifest.samplePaths.length > 0 && (
                    <div className="bg-[#0B0F17] rounded-md p-3 font-mono text-[11px] text-[#94A3B8] space-y-0.5">
                      {manifest.samplePaths.map((p) => (
                        <div key={p} className="truncate">{p}</div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <p className="text-sm text-red-400">
                  Помилка перевірки: {manifest.error}
                </p>
              )
            ) : (
              <p className="text-sm text-[#64748B]">
                Натисніть «Перевірити», щоб виконати реальний GET-запит до R2 та звірити список файлів.
              </p>
            )}
          </div>

          <div className="pt-3 border-t border-[#1E293B] text-xs text-[#64748B] space-y-1">
            <p>Origin клієнта: <span className="font-mono text-[#94A3B8]">{info?.webClientOrigin}</span></p>
            <p>Порада: оновіть змінну шлюзу у воркері <span className="font-mono text-[#94A3B8]">l2-web</span> на вказану WSS-адресу.</p>
          </div>
        </div>
      </section>

      {/* Active Connections Table */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1E293B] flex items-center justify-between">
          <h2 className="text-base font-semibold text-[#F1F5F9]">Активні підключення</h2>
          <span className="text-xs text-[#94A3B8] font-mono tabular-nums">{connections.length} онлайн</span>
        </div>
        {connections.length === 0 ? (
          <div className="px-6 py-10 text-center space-y-2">
            <p className="text-sm text-[#94A3B8]">Наразі немає активних ігрових WebSocket-сесій.</p>
            <p className="text-xs text-[#64748B]">Відкрийте вкладку «Тест-клієнт» або підключіть веб-клієнт C4 до WSS-адреси вище.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-[#64748B] border-b border-[#1E293B]">
                  <th className="px-6 py-3 font-medium">ID сесії</th>
                  <th className="px-4 py-3 font-medium">Шар</th>
                  <th className="px-4 py-3 font-medium">Акаунт / Ціль</th>
                  <th className="px-4 py-3 font-medium">Персонаж</th>
                  <th className="px-4 py-3 font-medium">IP клієнта</th>
                  <th className="px-4 py-3 font-medium text-right">Вх / Вих пакетів</th>
                  <th className="px-6 py-3 font-medium text-right">Трафік</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {connections.map((c) => (
                  <tr key={c.id} className="hover:bg-[#161F30] transition-colors">
                    <td className="px-6 py-3 font-mono text-xs text-[#E5E9F0]">{c.id}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#D4A14A]">{c.layer}</td>
                    <td className="px-4 py-3 text-[#E5E9F0]">{c.account || '—'}</td>
                    <td className="px-4 py-3 text-[#94A3B8]">{c.characterName || '—'}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#94A3B8]">{c.remoteIp}</td>
                    <td className="px-4 py-3 font-mono text-xs text-[#CBD5E1] text-right tabular-nums">
                      {c.packetsIn} / {c.packetsOut}
                    </td>
                    <td className="px-6 py-3 font-mono text-xs text-[#94A3B8] text-right tabular-nums">
                      {formatBytes(c.bytesIn + c.bytesOut)}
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
