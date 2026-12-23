import { useCallback, useEffect, useState } from 'react';
import { OverviewTab } from './components/OverviewTab';
import { TestClientTab } from './components/TestClientTab';
import { PacketsTab } from './components/PacketsTab';
import { AccountsTab } from './components/AccountsTab';
import { SettingsTab } from './components/SettingsTab';
import { getWsUrl } from './lib/c4Client';
import type { ActiveConnectionInfo, GatewayInfo, PacketTraceEntry, ServerStats, TabKey } from './types';

const CREST_IMG = '/src/assets/images/c4_server_crest_1798051992100.jpg';

const NAV_ITEMS: Array<{ key: TabKey; label: string }> = [
  { key: 'overview', label: 'Огляд' },
  { key: 'client', label: 'Тест-клієнт' },
  { key: 'packets', label: 'Пакети' },
  { key: 'accounts', label: 'Акаунти' },
  { key: 'settings', label: 'Налаштування' },
];

export default function App() {
  const [tab, setTab] = useState<TabKey>('overview');
  const [info, setInfo] = useState<GatewayInfo | null>(null);
  const [stats, setStats] = useState<ServerStats | null>(null);
  const [connections, setConnections] = useState<ActiveConnectionInfo[]>([]);
  const [packets, setPackets] = useState<PacketTraceEntry[]>([]);
  const [wsLive, setWsLive] = useState(false);

  // Admin auth state (token strictly kept in React memory, never localStorage)
  const [adminToken, setAdminToken] = useState<string | null>(null);
  const [adminConfigured, setAdminConfigured] = useState(true);
  const [adminEnvManaged, setAdminEnvManaged] = useState(false);

  const fetchInfo = useCallback(async () => {
    try {
      const r = await fetch('/api/gateway/info');
      if (r.ok) {
        const data = (await r.json()) as GatewayInfo;
        setInfo(data);
        setStats(data.stats);
      }
    } catch {
      // Initial retry handled by WebSocket snapshot
    }
  }, []);

  const fetchAdminStatus = useCallback(async (token: string | null) => {
    try {
      const headers: Record<string, string> = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      const r = await fetch('/api/admin/status', { headers });
      if (r.ok) {
        const data = (await r.json()) as { configured: boolean; envManaged: boolean; authenticated: boolean };
        setAdminConfigured(data.configured);
        setAdminEnvManaged(data.envManaged);
        if (token && !data.authenticated) {
          setAdminToken(null);
        }
      }
    } catch {
      // Keep current auth status
    }
  }, []);

  useEffect(() => {
    fetchInfo();
    fetchAdminStatus(null);
  }, [fetchInfo, fetchAdminStatus]);

  // Real-time WebSocket stream for console updates (/ws/console)
  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      ws = new WebSocket(getWsUrl('/ws/console'));
      ws.onopen = () => setWsLive(true);
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as { type: string; payload: unknown };
          if (msg.type === 'snapshot') {
            const snap = msg.payload as {
              stats: ServerStats;
              connections: ActiveConnectionInfo[];
              packets: PacketTraceEntry[];
            };
            setStats(snap.stats);
            setConnections(snap.connections);
            setPackets(snap.packets);
          } else if (msg.type === 'stats') {
            setStats(msg.payload as ServerStats);
          } else if (msg.type === 'packet') {
            const entry = msg.payload as PacketTraceEntry;
            setPackets((prev) => {
              if (prev.some((p) => p.id === entry.id)) return prev;
              return [entry, ...prev].slice(0, 160);
            });
          } else if (msg.type === 'packet:clear') {
            setPackets([]);
          } else if (msg.type === 'connection:open') {
            const conn = msg.payload as ActiveConnectionInfo;
            setConnections((prev) => {
              if (prev.some((c) => c.id === conn.id)) return prev;
              return [conn, ...prev];
            });
          } else if (msg.type === 'connection:update') {
            const conn = msg.payload as ActiveConnectionInfo;
            setConnections((prev) => prev.map((c) => (c.id === conn.id ? conn : c)));
          } else if (msg.type === 'connection:close') {
            const { id } = msg.payload as { id: string };
            setConnections((prev) => prev.filter((c) => c.id !== id));
          } else if (msg.type === 'config') {
            fetchInfo();
          }
        } catch {
          // Ignore malformed JSON frames
        }
      };
      ws.onclose = () => {
        setWsLive(false);
        if (!disposed) {
          reconnectTimer = window.setTimeout(connect, 2500);
        }
      };
      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      disposed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [fetchInfo]);

  const handleAdminAuthenticated = (token: string) => {
    setAdminToken(token);
    setAdminConfigured(true);
  };

  const handleAdminLogout = async () => {
    if (adminToken) {
      await fetch('/api/admin/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}` },
      }).catch(() => {});
    }
    setAdminToken(null);
  };

  return (
    <div className="min-h-screen bg-[#0B0F17] text-[#E5E9F0] flex flex-col">
      {/* Top Bar Contract: 3 clean zones separated by gap-8 */}
      <header className="sticky top-0 z-30 bg-[#0B0F17]/95 backdrop-blur border-b border-[#1E293B]">
        <div className="max-w-[1280px] mx-auto px-6 h-16 flex items-center justify-between gap-8">
          {/* Zone 1: Brand mark */}
          <button
            type="button"
            onClick={() => setTab('overview')}
            className="flex items-center gap-2.5 text-lg font-display font-semibold tracking-tight text-[#F8FAFC] whitespace-nowrap shrink-0 cursor-pointer"
          >
            <img
              src={CREST_IMG}
              alt="L2 C4 Gateway"
              referrerPolicy="no-referrer"
              className="w-7 h-7 rounded object-cover border border-[#273449]"
            />
            L2 C4 Gateway
          </button>

          {/* Zone 2: Clean single-line navigation links */}
          <nav className="hidden md:flex items-center gap-6 text-sm font-medium">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => setTab(item.key)}
                className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  tab === item.key
                    ? 'border-[#D4A14A] text-[#F8FAFC]'
                    : 'border-transparent text-[#94A3B8] hover:text-[#E5E9F0]'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="shrink-0">
            {adminToken ? (
              <button
                type="button"
                onClick={handleAdminLogout}
                className="px-4 py-2 text-xs font-semibold rounded-md border border-[#2D3B52] text-[#E5E9F0] hover:bg-[#192234] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Вийти з адмінки
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setTab('client')}
                className="px-4 py-2 text-xs font-semibold rounded-md bg-[#D4A14A] text-[#0B0F17] hover:bg-[#E0B15E] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Тестовий вхід
              </button>
            )}
          </div>
        </div>

        {/* Mobile navigation row */}
        <div className="md:hidden flex items-center gap-4 px-6 pb-2.5 overflow-x-auto text-xs font-medium border-t border-[#1E293B]/60 pt-2">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => setTab(item.key)}
              className={`whitespace-nowrap shrink-0 cursor-pointer ${
                tab === item.key ? 'text-[#D4A14A]' : 'text-[#94A3B8]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-[1280px] w-full mx-auto px-6 py-8">
        {tab === 'overview' && (
          <OverviewTab
            info={info}
            stats={stats}
            connections={connections}
            onOpenClient={() => setTab('client')}
            onOpenSettings={() => setTab('settings')}
          />
        )}
        {tab === 'client' && <TestClientTab />}
        {tab === 'packets' && (
          <PacketsTab
            packets={packets}
            adminToken={adminToken}
            onClearLocal={() => setPackets([])}
          />
        )}
        {tab === 'accounts' && (
          <AccountsTab
            adminToken={adminToken}
            adminConfigured={adminConfigured}
            adminEnvManaged={adminEnvManaged}
            onAuthenticated={handleAdminAuthenticated}
          />
        )}
        {tab === 'settings' && (
          <SettingsTab
            adminToken={adminToken}
            adminConfigured={adminConfigured}
            adminEnvManaged={adminEnvManaged}
            onAuthenticated={handleAdminAuthenticated}
            onConfigSaved={fetchInfo}
          />
        )}
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-[#1E293B] bg-[#0B0F17]">
        <div className="max-w-[1280px] mx-auto px-6 py-4 flex flex-wrap items-center justify-between gap-4 text-xs text-[#64748B]">
          <span>
            L2 C4 Gateway · Протокол {stats?.protocolVersion ?? 656} · Сумісно з w3nder/lineage-rust
          </span>
          <span>
            Консольний потік: {wsLive ? 'підключено' : 'повторне підключення'}
          </span>
        </div>
      </footer>
    </div>
  );
}
