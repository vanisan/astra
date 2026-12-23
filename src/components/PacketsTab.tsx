import { useMemo, useState } from 'react';
import { Search, Trash2 } from 'lucide-react';
import type { PacketTraceEntry } from '../types';

interface PacketsTabProps {
  packets: PacketTraceEntry[];
  adminToken: string | null;
  onClearLocal: () => void;
}

export function PacketsTab({ packets, adminToken, onClearLocal }: PacketsTabProps) {
  const [layerFilter, setLayerFilter] = useState<'ALL' | 'LOGIN' | 'GAME' | 'PROXY'>('ALL');
  const [dirFilter, setDirFilter] = useState<'ALL' | 'C->S' | 'S->C'>('ALL');
  const [query, setQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return packets.filter((p) => {
      if (layerFilter !== 'ALL' && p.layer !== layerFilter) return false;
      if (dirFilter !== 'ALL' && p.direction !== dirFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.opcode.toLowerCase().includes(q) ||
        p.account.toLowerCase().includes(q) ||
        p.summary.toLowerCase().includes(q)
      );
    });
  }, [packets, layerFilter, dirFilter, query]);

  const handleClear = async () => {
    if (!adminToken) return;
    const r = await fetch('/api/admin/packets/clear', {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    if (r.ok) onClearLocal();
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#0B0F17] border border-[#1E293B] rounded-md">
            {(['ALL', 'LOGIN', 'GAME', 'PROXY'] as const).map((layer) => (
              <button
                key={layer}
                type="button"
                onClick={() => setLayerFilter(layer)}
                className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  layerFilter === layer
                    ? 'bg-[#1E293B] text-[#F1F5F9]'
                    : 'text-[#64748B] hover:text-[#CBD5E1]'
                }`}
              >
                {layer === 'ALL' ? 'Всі шари' : layer}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 p-1 bg-[#0B0F17] border border-[#1E293B] rounded-md">
            {(['ALL', 'C->S', 'S->C'] as const).map((dir) => (
              <button
                key={dir}
                type="button"
                onClick={() => setDirFilter(dir)}
                className={`px-3 py-1 text-xs font-medium rounded font-mono transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  dirFilter === dir
                    ? 'bg-[#1E293B] text-[#F1F5F9]'
                    : 'text-[#64748B] hover:text-[#CBD5E1]'
                }`}
              >
                {dir === 'ALL' ? 'Всі напрями' : dir}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Opcode, пакет, логін..."
              className="pl-8 pr-3 py-1.5 text-xs rounded-md bg-[#0B0F17] border border-[#273449] text-[#F1F5F9] placeholder-[#475569] focus:outline-none focus:border-[#D4A14A] w-52"
            />
          </div>
          {adminToken && (
            <button
              type="button"
              onClick={handleClear}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#2D3B52] text-[#CBD5E1] hover:bg-[#192234] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Очистити
            </button>
          )}
        </div>
      </div>

      {/* Packet Grid */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-lg overflow-hidden">
        {filtered.length === 0 ? (
          <div className="px-6 py-12 text-center space-y-1.5">
            <p className="text-sm text-[#94A3B8]">Пакетів поки не зафіксовано.</p>
            <p className="text-xs text-[#64748B]">Виконайте вхід у вкладці «Тест-клієнт» або підключіть веб-клієнт C4.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-[#64748B] border-b border-[#1E293B]">
                  <th className="px-4 py-3 font-medium">Час</th>
                  <th className="px-3 py-3 font-medium">Шар</th>
                  <th className="px-3 py-3 font-medium">Напрям</th>
                  <th className="px-3 py-3 font-medium">Opcode</th>
                  <th className="px-3 py-3 font-medium">Пакет</th>
                  <th className="px-3 py-3 font-medium">Акаунт</th>
                  <th className="px-3 py-3 font-medium">Деталі</th>
                  <th className="px-4 py-3 font-medium text-right">Байт</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {filtered.map((p) => {
                  const isOpen = expandedId === p.id;
                  return (
                    <tr
                      key={p.id}
                      onClick={() => setExpandedId(isOpen ? null : p.id)}
                      className="hover:bg-[#161F30] transition-colors cursor-pointer"
                    >
                      <td className="px-4 py-2.5 font-mono text-[#64748B] whitespace-nowrap tabular-nums">
                        {new Date(p.ts).toLocaleTimeString('uk-UA')}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#CBD5E1] whitespace-nowrap">{p.layer}</td>
                      <td
                        className={`px-3 py-2.5 font-mono whitespace-nowrap ${
                          p.direction === 'C->S' ? 'text-[#D4A14A]' : 'text-emerald-400'
                        }`}
                      >
                        {p.direction}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#F1F5F9] whitespace-nowrap">{p.opcode}</td>
                      <td className="px-3 py-2.5 font-medium text-[#E5E9F0] whitespace-nowrap">{p.name}</td>
                      <td className="px-3 py-2.5 font-mono text-[#94A3B8] whitespace-nowrap">{p.account || '—'}</td>
                      <td className="px-3 py-2.5 text-[#94A3B8] max-w-md">
                        <div className={isOpen ? 'whitespace-normal break-words' : 'truncate'}>{p.summary}</div>
                        {isOpen && (
                          <div className="mt-2 p-2 rounded bg-[#0B0F17] font-mono text-[11px] text-[#CBD5E1] break-all">
                            {p.hexPreview}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[#94A3B8] text-right whitespace-nowrap tabular-nums">
                        {p.bytes}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
