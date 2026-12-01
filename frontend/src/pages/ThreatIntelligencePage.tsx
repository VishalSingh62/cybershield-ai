import React, { useCallback, useEffect, useState } from 'react';
import { Globe, Info, Search, Shield, Terminal } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { threatsApi } from '@/services/api';
import { PageHeader, SeverityBadge } from '@/components/CyberBadges';

export const ThreatIntelligencePage: React.FC = () => {
  const [intel, setIntel] = useState<any>(null);
  const [category, setCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [lookupIp, setLookupIp] = useState('');
  const [loading, setLoading] = useState(true);

  const loadIntel = useCallback(async (ipQuery?: string) => {
    setLoading(true);
    try {
      const data = await threatsApi.getIntel({
        category: category || undefined,
        severity: severity || undefined,
        lookup_ip: ipQuery || undefined,
      });
      setIntel(data);
    } finally {
      setLoading(false);
    }
  }, [category, severity]);

  useEffect(() => {
    loadIntel();
  }, [loadIntel]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence Center"
        subtitle="Dataset-derived threat indicators, suspicious IP aggregation, attack timelines, and defensive mitigation playbooks."
        badge={intel?.feed_status?.active_mode === 'live_api' ? 'Live Threat Feed Active' : 'Dataset-Derived Intel'}
      />

      {/* Feed Transparency Notice */}
      {intel?.feed_status && (
        <div className="flex items-start gap-3 rounded-2xl border border-purple-500/35 bg-purple-500/10 p-4 text-xs text-purple-200">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-purple-400" />
          <div className="flex-1">
            <p className="font-semibold text-purple-300">
              Feed Mode: {intel.feed_status.active_mode === 'live_api' ? 'External API Connected' : 'Dataset-Derived / Analyst-Scanned'}
            </p>
            <p className="mt-0.5 text-slate-300">{intel.feed_status.notice}</p>
          </div>
          {intel.feed_status.abuseipdb_configured && (
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={lookupIp}
                onChange={(e) => setLookupIp(e.target.value)}
                placeholder="Query IP..."
                className="rounded-lg border border-white/15 bg-[#0B132B] px-2.5 py-1.5 font-mono text-xs text-white"
              />
              <button
                type="button"
                onClick={() => loadIntel(lookupIp)}
                className="rounded-lg bg-purple-500 px-3 py-1.5 text-xs font-semibold text-white"
              >
                Check
              </button>
            </div>
          )}
        </div>
      )}

      {/* Filters */}
      <div className="soc-card flex flex-wrap items-center gap-3 p-4">
        <Search className="h-4 w-4 text-slate-400" />
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        >
          <option value="">All Threat Categories</option>
          {(intel?.detected_categories || []).map((c: any) => (
            <option key={c.category} value={c.category}>
              {c.category}
            </option>
          ))}
        </select>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
      </div>

      {!loading && intel && (
        <>
          {/* Threat Timeline + Categories */}
          <div className="grid gap-6 lg:grid-cols-3">
            <div className="soc-card p-5 lg:col-span-2">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Threat Severity Timeline
              </h2>
              <p className="mb-4 text-xs text-slate-400">
                Temporal distribution of malicious telemetry across {intel.total_threat_records} flagged records
              </p>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={intel.threat_timeline}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="timestamp" stroke="#64748B" fontSize={10} />
                    <YAxis stroke="#64748B" fontSize={10} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B132B',
                        borderColor: 'rgba(255,255,255,0.12)',
                        borderRadius: '10px',
                        color: '#F8FAFC',
                        fontSize: '12px',
                      }}
                    />
                    <Legend />
                    <Area type="monotone" dataKey="Critical" stackId="1" stroke="#EF4444" fill="#EF4444" fillOpacity={0.35} />
                    <Area type="monotone" dataKey="High" stackId="1" stroke="#F59E0B" fill="#F59E0B" fillOpacity={0.3} />
                    <Area type="monotone" dataKey="Medium" stackId="1" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.25} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="soc-card p-5">
              <h2 className="mb-3 flex items-center gap-2 font-display text-sm font-semibold text-slate-900 dark:text-white">
                <Shield className="h-4 w-4 text-[#00FF9D]" /> Active Threat Categories
              </h2>
              <div className="max-h-64 space-y-2.5 overflow-y-auto pr-1">
                {intel.detected_categories.map((cat: any) => (
                  <div
                    key={cat.category}
                    className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/10 dark:bg-[#0B132B]/60"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-900 dark:text-white">{cat.category}</span>
                      <SeverityBadge severity={cat.highest_severity} />
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-400">
                      {cat.count} events · Avg Conf {cat.avg_confidence}%
                    </p>
                    <p className="mt-1.5 text-[11px] text-emerald-600 dark:text-[#00FF9D]">
                      {cat.recommendations?.[0]}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Suspicious IPs & IOC Indicators */}
          <div className="grid gap-6 lg:grid-cols-2">
            <div className="soc-card p-5">
              <h3 className="mb-3 flex items-center gap-2 font-display text-sm font-semibold text-slate-900 dark:text-white">
                <Globe className="h-4 w-4 text-rose-400" /> Suspicious Source IPs (Dataset-Derived)
              </h3>
              <div className="max-h-72 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 dark:border-white/10 dark:text-slate-400">
                      <th className="pb-2">Source IP</th>
                      <th className="pb-2">Events</th>
                      <th className="pb-2">Categories</th>
                      <th className="pb-2">Severity</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/60 dark:divide-white/5">
                    {intel.suspicious_ips.map((ip: any) => (
                      <tr key={ip.ip}>
                        <td className="py-2 font-mono font-semibold text-slate-900 dark:text-white">{ip.ip}</td>
                        <td className="py-2 font-mono">{ip.event_count}</td>
                        <td className="py-2 text-slate-400">{ip.categories.join(', ')}</td>
                        <td className="py-2">
                          <SeverityBadge severity={ip.severity} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="soc-card p-5">
              <h3 className="mb-3 flex items-center gap-2 font-display text-sm font-semibold text-slate-900 dark:text-white">
                <Terminal className="h-4 w-4 text-cyan-400" /> Threat Indicators (IOCs)
              </h3>
              <div className="max-h-72 space-y-2 overflow-y-auto">
                {intel.indicators.map((ind: any, idx: number) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/10 dark:bg-[#0B132B]/50"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-mono text-xs font-semibold text-slate-900 dark:text-white">
                        {ind.indicator}
                      </p>
                      <p className="text-[11px] text-slate-400">
                        {ind.type} · {ind.threat_type} · {ind.source}
                      </p>
                    </div>
                    <SeverityBadge severity={ind.severity} />
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
