import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertOctagon,
  Cpu,
  Database,
  Globe,
  Link2,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Legend,
  Line,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { dashboardApi } from '@/services/api';
import type { DashboardStats } from '@/types';
import { PageHeader, SeverityBadge, SourceTag, StatCard, StatusBadge } from '@/components/CyberBadges';

const CHART_COLORS = ['#00FF9D', '#7C3AED', '#3B82F6', '#F59E0B', '#EF4444', '#06B6D4', '#EC4899'];
const SEV_COLORS: Record<string, string> = {
  Critical: '#EF4444',
  High: '#F59E0B',
  Medium: '#3B82F6',
  Low: '#10B981',
};

export const OverviewPage: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [autoReplay, setAutoReplay] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [lastAlertToast, setLastAlertToast] = useState<string | null>(null);
  const navigate = useNavigate();

  const fetchStats = useCallback(async () => {
    try {
      const data = await dashboardApi.getStats();
      setStats(data);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStats();
  }, [fetchStats]);

  const handleReplayBatch = useCallback(async () => {
    setReplaying(true);
    try {
      const res = await dashboardApi.replayEvent(2);
      const threatEvent = res?.events?.find((e: any) => e.attack_category !== 'Benign');
      if (threatEvent) {
        setLastAlertToast(
          `[Dataset Replay] ${threatEvent.attack_category} detected from ${threatEvent.src_ip} (${Math.round(
            (threatEvent.confidence_score || 0) * 100
          )}% conf)`
        );
      }
      await fetchStats();
    } finally {
      setReplaying(false);
    }
  }, [fetchStats]);

  useEffect(() => {
    if (!autoReplay) return;
    const id = setInterval(() => {
      handleReplayBatch();
    }, 8000);
    return () => clearInterval(id);
  }, [autoReplay, handleReplayBatch]);

  if (loading || !stats) {
    return (
      <div className="flex h-80 items-center justify-center">
        <div className="flex items-center gap-3 text-sm text-slate-400">
          <RefreshCw className="h-5 w-5 animate-spin text-[#00FF9D]" />
          Loading SOC Command Center telemetry...
        </div>
      </div>
    );
  }

  const riskScore = stats.kpis.overall_risk_score;
  const riskColor =
    riskScore >= 70 ? 'text-rose-400' : riskScore >= 40 ? 'text-amber-400' : 'text-[#00FF9D]';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Command Center"
        subtitle="Unified AI threat telemetry, ML-classified network events, phishing inspections, and incident posture."
        badge={stats.integration_status.mode}
        actions={
          <>
            <button
              type="button"
              onClick={handleReplayBatch}
              disabled={replaying}
              className="inline-flex items-center gap-2 rounded-xl border border-purple-500/40 bg-purple-500/15 px-3.5 py-2 text-xs font-semibold text-purple-300 transition hover:bg-purple-500/25 disabled:opacity-50"
            >
              <Zap className={`h-3.5 w-3.5 ${replaying ? 'animate-pulse' : ''}`} />
              Replay Benchmark Flow
            </button>
            <button
              type="button"
              onClick={() => setAutoReplay(!autoReplay)}
              className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
                autoReplay
                  ? 'border-[#00FF9D]/50 bg-[#00FF9D]/15 text-[#00FF9D] shadow-neon-green'
                  : 'border-slate-300 bg-white text-slate-700 dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-300'
              }`}
            >
              {autoReplay ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {autoReplay ? 'Auto-Replay Active (8s)' : 'Start Auto-Replay'}
            </button>
          </>
        }
      />

      {/* Animated Threat Alert Banner */}
      {lastAlertToast && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300 shadow-neon-red">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-4 w-4 shrink-0 animate-pulse text-rose-400" />
            <span className="font-medium">{lastAlertToast}</span>
          </div>
          <button
            type="button"
            onClick={() => setLastAlertToast(null)}
            className="text-rose-400 hover:underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Telemetry Transparency Strip */}
      <div className="soc-card flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-200">
            <Database className="h-4 w-4 text-purple-400" /> Telemetry Provenance:
          </span>
          <SourceTag source="dataset_replay" />
          <span className="font-mono text-slate-500 dark:text-slate-400">
            {stats.data_source_breakdown.dataset_replay || 0} replayed events
          </span>
          <SourceTag source="uploaded_csv" />
          <span className="font-mono text-slate-500 dark:text-slate-400">
            {stats.data_source_breakdown.uploaded_csv || 0} uploaded CSV events
          </span>
        </div>
        <span className="font-mono text-[11px] text-slate-400">
          Live SIEM Integration: {stats.integration_status.live_siem_connected ? 'Connected' : 'Not Configured (Replay + Upload Mode)'}
        </span>
      </div>

      {/* 6 Primary KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <StatCard
          title="Total Network Events"
          value={stats.kpis.total_network_events.toLocaleString()}
          subtitle={`${stats.kpis.detection_rate_pct}% threat ratio`}
          icon={<Activity className="h-5 w-5" />}
          accent="blue"
          delay={0.02}
        />
        <StatCard
          title="Threats Detected"
          value={stats.kpis.threats_detected.toLocaleString()}
          subtitle="ML-classified intrusions"
          icon={<ShieldAlert className="h-5 w-5" />}
          accent="amber"
          delay={0.05}
        />
        <StatCard
          title="Critical Threats"
          value={stats.kpis.critical_threats.toLocaleString()}
          subtitle="Unresolved critical alerts"
          icon={<AlertOctagon className="h-5 w-5" />}
          accent="red"
          delay={0.08}
        />
        <StatCard
          title="Suspicious IP Events"
          value={stats.kpis.suspicious_ip_events.toLocaleString()}
          subtitle="Distinct threat sources"
          icon={<Globe className="h-5 w-5" />}
          accent="purple"
          delay={0.11}
        />
        <StatCard
          title="Phishing URLs"
          value={stats.kpis.phishing_urls_detected.toLocaleString()}
          subtitle="Static lexical detections"
          icon={<Link2 className="h-5 w-5" />}
          accent="cyan"
          delay={0.14}
        />
        <StatCard
          title="Security Risk Score"
          value={<span className={riskColor}>{riskScore} / 100</span> as any}
          subtitle={`${stats.kpis.anomalies_detected} anomalies flagged`}
          icon={<ShieldCheck className="h-5 w-5" />}
          accent="neon"
          delay={0.17}
        />
      </div>

      {/* Primary Charts Row */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="soc-card p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Threat Activity Over Time
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Benign vs. malicious flows across recent telemetry windows
              </p>
            </div>
          </div>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={stats.threat_activity_timeline}>
                <defs>
                  <linearGradient id="threatGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="benignGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00FF9D" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#00FF9D" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                <XAxis dataKey="time" stroke="#64748B" fontSize={11} />
                <YAxis stroke="#64748B" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B132B',
                    borderColor: 'rgba(255,255,255,0.12)',
                    borderRadius: '12px',
                    color: '#F8FAFC',
                    fontSize: '12px',
                  }}
                />
                <Legend />
                <Area type="monotone" dataKey="threats" name="Threats" stroke="#EF4444" fill="url(#threatGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="benign" name="Benign" stroke="#00FF9D" fill="url(#benignGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Threat Severity Breakdown */}
        <div className="soc-card p-5">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Threat Severity Breakdown
          </h2>
          <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
            Distribution across Critical, High, Medium &amp; Low events
          </p>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={stats.threat_severity_breakdown}
                  dataKey="count"
                  nameKey="severity"
                  cx="50%"
                  cy="45%"
                  innerRadius={56}
                  outerRadius={88}
                  paddingAngle={4}
                >
                  {stats.threat_severity_breakdown.map((entry) => (
                    <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || '#3B82F6'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B132B',
                    borderColor: 'rgba(255,255,255,0.12)',
                    borderRadius: '12px',
                    color: '#F8FAFC',
                    fontSize: '12px',
                  }}
                />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Second Charts Row: Attack Categories + Network Traffic + Model Confidence */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="soc-card p-5">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Attack Category Distribution
          </h2>
          <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
            Classified traffic classes supported by trained models
          </p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats.attack_category_distribution} layout="vertical" margin={{ left: 10 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                <XAxis type="number" stroke="#64748B" fontSize={11} />
                <YAxis type="category" dataKey="category" stroke="#94A3B8" fontSize={11} width={88} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B132B',
                    borderColor: 'rgba(255,255,255,0.12)',
                    borderRadius: '12px',
                    color: '#F8FAFC',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" radius={[0, 6, 6, 0]}>
                  {stats.attack_category_distribution.map((_, idx) => (
                    <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Network Traffic Volume &amp; Packets
          </h2>
          <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
            Packet counts &amp; kilobyte throughput across intervals
          </p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={stats.threat_activity_timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                <XAxis dataKey="time" stroke="#64748B" fontSize={11} />
                <YAxis stroke="#64748B" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B132B',
                    borderColor: 'rgba(255,255,255,0.12)',
                    borderRadius: '12px',
                    color: '#F8FAFC',
                    fontSize: '12px',
                  }}
                />
                <Legend />
                <Bar dataKey="traffic_kb" name="Traffic (KB)" fill="#3B82F6" radius={[4, 4, 0, 0]} />
                <Line type="monotone" dataKey="packets" name="Packets" stroke="#00FF9D" strokeWidth={2} dot={false} />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Model Prediction Confidence
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Mean confidence across recent inferences
              </p>
            </div>
            <Cpu className="h-4 w-4 text-[#00FF9D]" />
          </div>
          <div className="space-y-3">
            {stats.model_confidence_summary.length === 0 ? (
              <p className="text-xs text-slate-400">Run a prediction or replay to populate confidence metrics.</p>
            ) : (
              stats.model_confidence_summary.map((item) => (
                <div key={item.model} className="rounded-xl border border-white/10 bg-slate-950/30 p-3">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-200">{item.model}</span>
                    <span className="font-mono font-semibold text-[#00FF9D]">{item.avg_confidence}%</span>
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-purple-500 to-[#00FF9D]"
                      style={{ width: `${Math.min(item.avg_confidence, 100)}%` }}
                    />
                  </div>
                  <p className="mt-1 text-[10px] text-slate-400">{item.predictions} evaluated predictions</p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Bottom Row: Live Monitoring Feed + Recent Security Incidents */}
      <div className="grid gap-6 xl:grid-cols-2">
        <div className="soc-card p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Live / Replayed Event Stream
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Latest classified network telemetry tagged by origin
              </p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/monitoring')}
              className="text-xs font-medium text-emerald-600 hover:underline dark:text-[#00FF9D]"
            >
              Open Monitor
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-white/10 dark:text-slate-400">
                  <th className="pb-2.5 font-medium">Flow</th>
                  <th className="pb-2.5 font-medium">Category</th>
                  <th className="pb-2.5 font-medium">Conf</th>
                  <th className="pb-2.5 font-medium">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-white/5">
                {stats.live_feed.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-100/50 dark:hover:bg-white/[0.02]">
                    <td className="py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-200">
                      {ev.src_ip} → {ev.dst_ip}:{ev.dst_port}
                    </td>
                    <td className="py-2.5">
                      <span className="font-medium text-slate-800 dark:text-white">{ev.attack_category}</span>
                    </td>
                    <td className="py-2.5 font-mono text-slate-500 dark:text-slate-300">
                      {ev.confidence_score ? `${(ev.confidence_score * 100).toFixed(1)}%` : '—'}
                    </td>
                    <td className="py-2.5">
                      <SourceTag source={ev.data_source_type} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="soc-card p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Recent Security Incidents
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Latest alerts generated from ML detections
              </p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/monitoring')}
              className="text-xs font-medium text-emerald-600 hover:underline dark:text-[#00FF9D]"
            >
              Triage Alerts
            </button>
          </div>
          <div className="space-y-2.5">
            {stats.recent_incidents.map((inc) => (
              <div
                key={inc.id}
                onClick={() => navigate('/monitoring')}
                className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 transition hover:border-emerald-400/40 dark:border-white/10 dark:bg-[#0B132B]/50"
              >
                <div className="min-w-0">
                  <p className="truncate text-xs font-semibold text-slate-800 dark:text-white">
                    {inc.title}
                  </p>
                  <div className="mt-1 flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                    <SourceTag source={inc.data_source_type} />
                  </div>
                </div>
                <span className="shrink-0 font-mono text-[10px] text-slate-400">
                  {new Date(inc.created_at).toLocaleTimeString()}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
