import React, { useCallback, useEffect, useState } from 'react';
import { BarChart3, Filter } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { analyticsApi } from '@/services/api';
import { PageHeader, StatCard } from '@/components/CyberBadges';

const COLORS = ['#00FF9D', '#7C3AED', '#3B82F6', '#F59E0B', '#EF4444', '#06B6D4'];

export const SecurityAnalyticsPage: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [attackCategory, setAttackCategory] = useState('');
  const [severity, setSeverity] = useState('');
  const [predictionType, setPredictionType] = useState('');

  const loadAnalytics = useCallback(async () => {
    const res = await analyticsApi.getAnalytics({
      start_date: startDate || undefined,
      end_date: endDate || undefined,
      attack_category: attackCategory || undefined,
      severity: severity || undefined,
      prediction_type: predictionType || undefined,
    });
    setData(res);
  }, [startDate, endDate, attackCategory, severity, predictionType]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Analytics"
        subtitle="Cross-module detection trends, protocol traffic patterns, false positive rates, and historical incident statistics."
        badge="Deep Analytics"
      />

      {/* Filters */}
      <div className="soc-card flex flex-wrap items-center gap-3 p-4 text-xs">
        <Filter className="h-4 w-4 text-slate-400" />
        <input
          type="date"
          value={startDate}
          onChange={(e) => setStartDate(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        />
        <input
          type="date"
          value={endDate}
          onChange={(e) => setEndDate(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        />
        <select
          value={predictionType}
          onChange={(e) => setPredictionType(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        >
          <option value="">All Prediction Modules</option>
          <option value="network_intrusion">Network Intrusion</option>
          <option value="phishing_url">Phishing URL</option>
          <option value="anomaly_detection">Anomaly Detection</option>
        </select>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
        <input
          type="text"
          value={attackCategory}
          onChange={(e) => setAttackCategory(e.target.value)}
          placeholder="Category (e.g. DDoS, DoS)..."
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        />
      </div>

      {data && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard title="Analyzed Predictions" value={data.summary.total_analyzed} icon={<BarChart3 className="h-5 w-5" />} accent="blue" />
            <StatCard title="Threats Identified" value={data.summary.threats_detected} icon={<BarChart3 className="h-5 w-5" />} accent="red" />
            <StatCard title="Detection Rate" value={`${data.summary.detection_rate_pct}%`} icon={<BarChart3 className="h-5 w-5" />} accent="neon" />
            <StatCard title="Resolved Incidents" value={`${data.summary.resolved_alerts} / ${data.summary.total_alerts}`} icon={<BarChart3 className="h-5 w-5" />} accent="purple" />
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <div className="soc-card p-5">
              <h3 className="mb-3 font-display text-sm font-semibold text-slate-900 dark:text-white">
                Threat Trends Over Time
              </h3>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.threat_trends}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="bucket" stroke="#64748B" fontSize={10} />
                    <YAxis stroke="#64748B" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: '#0B132B', borderColor: 'rgba(255,255,255,0.12)', borderRadius: '10px', color: '#F8FAFC', fontSize: '12px' }} />
                    <Legend />
                    <Area type="monotone" dataKey="threats" stroke="#EF4444" fill="#EF4444" fillOpacity={0.35} />
                    <Area type="monotone" dataKey="benign" stroke="#00FF9D" fill="#00FF9D" fillOpacity={0.25} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="soc-card p-5">
              <h3 className="mb-3 font-display text-sm font-semibold text-slate-900 dark:text-white">
                Attack Distribution
              </h3>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.attack_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="category" stroke="#94A3B8" fontSize={10} />
                    <YAxis stroke="#94A3B8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: '#0B132B', borderColor: 'rgba(255,255,255,0.12)', borderRadius: '10px', color: '#F8FAFC', fontSize: '12px' }} />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {data.attack_distribution.map((_: any, i: number) => (
                        <Cell key={i} fill={COLORS[i % COLORS.length]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="soc-card p-5">
              <h3 className="mb-3 font-display text-sm font-semibold text-slate-900 dark:text-white">
                Model Accuracy vs False Positive Rate (%)
              </h3>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.model_comparison}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="model_name" stroke="#94A3B8" fontSize={9} />
                    <YAxis stroke="#94A3B8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: '#0B132B', borderColor: 'rgba(255,255,255,0.12)', borderRadius: '10px', color: '#F8FAFC', fontSize: '12px' }} />
                    <Legend />
                    <Bar dataKey="accuracy" name="Accuracy (%)" fill="#00FF9D" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="false_positive_rate" name="FPR (%)" fill="#EF4444" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="soc-card p-5">
              <h3 className="mb-3 font-display text-sm font-semibold text-slate-900 dark:text-white">
                Network Activity Patterns by Protocol &amp; Incident Status
              </h3>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-slate-400">Protocol Breakdown</p>
                  {data.network_activity_patterns.map((p: any) => (
                    <div key={p.protocol} className="rounded-xl border border-white/10 bg-[#0B132B]/50 p-3 text-xs">
                      <div className="flex justify-between font-mono">
                        <span className="font-semibold text-white">{p.protocol}</span>
                        <span className="text-[#00FF9D]">{p.events} flows</span>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-400">{p.bytes_kb} KB transferred</p>
                    </div>
                  ))}
                </div>
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-slate-400">Historical Incident Status</p>
                  {data.incident_status_breakdown.map((s: any) => (
                    <div key={s.status} className="rounded-xl border border-white/10 bg-[#0B132B]/50 p-3 text-xs">
                      <div className="flex justify-between font-mono">
                        <span className="font-semibold text-white">{s.status}</span>
                        <span className="text-purple-300">{s.count}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
