import React, { useCallback, useEffect, useState } from 'react';
import { History, RefreshCw, Search } from 'lucide-react';
import { analyticsApi } from '@/services/api';
import type { PredictionHistoryItem } from '@/types';
import { PageHeader, SeverityBadge, SourceTag } from '@/components/CyberBadges';

export const PredictionHistoryPage: React.FC = () => {
  const [items, setItems] = useState<PredictionHistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [predictionType, setPredictionType] = useState('');
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');

  const loadHistory = useCallback(async () => {
    setLoading(true);
    try {
      const data = await analyticsApi.getHistory({
        prediction_type: predictionType || undefined,
        severity: severity || undefined,
        search: search || undefined,
      });
      setItems(data);
    } finally {
      setLoading(false);
    }
  }, [predictionType, severity, search]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Prediction History"
        subtitle="Immutable audit ledger of all ML intrusion classifications, phishing URL scans, and anomaly detections stored in MySQL."
        badge="Audit Ledger"
      />

      <div className="soc-card flex flex-wrap items-center gap-3 p-4">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by target IP, URL, or category..."
            className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs outline-none dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
          />
        </div>
        <select
          value={predictionType}
          onChange={(e) => setPredictionType(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
        >
          <option value="">All Prediction Types</option>
          <option value="network_intrusion">Network Intrusion</option>
          <option value="phishing_url">Phishing URL</option>
          <option value="anomaly_detection">Anomaly Detection</option>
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
        <button
          type="button"
          onClick={loadHistory}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 px-3 py-2 text-xs font-medium dark:border-white/10"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 dark:border-white/10 dark:bg-white/[0.02] dark:text-slate-400">
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Module</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Model</th>
                <th className="px-4 py-3">Prediction</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Origin</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-white/5">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-400">
                    <History className="mx-auto mb-2 h-6 w-6 opacity-50" />
                    No prediction history records found.
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-100/50 dark:hover:bg-white/[0.02]">
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-purple-300">{item.prediction_type}</td>
                    <td className="max-w-xs truncate px-4 py-2.5 font-mono text-[11px] text-slate-900 dark:text-white">
                      {item.target_identifier}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">{item.model_name}</td>
                    <td className="px-4 py-2.5 font-semibold text-slate-800 dark:text-slate-100">
                      {item.predicted_label}
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      {item.confidence_score != null ? `${(item.confidence_score * 100).toFixed(1)}%` : '—'}
                    </td>
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={item.risk_severity} />
                    </td>
                    <td className="px-4 py-2.5">
                      <SourceTag source={item.data_source_type} />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
