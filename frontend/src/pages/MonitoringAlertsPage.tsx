import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
  Zap,
} from 'lucide-react';
import { alertsApi, dashboardApi } from '@/services/api';
import type { AlertStatus, SecurityAlert } from '@/types';
import { PageHeader, SeverityBadge, SourceTag, StatusBadge } from '@/components/CyberBadges';

export const MonitoringAlertsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [liveFeed, setLiveFeed] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [searchTerm, setSearchTerm] = useState(searchParams.get('search') || '');
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null);
  const [notesDraft, setNotesDraft] = useState('');
  const [saving, setSaving] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [alertList, dash] = await Promise.all([
        alertsApi.list({
          severity: severityFilter || undefined,
          status: statusFilter || undefined,
          search: searchTerm || undefined,
        }),
        dashboardApi.getStats(),
      ]);
      setAlerts(alertList);
      setLiveFeed(dash.live_feed || []);
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter, searchTerm]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleStatusUpdate = async (alertId: number, status: AlertStatus, notes?: string) => {
    setSaving(true);
    try {
      const updated = await alertsApi.update(alertId, {
        status,
        analyst_notes: notes,
      });
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? updated : a)));
      if (selectedAlert?.id === alertId) {
        setSelectedAlert(updated);
      }
    } finally {
      setSaving(false);
    }
  };

  const handleReplay = async () => {
    await dashboardApi.replayEvent(3);
    await loadData();
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Monitoring & Alert Management"
        subtitle="Real-time-style replayed telemetry feed paired with enterprise SOC incident triage and resolution workflow."
        badge="SOC Alert Queue"
        actions={
          <button
            type="button"
            onClick={handleReplay}
            className="inline-flex items-center gap-2 rounded-xl border border-purple-500/40 bg-purple-500/15 px-3.5 py-2 text-xs font-semibold text-purple-300 transition hover:bg-purple-500/25"
          >
            <Zap className="h-3.5 w-3.5" /> Replay 3 Dataset Flows
          </button>
        }
      />

      {/* Live / Replayed Telemetry Strip */}
      <div className="soc-card p-5">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-[#00FF9D]" />
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Recent Classified Telemetry Stream
            </h2>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            Explicitly tagged: Dataset Replay vs Uploaded CSV
          </span>
        </div>
        <div className="grid gap-2.5 md:grid-cols-2 xl:grid-cols-5">
          {liveFeed.slice(0, 5).map((ev) => (
            <div
              key={ev.id}
              className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/10 dark:bg-[#0B132B]/60"
            >
              <div className="flex items-center justify-between gap-2">
                <SeverityBadge severity={ev.risk_severity} />
                <SourceTag source={ev.data_source_type} />
              </div>
              <p className="mt-2 truncate font-mono text-xs font-semibold text-slate-800 dark:text-white">
                {ev.src_ip} → :{ev.dst_port}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                {ev.attack_category} ({ev.confidence_score ? `${(ev.confidence_score * 100).toFixed(0)}%` : 'N/A'})
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Filters Toolbar */}
      <div className="soc-card flex flex-wrap items-center gap-3 p-4">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search alert title, IP, or category..."
            className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs outline-none focus:border-emerald-500/60 dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
          />
        </div>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs outline-none dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs outline-none dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-200"
        >
          <option value="">All Statuses</option>
          <option value="New">New</option>
          <option value="Investigating">Investigating</option>
          <option value="Resolved">Resolved</option>
        </select>
        <button
          type="button"
          onClick={loadData}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 px-3 py-2 text-xs font-medium hover:border-emerald-400/50 dark:border-white/10"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      {/* Alerts Table */}
      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500 dark:border-white/10 dark:bg-white/[0.02] dark:text-slate-400">
                <th className="px-4 py-3 font-semibold">Alert</th>
                <th className="px-4 py-3 font-semibold">Category</th>
                <th className="px-4 py-3 font-semibold">Severity</th>
                <th className="px-4 py-3 font-semibold">Status</th>
                <th className="px-4 py-3 font-semibold">Origin</th>
                <th className="px-4 py-3 font-semibold">Created</th>
                <th className="px-4 py-3 text-right font-semibold">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-white/5">
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    No alerts match the selected filters.
                  </td>
                </tr>
              ) : (
                alerts.map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => {
                      setSelectedAlert(alert);
                      setNotesDraft(alert.analyst_notes || '');
                    }}
                    className="cursor-pointer transition hover:bg-slate-100/60 dark:hover:bg-white/[0.03]"
                  >
                    <td className="px-4 py-3">
                      <p className="font-semibold text-slate-900 dark:text-white">{alert.title}</p>
                      <p className="mt-0.5 line-clamp-1 text-[11px] text-slate-500 dark:text-slate-400">
                        {alert.description}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-medium text-slate-700 dark:text-slate-200">
                      {alert.category}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="px-4 py-3">
                      <SourceTag source={alert.data_source_type} />
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                      {new Date(alert.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                      {alert.status !== 'Resolved' ? (
                        <button
                          type="button"
                          onClick={() => handleStatusUpdate(alert.id, 'Resolved')}
                          className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11px] font-semibold text-emerald-500 hover:bg-emerald-500/25"
                        >
                          <CheckCircle2 className="h-3 w-3" /> Resolve
                        </button>
                      ) : (
                        <span className="font-mono text-[11px] text-emerald-500">Closed</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Detailed Alert Inspection Modal / Drawer */}
      {selectedAlert && (
        <div className="fixed inset-0 z-50 flex items-center justify-end bg-black/60 backdrop-blur-sm">
          <div className="h-full w-full max-w-lg overflow-y-auto border-l border-white/10 bg-[#070D1D] p-6 text-slate-100 shadow-2xl">
            <div className="flex items-start justify-between gap-4 border-b border-white/10 pb-4">
              <div>
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-5 w-5 text-rose-400" />
                  <span className="font-mono text-xs text-slate-400">ALERT #{selectedAlert.id}</span>
                </div>
                <h3 className="mt-1 font-display text-lg font-bold text-white">{selectedAlert.title}</h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedAlert(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-5 space-y-4 text-xs">
              <div className="flex flex-wrap gap-2">
                <SeverityBadge severity={selectedAlert.severity} />
                <StatusBadge status={selectedAlert.status} />
                <SourceTag source={selectedAlert.data_source_type} />
              </div>

              <div className="rounded-xl border border-white/10 bg-[#0B132B]/70 p-4">
                <p className="font-semibold text-slate-300">Incident Description</p>
                <p className="mt-1.5 leading-relaxed text-slate-400">{selectedAlert.description}</p>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="rounded-xl border border-white/10 bg-[#0B132B]/60 p-3">
                  <p className="text-[11px] text-slate-400">Source IP</p>
                  <p className="mt-1 font-mono font-semibold text-white">{selectedAlert.source_ip || 'N/A'}</p>
                </div>
                <div className="rounded-xl border border-white/10 bg-[#0B132B]/60 p-3">
                  <p className="text-[11px] text-slate-400">Target Asset</p>
                  <p className="mt-1 font-mono font-semibold text-white">{selectedAlert.target_asset || 'N/A'}</p>
                </div>
              </div>

              {selectedAlert.recommended_action && (
                <div className="rounded-xl border border-[#00FF9D]/25 bg-[#00FF9D]/5 p-4">
                  <p className="font-semibold text-[#00FF9D]">Recommended Defensive Action</p>
                  <p className="mt-1 text-slate-200">{selectedAlert.recommended_action}</p>
                </div>
              )}

              <div>
                <label className="mb-1.5 block font-semibold text-slate-300">Analyst Investigation Notes</label>
                <textarea
                  rows={4}
                  value={notesDraft}
                  onChange={(e) => setNotesDraft(e.target.value)}
                  placeholder="Record triage findings, firewall actions, or ticket IDs..."
                  className="w-full rounded-xl border border-white/10 bg-[#0B132B] p-3 text-xs text-white outline-none focus:border-[#00FF9D]/60"
                />
              </div>

              <div className="grid grid-cols-3 gap-2 pt-2">
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => handleStatusUpdate(selectedAlert.id, 'New', notesDraft)}
                  className="flex items-center justify-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/15 py-2.5 font-semibold text-rose-300 hover:bg-rose-500/25"
                >
                  <AlertTriangle className="h-3.5 w-3.5" /> New
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => handleStatusUpdate(selectedAlert.id, 'Investigating', notesDraft)}
                  className="flex items-center justify-center gap-1.5 rounded-xl border border-purple-500/40 bg-purple-500/15 py-2.5 font-semibold text-purple-300 hover:bg-purple-500/25"
                >
                  <Clock className="h-3.5 w-3.5" /> Investigating
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => handleStatusUpdate(selectedAlert.id, 'Resolved', notesDraft)}
                  className="flex items-center justify-center gap-1.5 rounded-xl bg-[#00FF9D] py-2.5 font-semibold text-[#040711] hover:brightness-110"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" /> Resolved
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
