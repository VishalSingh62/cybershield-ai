import React, { useState } from 'react';
import { Activity, AlertTriangle, Download, Radar, Upload } from 'lucide-react';
import {
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { anomalyApi, networkApi } from '@/services/api';
import type { AnomalyDetectResponse } from '@/types';
import { PageHeader, SeverityBadge } from '@/components/CyberBadges';

export const AnomalyDetectionPage: React.FC = () => {
  const [result, setResult] = useState<AnomalyDetectResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [selectedIdx, setSelectedIdx] = useState<number>(0);

  const handleUploadCsv = async (file: File) => {
    setError('');
    setLoading(true);
    try {
      const res = await anomalyApi.uploadAndDetect(file);
      setResult(res);
      const firstAnom = res.results.findIndex((r) => r.is_anomaly);
      setSelectedIdx(firstAnom >= 0 ? firstAnom : 0);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Anomaly detection failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleRunSample = async () => {
    setError('');
    setLoading(true);
    try {
      const blob = await networkApi.downloadSample('anomaly');
      const file = new File([blob], 'sample_anomaly_traffic.csv', { type: 'text/csv' });
      const res = await anomalyApi.uploadAndDetect(file);
      setResult(res);
      const firstAnom = res.results.findIndex((r) => r.is_anomaly);
      setSelectedIdx(firstAnom >= 0 ? firstAnom : 0);
    } catch {
      setError('Failed to run Isolation Forest on sample telemetry.');
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadSample = async () => {
    const blob = await networkApi.downloadSample('anomaly');
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sample_anomaly_traffic.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const selectedEvent = result?.results?.[selectedIdx] || null;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Behavioral Anomaly Detection"
        subtitle="Unsupervised Isolation Forest modeling packet rate, byte volume, connection frequency, and baseline statistical deviations."
        badge="Isolation Forest"
        actions={
          <>
            <button
              type="button"
              onClick={handleDownloadSample}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-200"
            >
              <Download className="h-3.5 w-3.5" /> Sample Telemetry CSV
            </button>
            <button
              type="button"
              onClick={handleRunSample}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#00FF9D] to-emerald-400 px-4 py-2 text-xs font-bold text-[#040711] shadow-neon-green"
            >
              <Radar className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Run on Sample Telemetry
            </button>
          </>
        }
      />

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-400">
          {error}
        </div>
      )}

      {/* CSV Upload Box */}
      <div className="soc-card p-6">
        <label className="flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed border-slate-300 bg-slate-50/60 p-8 text-center transition hover:border-purple-400/60 dark:border-white/15 dark:bg-[#0B132B]/40">
          <input
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleUploadCsv(f);
            }}
          />
          <Upload className="h-7 w-7 text-purple-400" />
          <p className="mt-2 font-display text-sm font-semibold text-slate-900 dark:text-white">
            {loading ? 'Scoring behavioral deviations with Isolation Forest...' : 'Upload Network Telemetry CSV for Anomaly Scoring'}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Accepts custom telemetry (`packet_rate`, `byte_volume`, `duration`, `connection_frequency`) or CICIDS2017/UNSW-NB15 CSVs
          </p>
        </label>
      </div>

      {result && (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-4">
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Total Records Evaluated</p>
              <p className="mt-1 font-display text-xl font-bold text-white">{result.total_records}</p>
            </div>
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Normal Activity</p>
              <p className="mt-1 font-display text-xl font-bold text-[#00FF9D]">{result.normal_count}</p>
            </div>
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Anomalous Activity</p>
              <p className="mt-1 font-display text-xl font-bold text-rose-400">{result.anomalous_count}</p>
            </div>
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Anomaly Rate</p>
              <p className="mt-1 font-display text-xl font-bold text-amber-400">{result.anomaly_rate}%</p>
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            {/* Scatter Timeline */}
            <div className="soc-card p-5 lg:col-span-2">
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Anomaly Score Timeline &amp; Cluster Separation
              </h3>
              <p className="mb-4 text-xs text-slate-400">
                Records above 55/100 cross the Isolation Forest contamination boundary
              </p>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <ScatterChart>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="row_index" name="Event #" stroke="#64748B" fontSize={11} />
                    <YAxis dataKey="anomaly_score" name="Anomaly Score" domain={[0, 100]} stroke="#64748B" fontSize={11} />
                    <Tooltip
                      cursor={{ strokeDasharray: '3 3' }}
                      contentStyle={{
                        backgroundColor: '#0B132B',
                        borderColor: 'rgba(255,255,255,0.12)',
                        borderRadius: '10px',
                        color: '#F8FAFC',
                        fontSize: '12px',
                      }}
                    />
                    <Legend />
                    <Scatter name="Telemetry Events" data={result.results}>
                      {result.results.map((entry, idx) => (
                        <Cell
                          key={idx}
                          fill={entry.is_anomaly ? '#EF4444' : '#00FF9D'}
                        />
                      ))}
                    </Scatter>
                  </ScatterChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Selected Event Explanation */}
            <div className="soc-card p-5">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-semibold text-white">Deviation Breakdown</h3>
                {selectedEvent && <SeverityBadge severity={selectedEvent.risk_level} />}
              </div>
              {selectedEvent && (
                <div className="mt-4 space-y-3 text-xs">
                  <div className="rounded-xl border border-white/10 bg-slate-950/40 p-3">
                    <p className="font-mono text-[#00FF9D]">
                      {selectedEvent.source_ip} (Port {selectedEvent.destination_port})
                    </p>
                    <p className="mt-1 text-slate-400">
                      Status: <strong className="text-white">{selectedEvent.activity_status}</strong> · Score:{' '}
                      <strong className="text-white">{selectedEvent.anomaly_score}/100</strong>
                    </p>
                  </div>
                  <p className="font-semibold text-slate-300">Top Feature Z-Score Deviations</p>
                  <div className="space-y-2">
                    {selectedEvent.top_deviations.map((dev) => (
                      <div key={dev.feature} className="rounded-lg border border-white/10 bg-[#0B132B]/60 p-2.5">
                        <div className="flex justify-between font-mono text-[11px]">
                          <span className="text-slate-200">{dev.feature}</span>
                          <span className={Math.abs(dev.z_score) >= 2 ? 'text-rose-400' : 'text-emerald-400'}>
                            z = {dev.z_score}
                          </span>
                        </div>
                        <p className="mt-1 text-[10px] text-slate-400">
                          Observed: {dev.observed} vs Baseline Mean: {dev.baseline_mean}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Results Table */}
          <div className="soc-card overflow-hidden">
            <div className="max-h-80 overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-slate-100 dark:bg-[#0B132B]">
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-white/10 dark:text-slate-400">
                    <th className="px-4 py-2.5">Source IP</th>
                    <th className="px-4 py-2.5">Port</th>
                    <th className="px-4 py-2.5">Packet Rate</th>
                    <th className="px-4 py-2.5">Byte Volume</th>
                    <th className="px-4 py-2.5">Anomaly Score</th>
                    <th className="px-4 py-2.5">Activity</th>
                    <th className="px-4 py-2.5">Risk Level</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-white/5">
                  {result.results.map((r, idx) => (
                    <tr
                      key={idx}
                      onClick={() => setSelectedIdx(idx)}
                      className={`cursor-pointer hover:bg-slate-100/60 dark:hover:bg-white/[0.03] ${
                        selectedIdx === idx ? 'bg-purple-500/10' : ''
                      }`}
                    >
                      <td className="px-4 py-2.5 font-mono text-slate-900 dark:text-white">{r.source_ip}</td>
                      <td className="px-4 py-2.5 font-mono">{r.destination_port}</td>
                      <td className="px-4 py-2.5 font-mono">{r.packet_rate}/s</td>
                      <td className="px-4 py-2.5 font-mono">{r.byte_volume} B</td>
                      <td className="px-4 py-2.5 font-mono font-semibold">{r.anomaly_score}</td>
                      <td className="px-4 py-2.5">
                        {r.is_anomaly ? (
                          <span className="inline-flex items-center gap-1 text-rose-400">
                            <AlertTriangle className="h-3.5 w-3.5" /> Anomalous
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[#00FF9D]">
                            <Activity className="h-3.5 w-3.5" /> Normal
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5">
                        <SeverityBadge severity={r.risk_level} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
