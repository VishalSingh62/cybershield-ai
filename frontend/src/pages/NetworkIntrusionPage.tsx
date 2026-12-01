import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  Filter,
  Play,
  Shield,
  Upload,
} from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { networkApi } from '@/services/api';
import type { NetworkAnalysisResponse, NetworkPredictionRow, NetworkUploadResponse } from '@/types';
import { PageHeader, SeverityBadge } from '@/components/CyberBadges';

const COLORS = ['#00FF9D', '#EF4444', '#F59E0B', '#3B82F6', '#7C3AED', '#06B6D4', '#EC4899'];

export const NetworkIntrusionPage: React.FC = () => {
  const [uploadInfo, setUploadInfo] = useState<NetworkUploadResponse | null>(null);
  const [analysis, setAnalysis] = useState<NetworkAnalysisResponse | null>(null);
  const [datasetProfile, setDatasetProfile] = useState<'CICIDS2017' | 'UNSW-NB15'>('CICIDS2017');
  const [modelChoice, setModelChoice] = useState<'xgboost' | 'random_forest'>('xgboost');
  const [uploading, setUploading] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [selectedRow, setSelectedRow] = useState<NetworkPredictionRow | null>(null);

  const handleFileUpload = async (file: File) => {
    setError('');
    setAnalysis(null);
    setUploading(true);
    try {
      const res = await networkApi.uploadCsv(file);
      setUploadInfo(res);
      setDatasetProfile(res.dataset_profile_guess);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'CSV upload failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleDownloadSample = async (profile: 'cicids2017' | 'unsw_nb15') => {
    const blob = await networkApi.downloadSample(profile);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sample_${profile}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleAnalyzeSampleDirect = async (profile: 'cicids2017' | 'unsw_nb15') => {
    setError('');
    setUploading(true);
    try {
      const blob = await networkApi.downloadSample(profile);
      const file = new File([blob], `sample_${profile}.csv`, { type: 'text/csv' });
      await handleFileUpload(file);
    } catch {
      setError('Failed to load sample CSV.');
      setUploading(false);
    }
  };

  const handleRunAnalysis = async () => {
    if (!uploadInfo) return;
    setError('');
    setAnalyzing(true);
    try {
      const res = await networkApi.analyze({
        upload_id: uploadInfo.upload_id,
        model_choice: modelChoice,
        dataset_profile: datasetProfile,
        create_alerts: true,
      });
      setAnalysis(res);
      setSelectedRow(res.results.find((r) => !['Benign', 'Normal'].includes(r.attack_category)) || res.results[0] || null);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const filteredResults = useMemo(() => {
    if (!analysis) return [];
    return analysis.results.filter((r) => {
      if (categoryFilter && r.attack_category !== categoryFilter) return false;
      if (severityFilter && r.risk_severity !== severityFilter) return false;
      return true;
    });
  }, [analysis, categoryFilter, severityFilter]);

  const handleDownloadReport = () => {
    if (!analysis) return;
    const headers = ['row_index', 'src_ip', 'dst_ip', 'dst_port', 'protocol', 'predicted_label', 'attack_category', 'confidence_score', 'risk_severity'];
    const lines = [
      headers.join(','),
      ...filteredResults.map((r) =>
        [
          r.row_index,
          r.src_ip,
          r.dst_ip,
          r.dst_port,
          r.protocol,
          `"${r.predicted_label}"`,
          `"${r.attack_category}"`,
          r.confidence_score ?? '',
          r.risk_severity,
        ].join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybershield_nid_report_${analysis.batch_id}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const categoryChartData = useMemo(() => {
    if (!analysis) return [];
    return Object.entries(analysis.category_breakdown).map(([category, count]) => ({ category, count }));
  }, [analysis]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Network Intrusion Detection"
        subtitle="Upload CICIDS2017 or UNSW-NB15 network flow CSVs, validate schemas, and classify threats using Random Forest or XGBoost with SHAP feature attribution."
        badge="ML Classification"
        actions={
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => handleDownloadSample('cicids2017')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:border-emerald-400/50 dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-200"
            >
              <Download className="h-3.5 w-3.5" /> CICIDS2017 Sample CSV
            </button>
            <button
              type="button"
              onClick={() => handleDownloadSample('unsw_nb15')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:border-emerald-400/50 dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-200"
            >
              <Download className="h-3.5 w-3.5" /> UNSW-NB15 Sample CSV
            </button>
          </div>
        }
      />

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-400">
          <AlertCircle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {/* Upload & Configuration Card */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="soc-card p-6 lg:col-span-2">
          <label className="flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed border-slate-300 bg-slate-50/60 p-8 text-center transition hover:border-[#00FF9D]/60 dark:border-white/15 dark:bg-[#0B132B]/40">
            <input
              type="file"
              accept=".csv"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFileUpload(file);
              }}
            />
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-[#00FF9D]/30 bg-[#00FF9D]/10 text-[#00FF9D]">
              <Upload className="h-6 w-6" />
            </div>
            <p className="mt-3 font-display text-sm font-semibold text-slate-900 dark:text-white">
              {uploading ? 'Uploading & validating CSV schema...' : 'Click to upload network flow CSV'}
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Supports CICIDS2017 &amp; UNSW-NB15 feature schemas (max 25 MB)
            </p>
          </label>

          <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Quick-load built-in test dataset:</span>
            <button
              type="button"
              onClick={() => handleAnalyzeSampleDirect('cicids2017')}
              className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-medium text-cyan-400 hover:bg-cyan-500/20"
            >
              Load Sample CICIDS2017
            </button>
            <button
              type="button"
              onClick={() => handleAnalyzeSampleDirect('unsw_nb15')}
              className="rounded-lg border border-purple-500/30 bg-purple-500/10 px-2.5 py-1 font-medium text-purple-300 hover:bg-purple-500/20"
            >
              Load Sample UNSW-NB15
            </button>
          </div>
        </div>

        {/* Model Selection & Run */}
        <div className="soc-card flex flex-col justify-between p-6">
          <div className="space-y-4">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Detection Pipeline Config
            </h2>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-500 dark:text-slate-400">
                Dataset Schema Profile
              </label>
              <select
                value={datasetProfile}
                onChange={(e) => setDatasetProfile(e.target.value as any)}
                className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium outline-none dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
              >
                <option value="CICIDS2017">CICIDS2017 (Benign, DoS, DDoS, PortScan, Brute Force, Botnet, Web Attack)</option>
                <option value="UNSW-NB15">UNSW-NB15 (Normal, Generic, Exploits, Fuzzers, DoS, Reconnaissance, Backdoor)</option>
              </select>
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-500 dark:text-slate-400">
                Primary ML Classifier
              </label>
              <select
                value={modelChoice}
                onChange={(e) => setModelChoice(e.target.value as any)}
                className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium outline-none dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
              >
                <option value="xgboost">XGBoost Classifier</option>
                <option value="random_forest">Random Forest Classifier</option>
              </select>
            </div>
          </div>

          <button
            type="button"
            disabled={!uploadInfo || analyzing}
            onClick={handleRunAnalysis}
            className="mt-5 flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#00FF9D] to-emerald-400 py-3 text-xs font-bold text-[#040711] shadow-neon-green transition hover:brightness-110 disabled:opacity-50"
          >
            <Play className="h-4 w-4" />
            {analyzing ? 'Running ML + SHAP Inference...' : 'Start Threat Analysis'}
          </button>
        </div>
      </div>

      {/* Dataset Preview & Column Validation */}
      {uploadInfo && (
        <div className="soc-card p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <FileSpreadsheet className="h-5 w-5 text-[#00FF9D]" />
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                  Dataset Preview: {uploadInfo.filename}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {uploadInfo.row_count} rows · {uploadInfo.columns.length} columns · Detected schema: {uploadInfo.dataset_profile_guess}
                </p>
              </div>
            </div>
            {uploadInfo.missing_required_columns.length === 0 ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/15 px-3 py-1 text-xs font-medium text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" /> Schema Validated
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/15 px-3 py-1 text-xs font-medium text-amber-400">
                <AlertCircle className="h-3.5 w-3.5" /> {uploadInfo.missing_required_columns.length} missing cols (imputed during preprocessing)
              </span>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-[11px]">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-white/10 dark:text-slate-400">
                  {uploadInfo.columns.slice(0, 8).map((col) => (
                    <th key={col} className="whitespace-nowrap px-3 py-2 font-medium">
                      {col}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-white/5">
                {uploadInfo.preview_rows.slice(0, 5).map((row, idx) => (
                  <tr key={idx}>
                    {uploadInfo.columns.slice(0, 8).map((col) => (
                      <td key={col} className="whitespace-nowrap px-3 py-2 text-slate-700 dark:text-slate-300">
                        {String(row[col] ?? '')}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Analysis Results */}
      {analysis && (
        <div className="space-y-6">
          {/* Summary Strip */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Model Executed</p>
              <p className="mt-1 font-display text-lg font-bold text-slate-900 dark:text-white">{analysis.model_used}</p>
            </div>
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Total Flows Analyzed</p>
              <p className="mt-1 font-display text-lg font-bold text-blue-400">{analysis.total_records}</p>
            </div>
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Threats Detected</p>
              <p className="mt-1 font-display text-lg font-bold text-rose-400">{analysis.threats_detected}</p>
            </div>
            <div className="soc-card p-4">
              <p className="text-xs text-slate-400">Alerts Generated</p>
              <p className="mt-1 font-display text-lg font-bold text-[#00FF9D]">{analysis.alerts_created}</p>
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            {/* Category Breakdown Chart */}
            <div className="soc-card p-5">
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Detected Category Distribution
              </h3>
              <p className="mb-3 text-xs text-slate-400">
                Supported {analysis.dataset_profile} classes only
              </p>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={categoryChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="category" stroke="#94A3B8" fontSize={10} />
                    <YAxis stroke="#94A3B8" fontSize={10} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B132B',
                        borderColor: 'rgba(255,255,255,0.12)',
                        borderRadius: '10px',
                        color: '#F8FAFC',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {categoryChartData.map((_, idx) => (
                        <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Selected Row SHAP + Defensive Actions */}
            <div className="soc-card p-5 lg:col-span-2">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                    Flow Explainability (SHAP) &amp; Mitigation Playbook
                  </h3>
                  <p className="text-xs text-slate-400">
                    Click any prediction row below to inspect top contributing features
                  </p>
                </div>
                {selectedRow && <SeverityBadge severity={selectedRow.risk_severity} />}
              </div>

              {selectedRow && (
                <div className="mt-4 grid gap-4 md:grid-cols-2">
                  <div className="rounded-xl border border-white/10 bg-slate-950/30 p-3.5">
                    <p className="text-xs font-semibold text-slate-300">Top SHAP Contributing Features</p>
                    <div className="mt-2.5 space-y-2">
                      {selectedRow.top_contributing_features.map((f) => (
                        <div key={f.feature} className="flex items-center justify-between text-xs">
                          <span className="truncate font-mono text-slate-300">{f.feature}</span>
                          <span
                            className={`font-mono font-semibold ${
                              f.shap_impact >= 0 ? 'text-rose-400' : 'text-[#00FF9D]'
                            }`}
                          >
                            {f.shap_impact >= 0 ? `+${f.shap_impact}` : f.shap_impact}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#00FF9D]/20 bg-[#00FF9D]/5 p-3.5">
                    <p className="flex items-center gap-1.5 text-xs font-semibold text-[#00FF9D]">
                      <Shield className="h-3.5 w-3.5" /> Recommended Defensive Actions
                    </p>
                    <ul className="mt-2 space-y-1.5 text-xs text-slate-300">
                      {selectedRow.recommended_actions.map((act, i) => (
                        <li key={i} className="leading-relaxed">
                          • {act}
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Filter & Results Table */}
          <div className="soc-card overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 p-4 dark:border-white/10">
              <div className="flex flex-wrap items-center gap-2.5">
                <Filter className="h-4 w-4 text-slate-400" />
                <select
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
                >
                  <option value="">All Categories</option>
                  {analysis.supported_categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
                >
                  <option value="">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
              </div>
              <button
                type="button"
                onClick={handleDownloadReport}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#00FF9D]/40 bg-[#00FF9D]/15 px-3 py-1.5 text-xs font-semibold text-[#00FF9D] hover:bg-[#00FF9D]/25"
              >
                <Download className="h-3.5 w-3.5" /> Download Report ({filteredResults.length} rows)
              </button>
            </div>

            <div className="max-h-[420px] overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-slate-100 dark:bg-[#0B132B]">
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-white/10 dark:text-slate-400">
                    <th className="px-4 py-2.5">#</th>
                    <th className="px-4 py-2.5">Source → Dest</th>
                    <th className="px-4 py-2.5">Prediction</th>
                    <th className="px-4 py-2.5">Category</th>
                    <th className="px-4 py-2.5">Confidence</th>
                    <th className="px-4 py-2.5">Severity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-white/5">
                  {filteredResults.map((row) => (
                    <tr
                      key={row.row_index}
                      onClick={() => setSelectedRow(row)}
                      className={`cursor-pointer transition hover:bg-slate-100/60 dark:hover:bg-white/[0.04] ${
                        selectedRow?.row_index === row.row_index ? 'bg-[#00FF9D]/5' : ''
                      }`}
                    >
                      <td className="px-4 py-2.5 font-mono text-slate-400">{row.row_index + 1}</td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                        {row.src_ip} → {row.dst_ip}:{row.dst_port} ({row.protocol})
                      </td>
                      <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-white">
                        {row.predicted_label}
                      </td>
                      <td className="px-4 py-2.5">{row.attack_category}</td>
                      <td className="px-4 py-2.5 font-mono">
                        {row.confidence_score != null ? `${(row.confidence_score * 100).toFixed(1)}%` : '—'}
                      </td>
                      <td className="px-4 py-2.5">
                        <SeverityBadge severity={row.risk_severity} />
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
