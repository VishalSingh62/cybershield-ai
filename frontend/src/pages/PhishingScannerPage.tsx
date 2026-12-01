import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  Link2,
  Lock,
  Search,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { phishingApi } from '@/services/api';
import type { PhishingScanResponse } from '@/types';
import { PageHeader, SeverityBadge } from '@/components/CyberBadges';

const PRESET_URLS = [
  { label: 'Legitimate Docs', url: 'https://docs.python.org/3/library/urllib.parse.html' },
  { label: 'Credential Lure', url: 'http://paypal-verify.security-update-portal.tk/auth/login?session=481920&redirect=//verify' },
  { label: 'Raw IP Phish', url: 'http://198.51.100.42:8080/microsoft/verify_account.php?id=9912' },
];

export const PhishingScannerPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [urlInput, setUrlInput] = useState(searchParams.get('url') || '');
  const [modelChoice, setModelChoice] = useState<'xgboost' | 'random_forest' | 'logistic_regression'>('xgboost');
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<PhishingScanResponse | null>(null);
  const [error, setError] = useState('');

  const runScan = async (targetUrl: string) => {
    if (!targetUrl.trim()) return;
    setError('');
    setScanning(true);
    try {
      const data = await phishingApi.scanUrl(targetUrl.trim(), modelChoice);
      setResult(data);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to scan URL.');
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => {
    const qUrl = searchParams.get('url');
    if (qUrl) {
      setUrlInput(qUrl);
      runScan(qUrl);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runScan(urlInput);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Phishing URL Scanner"
        subtitle="Static lexical & structural ML inspection powered by XGBoost, Random Forest, and Logistic Regression. URLs are never visited or executed."
        badge="Zero-Execution Static Scanner"
      />

      {/* Safety Notice */}
      <div className="flex items-start gap-3 rounded-2xl border border-cyan-500/30 bg-cyan-500/10 p-4 text-xs text-cyan-200">
        <Lock className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
        <div>
          <p className="font-semibold text-cyan-300">Sandboxed Static Analysis Guarantee</p>
          <p className="mt-0.5 text-slate-300">
            CyberShield AI never fetches, resolves, or visits submitted URLs. Inspection runs purely on static
            URL structure, entropy, character distribution, and token features.
          </p>
        </div>
      </div>

      {/* Scanner Input Card */}
      <form onSubmit={handleSubmit} className="soc-card p-6">
        <div className="flex flex-col gap-3 lg:flex-row">
          <div className="relative flex-1">
            <Link2 className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              required
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste URL to inspect statically (e.g., https://example.com/auth/login)..."
              className="w-full rounded-xl border border-slate-200 bg-slate-50 py-3 pl-11 pr-4 font-mono text-sm text-slate-900 outline-none focus:border-[#00FF9D]/60 focus:ring-2 focus:ring-[#00FF9D]/20 dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
            />
          </div>
          <select
            value={modelChoice}
            onChange={(e) => setModelChoice(e.target.value as any)}
            className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs font-medium outline-none dark:border-white/10 dark:bg-[#0B132B] dark:text-white"
          >
            <option value="xgboost">XGBoost Classifier</option>
            <option value="random_forest">Random Forest Classifier</option>
            <option value="logistic_regression">Logistic Regression</option>
          </select>
          <button
            type="submit"
            disabled={scanning}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#00FF9D] to-emerald-400 px-6 py-3 text-xs font-bold text-[#040711] shadow-neon-green transition hover:brightness-110 disabled:opacity-60"
          >
            <Search className={`h-4 w-4 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? 'Analyzing...' : 'Scan URL'}
          </button>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
          <span className="flex items-center gap-1 text-slate-400">
            <Sparkles className="h-3.5 w-3.5 text-purple-400" /> Test Presets:
          </span>
          {PRESET_URLS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => {
                setUrlInput(preset.url);
                runScan(preset.url);
              }}
              className="rounded-lg border border-white/10 bg-slate-900/40 px-2.5 py-1 text-[11px] text-slate-300 hover:border-[#00FF9D]/40 hover:text-[#00FF9D]"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </form>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-400">
          {error}
        </div>
      )}

      {result && (
        <div className="space-y-6">
          {/* Mandatory Uncertainty Warning */}
          <div className="flex items-start gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs text-amber-200">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div>
              <p className="font-semibold text-amber-300">Uncertainty &amp; Scope Warning</p>
              <p className="mt-0.5 leading-relaxed text-amber-100/90">{result.uncertainty_notice}</p>
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            {/* Risk Score & Verdict Card */}
            <div className="soc-card flex flex-col justify-between p-6">
              <div>
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs uppercase tracking-wider text-slate-400">
                    Classification Result
                  </span>
                  <SeverityBadge severity={result.risk_level} />
                </div>

                <div className="mt-5 flex items-center gap-3">
                  {result.predicted_label === 'Suspicious' ? (
                    <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-rose-500/40 bg-rose-500/15 text-rose-400 shadow-neon-red">
                      <ShieldAlert className="h-7 w-7" />
                    </div>
                  ) : (
                    <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-[#00FF9D]/40 bg-[#00FF9D]/15 text-[#00FF9D] shadow-neon-green">
                      <CheckCircle2 className="h-7 w-7" />
                    </div>
                  )}
                  <div>
                    <h2
                      className={`font-display text-2xl font-bold ${
                        result.predicted_label === 'Suspicious' ? 'text-rose-400' : 'text-[#00FF9D]'
                      }`}
                    >
                      {result.predicted_label}
                    </h2>
                    <p className="text-xs text-slate-400">
                      Confidence: {(result.confidence_score * 100).toFixed(1)}% · Model: {result.model_used}
                    </p>
                  </div>
                </div>

                {/* Risk Score Bar */}
                <div className="mt-6">
                  <div className="flex justify-between text-xs">
                    <span className="text-slate-400">Phishing Risk Score</span>
                    <span className="font-mono font-bold text-white">{result.risk_score} / 100</span>
                  </div>
                  <div className="mt-2 h-3 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${
                        result.risk_score >= 60
                          ? 'bg-gradient-to-r from-amber-500 to-rose-500'
                          : 'bg-gradient-to-r from-[#00FF9D] to-cyan-400'
                      }`}
                      style={{ width: `${Math.max(result.risk_score, 4)}%` }}
                    />
                  </div>
                </div>
              </div>

              <div className="mt-6 rounded-xl border border-white/10 bg-slate-950/40 p-3.5 text-xs">
                <p className="font-semibold text-slate-300">Extracted Hostname</p>
                <p className="mt-1 truncate font-mono text-[#00FF9D]">{result.domain}</p>
              </div>
            </div>

            {/* Feature Contributions Chart */}
            <div className="soc-card p-6 lg:col-span-2">
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                Feature-Based Explanation (SHAP / Coefficient Impact)
              </h3>
              <p className="mb-4 text-xs text-slate-400">
                Top lexical features driving the {result.model_used} prediction
              </p>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={result.feature_contributions} layout="vertical" margin={{ left: 30 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis type="number" stroke="#64748B" fontSize={11} />
                    <YAxis type="category" dataKey="feature" stroke="#94A3B8" fontSize={11} width={145} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0B132B',
                        borderColor: 'rgba(255,255,255,0.12)',
                        borderRadius: '10px',
                        color: '#F8FAFC',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="shap_impact" radius={[0, 6, 6, 0]}>
                      {result.feature_contributions.map((entry, idx) => (
                        <Cell
                          key={idx}
                          fill={entry.shap_impact >= 0 ? '#EF4444' : '#00FF9D'}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Extracted Features & Recommendations */}
          <div className="grid gap-6 lg:grid-cols-2">
            <div className="soc-card p-5">
              <h3 className="mb-3 font-display text-sm font-semibold text-slate-900 dark:text-white">
                Extracted Lexical &amp; Structural Indicators
              </h3>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
                {Object.entries(result.extracted_features).slice(0, 18).map(([key, val]) => (
                  <div
                    key={key}
                    className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-2.5 dark:border-white/10 dark:bg-[#0B132B]/50"
                  >
                    <p className="truncate font-mono text-[10px] text-slate-400">{key}</p>
                    <p className="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-white">{val}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="soc-card p-5">
              <h3 className="mb-3 flex items-center gap-2 font-display text-sm font-semibold text-slate-900 dark:text-white">
                <AlertTriangle className="h-4 w-4 text-amber-400" /> Security Recommendations
              </h3>
              <ul className="space-y-2.5 text-xs text-slate-600 dark:text-slate-300">
                {result.recommendations.map((rec, i) => (
                  <li
                    key={i}
                    className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/10 dark:bg-[#0B132B]/50"
                  >
                    {rec}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
