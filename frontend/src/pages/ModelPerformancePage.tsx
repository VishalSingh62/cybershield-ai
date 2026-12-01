import React, { useEffect, useState } from 'react';
import { Clock, Cpu, Database, Sparkles } from 'lucide-react';
import {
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
import type { ModelMetric } from '@/types';
import { PageHeader } from '@/components/CyberBadges';

export const ModelPerformancePage: React.FC = () => {
  const [models, setModels] = useState<ModelMetric[]>([]);
  const [selectedKey, setSelectedKey] = useState<string>('');
  const [sourceLabel, setSourceLabel] = useState<string>('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    analyticsApi
      .getModelMetrics()
      .then((res) => {
        setModels(res.models || []);
        setSourceLabel(res.source || '');
        if (res.models?.length) {
          setSelectedKey(res.models[0].model_key);
        }
      })
      .finally(() => setLoading(false));
  }, []);

  const selectedModel = models.find((m) => m.model_key === selectedKey) || models[0] || null;

  const comparisonData = models.map((m) => ({
    name: m.model_name.replace(' (', '\n('),
    Accuracy: Number(((m.accuracy || 0) * 100).toFixed(2)),
    Precision: Number(((m.precision_score || 0) * 100).toFixed(2)),
    Recall: Number(((m.recall_score || 0) * 100).toFixed(2)),
    F1: Number(((m.f1_score || 0) * 100).toFixed(2)),
  }));

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading evaluated ML metrics...</div>;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="ML Model Performance & SHAP Explainability"
        subtitle="Real holdout evaluation metrics, confusion matrices, ROC-AUC, training times, and SHAP feature attributions computed during model training."
        badge={sourceLabel || 'Evaluated Metrics'}
      />

      {/* Model Selector Cards */}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {models.map((m) => {
          const active = m.model_key === selectedModel?.model_key;
          return (
            <button
              key={m.model_key}
              type="button"
              onClick={() => setSelectedKey(m.model_key)}
              className={`soc-card p-4 text-left transition ${
                active ? 'border-[#00FF9D]/60 shadow-neon-green' : 'hover:border-white/25'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="rounded-md bg-purple-500/15 px-2 py-0.5 font-mono text-[10px] text-purple-300">
                  {m.task_type}
                </span>
                <Cpu className={`h-4 w-4 ${active ? 'text-[#00FF9D]' : 'text-slate-400'}`} />
              </div>
              <p className="mt-2 font-display text-sm font-bold text-slate-900 dark:text-white">
                {m.model_name}
              </p>
              <div className="mt-3 grid grid-cols-3 gap-2 font-mono text-[11px]">
                <div>
                  <span className="text-slate-400">Acc</span>
                  <p className="font-semibold text-[#00FF9D]">
                    {m.accuracy != null ? `${(m.accuracy * 100).toFixed(2)}%` : '—'}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">F1</span>
                  <p className="font-semibold text-white">
                    {m.f1_score != null ? `${(m.f1_score * 100).toFixed(2)}%` : '—'}
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">AUC</span>
                  <p className="font-semibold text-cyan-400">
                    {m.roc_auc != null ? m.roc_auc.toFixed(3) : '—'}
                  </p>
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Model Comparison Chart */}
      <div className="soc-card p-5">
        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
          Cross-Model Evaluation Comparison (%)
        </h2>
        <p className="mb-4 text-xs text-slate-400">
          Holdout test-set Accuracy, Precision, Recall, and Weighted F1-Score across all trained models
        </p>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={comparisonData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
              <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} />
              <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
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
              <Bar dataKey="Accuracy" fill="#00FF9D" radius={[4, 4, 0, 0]} />
              <Bar dataKey="Precision" fill="#3B82F6" radius={[4, 4, 0, 0]} />
              <Bar dataKey="Recall" fill="#7C3AED" radius={[4, 4, 0, 0]} />
              <Bar dataKey="F1" fill="#06B6D4" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Selected Model Detailed Diagnostics */}
      {selectedModel && (
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Metrics + Confusion Matrix */}
          <div className="soc-card space-y-5 p-6">
            <div>
              <h3 className="font-display text-base font-bold text-slate-900 dark:text-white">
                {selectedModel.model_name} — Detailed Evaluation
              </h3>
              <div className="mt-2 flex flex-wrap gap-4 text-xs text-slate-400">
                <span className="flex items-center gap-1">
                  <Database className="h-3.5 w-3.5 text-cyan-400" />
                  Dataset: {selectedModel.dataset_name} ({selectedModel.dataset_rows.toLocaleString()} rows)
                </span>
                <span className="flex items-center gap-1">
                  <Clock className="h-3.5 w-3.5 text-purple-400" />
                  Train Time: {selectedModel.training_time_sec}s
                </span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              {[
                ['Accuracy', selectedModel.accuracy != null ? `${(selectedModel.accuracy * 100).toFixed(2)}%` : '—'],
                ['Precision', selectedModel.precision_score != null ? `${(selectedModel.precision_score * 100).toFixed(2)}%` : '—'],
                ['Recall', selectedModel.recall_score != null ? `${(selectedModel.recall_score * 100).toFixed(2)}%` : '—'],
                ['F1-Score', selectedModel.f1_score != null ? `${(selectedModel.f1_score * 100).toFixed(2)}%` : '—'],
                ['ROC-AUC', selectedModel.roc_auc != null ? selectedModel.roc_auc.toFixed(4) : '—'],
                ['False Positive Rate', selectedModel.false_positive_rate != null ? `${(selectedModel.false_positive_rate * 100).toFixed(2)}%` : '—'],
              ].map(([label, val]) => (
                <div key={label} className="rounded-xl border border-white/10 bg-[#0B132B]/50 p-3">
                  <p className="text-[11px] text-slate-400">{label}</p>
                  <p className="mt-1 font-mono text-base font-bold text-white">{val}</p>
                </div>
              ))}
            </div>

            {/* Confusion Matrix */}
            {selectedModel.confusion_matrix && (
              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Confusion Matrix (Actual Rows × Predicted Columns)
                </h4>
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-center font-mono text-[11px]">
                    <thead>
                      <tr>
                        <th className="p-2 text-left text-slate-400">Actual \ Pred</th>
                        {selectedModel.confusion_matrix.labels.map((lbl) => (
                          <th key={lbl} className="p-2 text-slate-300">
                            {lbl}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {selectedModel.confusion_matrix.matrix.map((row, rIdx) => {
                        const rowMax = Math.max(...row, 1);
                        return (
                          <tr key={rIdx} className="border-t border-white/5">
                            <td className="p-2 text-left font-semibold text-slate-300">
                              {selectedModel.confusion_matrix!.labels[rIdx]}
                            </td>
                            {row.map((cell, cIdx) => {
                              const isDiag = rIdx === cIdx;
                              const intensity = Math.min(0.85, Math.max(0.08, cell / rowMax));
                              return (
                                <td
                                  key={cIdx}
                                  className="rounded border border-white/5 p-2 font-semibold"
                                  style={{
                                    backgroundColor: isDiag
                                      ? `rgba(0, 255, 157, ${intensity * 0.45})`
                                      : cell > 0
                                      ? `rgba(239, 68, 68, ${intensity * 0.4})`
                                      : 'transparent',
                                    color: isDiag ? '#00FF9D' : cell > 0 ? '#FCA5A5' : '#64748B',
                                  }}
                                >
                                  {cell}
                                </td>
                              );
                            })}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>

          {/* SHAP Global Feature Importance */}
          <div className="soc-card p-6">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h3 className="flex items-center gap-2 font-display text-base font-bold text-slate-900 dark:text-white">
                  <Sparkles className="h-4 w-4 text-[#00FF9D]" />
                  {selectedModel.task_type === 'anomaly_detection'
                    ? 'Mean Anomaly Feature Deviation'
                    : 'SHAP Global Feature Importance'}
                </h3>
                <p className="text-xs text-slate-400">
                  Normalized contribution (%) across holdout evaluation samples
                </p>
              </div>
            </div>
            <div className="h-96">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={(selectedModel.shap_importance || []).slice(0, 12)}
                  layout="vertical"
                  margin={{ left: 30 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis type="number" stroke="#64748B" fontSize={11} unit="%" />
                  <YAxis type="category" dataKey="feature" stroke="#94A3B8" fontSize={10} width={155} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B132B',
                      borderColor: 'rgba(255,255,255,0.12)',
                      borderRadius: '10px',
                      color: '#F8FAFC',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="normalized_pct" name="Contribution (%)" radius={[0, 6, 6, 0]}>
                    {(selectedModel.shap_importance || []).slice(0, 12).map((_, idx) => (
                      <Cell key={idx} fill={idx < 3 ? '#00FF9D' : idx < 6 ? '#3B82F6' : '#7C3AED'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
