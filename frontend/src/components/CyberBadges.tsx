import React from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, CheckCircle2, Clock, Database, ShieldAlert, Upload, UserCheck } from 'lucide-react';
import type { AlertStatus, Severity } from '@/types';

export const SeverityBadge: React.FC<{ severity: Severity | string }> = ({ severity }) => {
  const styles: Record<string, string> = {
    Critical: 'cyber-badge-critical',
    High: 'cyber-badge-high',
    Medium: 'cyber-badge-medium',
    Low: 'cyber-badge-low',
  };
  return (
    <span className={styles[severity] || 'cyber-badge-medium'}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {severity}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: AlertStatus | string }> = ({ status }) => {
  if (status === 'Resolved') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-medium text-emerald-400">
        <CheckCircle2 className="h-3 w-3" /> Resolved
      </span>
    );
  }
  if (status === 'Investigating') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-purple-500/35 bg-purple-500/15 px-2.5 py-0.5 text-xs font-medium text-purple-300">
        <Clock className="h-3 w-3" /> Investigating
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/35 bg-rose-500/15 px-2.5 py-0.5 text-xs font-medium text-rose-400">
      <AlertTriangle className="h-3 w-3" /> New
    </span>
  );
};

export const SourceTag: React.FC<{ source: string }> = ({ source }) => {
  const map: Record<string, { label: string; icon: React.ReactNode; cls: string }> = {
    uploaded_csv: {
      label: 'Uploaded CSV',
      icon: <Upload className="h-3 w-3" />,
      cls: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-400',
    },
    dataset_replay: {
      label: 'Dataset Replay',
      icon: <Database className="h-3 w-3" />,
      cls: 'border-purple-500/30 bg-purple-500/10 text-purple-300',
    },
    user_input: {
      label: 'Analyst Input',
      icon: <UserCheck className="h-3 w-3" />,
      cls: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400',
    },
  };
  const cfg = map[source] || {
    label: source,
    icon: <ShieldAlert className="h-3 w-3" />,
    cls: 'border-slate-500/30 bg-slate-500/10 text-slate-400',
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] ${cfg.cls}`}>
      {cfg.icon}
      {cfg.label}
    </span>
  );
};

export const StatCard: React.FC<{
  title: string;
  value: string | number;
  subtitle?: string;
  icon: React.ReactNode;
  accent?: 'neon' | 'red' | 'amber' | 'purple' | 'blue' | 'cyan';
  delay?: number;
}> = ({ title, value, subtitle, icon, accent = 'neon', delay = 0 }) => {
  const accentMap: Record<string, string> = {
    neon: 'from-[#00FF9D]/20 to-emerald-500/5 text-[#00FF9D] border-[#00FF9D]/25',
    red: 'from-rose-500/20 to-rose-500/5 text-rose-400 border-rose-500/25',
    amber: 'from-amber-500/20 to-amber-500/5 text-amber-400 border-amber-500/25',
    purple: 'from-purple-500/20 to-purple-500/5 text-purple-400 border-purple-500/25',
    blue: 'from-blue-500/20 to-blue-500/5 text-blue-400 border-blue-500/25',
    cyan: 'from-cyan-500/20 to-cyan-500/5 text-cyan-400 border-cyan-500/25',
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, delay }}
      className="soc-card-hover relative overflow-hidden p-5"
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
            {title}
          </p>
          <p className="mt-2 font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            {value}
          </p>
          {subtitle && (
            <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{subtitle}</p>
          )}
        </div>
        <div
          className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border bg-gradient-to-br ${accentMap[accent]}`}
        >
          {icon}
        </div>
      </div>
    </motion.div>
  );
};

export const PageHeader: React.FC<{
  title: string;
  subtitle: string;
  badge?: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, badge, actions }) => (
  <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
    <div>
      <div className="flex items-center gap-3">
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white sm:text-3xl">
          {title}
        </h1>
        {badge && (
          <span className="rounded-full border border-[#00FF9D]/30 bg-[#00FF9D]/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-emerald-700 dark:text-[#00FF9D]">
            {badge}
          </span>
        )}
      </div>
      <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{subtitle}</p>
    </div>
    {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
  </div>
);
