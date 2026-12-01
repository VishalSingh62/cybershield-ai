import React, { useEffect, useState } from 'react';
import { CheckCircle2, Key, Moon, Shield, Sun } from 'lucide-react';
import { analyticsApi, dashboardApi } from '@/services/api';
import { useAuth } from '@/hooks/useAuth';
import { useTheme } from '@/hooks/useTheme';
import { PageHeader } from '@/components/CyberBadges';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [health, setHealth] = useState<any>(null);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);

  useEffect(() => {
    dashboardApi.getHealth().then(setHealth).catch(() => {});
    analyticsApi.getAuditLogs().then(setAuditLogs).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Platform Settings & Audit Logs"
        subtitle="Manage analyst profile, appearance preferences, ML engine status, and security audit trail."
        badge={user?.role || 'Security Analyst'}
      />

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="soc-card p-6">
          <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-slate-900 dark:text-white">
            <Shield className="h-4 w-4 text-[#00FF9D]" /> Active Operator Profile
          </h2>
          <div className="mt-4 space-y-3 text-xs">
            <div className="rounded-xl border border-white/10 bg-[#0B132B]/50 p-3">
              <p className="text-slate-400">Full Name</p>
              <p className="mt-0.5 font-semibold text-white">{user?.full_name}</p>
            </div>
            <div className="rounded-xl border border-white/10 bg-[#0B132B]/50 p-3">
              <p className="text-slate-400">Username / Email</p>
              <p className="mt-0.5 font-mono text-white">
                {user?.username} · {user?.email}
              </p>
            </div>
            <div className="rounded-xl border border-white/10 bg-[#0B132B]/50 p-3">
              <p className="text-slate-400">RBAC Role</p>
              <p className="mt-0.5 font-semibold text-[#00FF9D]">{user?.role}</p>
            </div>
          </div>
        </div>

        <div className="soc-card p-6">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
            Interface &amp; ML Engine Diagnostics
          </h2>
          <div className="mt-4 space-y-4 text-xs">
            <div className="flex items-center justify-between rounded-xl border border-white/10 bg-[#0B132B]/50 p-3.5">
              <div>
                <p className="font-semibold text-white">Dashboard Theme</p>
                <p className="text-slate-400">Current: {theme === 'dark' ? 'SOC Dark Navy' : 'Light Mode'}</p>
              </div>
              <button
                type="button"
                onClick={toggleTheme}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#00FF9D]/40 bg-[#00FF9D]/10 px-3 py-1.5 font-semibold text-[#00FF9D]"
              >
                {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                Toggle
              </button>
            </div>

            <div className="rounded-xl border border-white/10 bg-[#0B132B]/50 p-3.5">
              <p className="mb-2 font-semibold text-white">Loaded ML Inference Bundles</p>
              <div className="grid grid-cols-2 gap-2">
                {health?.models_ready &&
                  Object.entries(health.models_ready).map(([k, ready]) => (
                    <div key={k} className="flex items-center gap-1.5 font-mono text-[11px]">
                      <CheckCircle2 className={`h-3.5 w-3.5 ${ready ? 'text-[#00FF9D]' : 'text-rose-400'}`} />
                      <span className="truncate text-slate-300">{k}</span>
                    </div>
                  ))}
              </div>
            </div>
          </div>
        </div>

        <div className="soc-card p-6">
          <h2 className="flex items-center gap-2 font-display text-sm font-semibold text-slate-900 dark:text-white">
            <Key className="h-4 w-4 text-purple-400" /> External Threat Feed Keys
          </h2>
          <p className="mt-2 text-xs leading-relaxed text-slate-400">
            External Threat Intelligence integrations (AbuseIPDB, AlienVault OTX, VirusTotal) are optional and
            configured strictly via backend environment variables in <code className="text-[#00FF9D]">.env</code> so
            secrets are never exposed in browser storage.
          </p>
          <div className="mt-4 rounded-xl border border-white/10 bg-slate-950/60 p-3 font-mono text-[11px] text-slate-300">
            ABUSEIPDB_API_KEY=...
            <br />
            OTX_API_KEY=...
            <br />
            VIRUSTOTAL_API_KEY=...
          </div>
        </div>
      </div>

      {/* Audit Logs */}
      <div className="soc-card p-5">
        <h3 className="mb-3 font-display text-sm font-semibold text-slate-900 dark:text-white">
          Recent Security Audit Trail
        </h3>
        <div className="max-h-72 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-white/10 dark:text-slate-400">
                <th className="pb-2">Timestamp</th>
                <th className="pb-2">Action</th>
                <th className="pb-2">Resource</th>
                <th className="pb-2">Status</th>
                <th className="pb-2">IP Address</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-white/5">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="py-2 font-mono text-[11px] text-slate-400">
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                  <td className="py-2 font-mono font-semibold text-slate-900 dark:text-white">{log.action}</td>
                  <td className="py-2 text-slate-400">
                    {log.resource_type} {log.resource_id ? `#${log.resource_id}` : ''}
                  </td>
                  <td className="py-2">
                    <span
                      className={`font-mono text-[11px] ${
                        log.status === 'success' ? 'text-[#00FF9D]' : 'text-rose-400'
                      }`}
                    >
                      {log.status}
                    </span>
                  </td>
                  <td className="py-2 font-mono text-[11px] text-slate-400">{log.ip_address || '127.0.0.1'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
