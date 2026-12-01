import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { ArrowRight, KeyRound, Lock, Mail, Shield, Sparkles, User as UserIcon } from 'lucide-react';
import { useAuth } from '@/hooks/useAuth';

export const LoginPage: React.FC = () => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [usernameOrEmail, setUsernameOrEmail] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const { login, register } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(usernameOrEmail, password);
      } else {
        await register({ username, email, full_name: fullName, password });
      }
      navigate('/');
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Authentication failed. Check credentials and backend connectivity.');
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = (u: string, p: string) => {
    setMode('login');
    setUsernameOrEmail(u);
    setPassword(p);
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-[#040711] px-4 py-12 text-slate-100">
      <div className="pointer-events-none absolute inset-0 bg-cyber-grid bg-[size:40px_40px] opacity-30" />
      <div className="pointer-events-none absolute -top-32 right-0 h-96 w-96 rounded-full bg-purple-600/20 blur-[120px]" />
      <div className="pointer-events-none absolute -bottom-32 left-0 h-96 w-96 rounded-full bg-[#00FF9D]/15 blur-[120px]" />

      <motion.div
        initial={{ opacity: 0, y: 18 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4 }}
        className="relative z-10 grid w-full max-w-5xl overflow-hidden rounded-3xl border border-white/10 bg-[#070D1D]/85 shadow-2xl backdrop-blur-2xl lg:grid-cols-5"
      >
        {/* Left SOC Pitch Panel */}
        <div className="flex flex-col justify-between border-b border-white/10 bg-gradient-to-br from-[#0B132B] via-[#070D1D] to-[#040711] p-8 lg:col-span-2 lg:border-b-0 lg:border-r">
          <div>
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#00FF9D]/40 bg-[#00FF9D]/15 shadow-neon-green">
                <Shield className="h-6 w-6 text-[#00FF9D]" />
              </div>
              <div>
                <h1 className="font-display text-xl font-bold tracking-wide text-white">
                  CYBERSHIELD <span className="text-[#00FF9D]">AI</span>
                </h1>
                <p className="font-mono text-[10px] uppercase tracking-widest text-slate-400">
                  Enterprise SOC Platform
                </p>
              </div>
            </div>

            <h2 className="mt-8 font-display text-2xl font-bold leading-snug text-white">
              Autonomous Threat Detection &amp; Explainable ML Telemetry
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-400">
              Analyze CICIDS2017 &amp; UNSW-NB15 network flows, scan suspicious URLs statically, isolate
              behavioral anomalies, and triage alerts with SHAP-backed clarity.
            </p>
          </div>

          <div className="mt-8 space-y-3 rounded-2xl border border-white/10 bg-white/[0.03] p-4">
            <p className="flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-[#00FF9D]">
              <Sparkles className="h-3.5 w-3.5" /> Seeded Demo Accounts
            </p>
            <div className="grid gap-2">
              <button
                type="button"
                onClick={() => fillDemo('admin', 'CyberAdmin@2026')}
                className="flex items-center justify-between rounded-xl border border-white/10 bg-[#0B132B]/70 px-3 py-2 text-left text-xs transition hover:border-[#00FF9D]/40"
              >
                <div>
                  <p className="font-semibold text-white">SOC Admin</p>
                  <p className="font-mono text-[11px] text-slate-400">admin / CyberAdmin@2026</p>
                </div>
                <span className="rounded bg-purple-500/20 px-2 py-0.5 text-[10px] text-purple-300">Fill</span>
              </button>
              <button
                type="button"
                onClick={() => fillDemo('analyst', 'Analyst@2026')}
                className="flex items-center justify-between rounded-xl border border-white/10 bg-[#0B132B]/70 px-3 py-2 text-left text-xs transition hover:border-[#00FF9D]/40"
              >
                <div>
                  <p className="font-semibold text-white">Security Analyst</p>
                  <p className="font-mono text-[11px] text-slate-400">analyst / Analyst@2026</p>
                </div>
                <span className="rounded bg-cyan-500/20 px-2 py-0.5 text-[10px] text-cyan-300">Fill</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right Auth Form */}
        <div className="p-8 sm:p-10 lg:col-span-3">
          <div className="mb-8 flex gap-2 rounded-xl border border-white/10 bg-[#0B132B]/60 p-1">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError('');
              }}
              className={`flex-1 rounded-lg py-2 text-sm font-medium transition ${
                mode === 'login' ? 'bg-[#00FF9D] text-[#040711] shadow' : 'text-slate-400 hover:text-white'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
              }}
              className={`flex-1 rounded-lg py-2 text-sm font-medium transition ${
                mode === 'register' ? 'bg-[#00FF9D] text-[#040711] shadow' : 'text-slate-400 hover:text-white'
              }`}
            >
              Register Analyst
            </button>
          </div>

          {error && (
            <div className="mb-5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'login' ? (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">Username or Email</label>
                <div className="relative">
                  <UserIcon className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    type="text"
                    required
                    value={usernameOrEmail}
                    onChange={(e) => setUsernameOrEmail(e.target.value)}
                    placeholder="analyst or analyst@cybershield.ai"
                    className="w-full rounded-xl border border-white/10 bg-[#0B132B] py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 outline-none focus:border-[#00FF9D]/60"
                  />
                </div>
              </div>
            ) : (
              <>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-300">Username</label>
                    <div className="relative">
                      <UserIcon className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                      <input
                        type="text"
                        required
                        minLength={3}
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="soc_analyst_01"
                        className="w-full rounded-xl border border-white/10 bg-[#0B132B] py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 outline-none focus:border-[#00FF9D]/60"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-slate-300">Full Name</label>
                    <input
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Alex Rivera"
                      className="w-full rounded-xl border border-white/10 bg-[#0B132B] px-4 py-2.5 text-sm text-white placeholder-slate-500 outline-none focus:border-[#00FF9D]/60"
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-slate-300">Email Address</label>
                  <div className="relative">
                    <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="alex.rivera@soc.org"
                      className="w-full rounded-xl border border-white/10 bg-[#0B132B] py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 outline-none focus:border-[#00FF9D]/60"
                    />
                  </div>
                </div>
              </>
            )}

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Password</label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <input
                  type="password"
                  required
                  minLength={mode === 'register' ? 8 : 1}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl border border-white/10 bg-[#0B132B] py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 outline-none focus:border-[#00FF9D]/60"
                />
              </div>
              {mode === 'register' && (
                <p className="mt-1 text-[11px] text-slate-500">Minimum 8 characters required.</p>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="mt-4 flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#00FF9D] to-emerald-400 py-3 text-sm font-semibold text-[#040711] shadow-neon-green transition hover:brightness-110 disabled:opacity-60"
            >
              <KeyRound className="h-4 w-4" />
              {submitting
                ? 'Authenticating...'
                : mode === 'login'
                ? 'Access SOC Command Center'
                : 'Create Analyst Account'}
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>
        </div>
      </motion.div>
    </div>
  );
};
