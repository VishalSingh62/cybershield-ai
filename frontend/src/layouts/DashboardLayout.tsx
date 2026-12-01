import React, { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  BarChart3,
  Bell,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Globe,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Moon,
  Network,
  Radar,
  Search,
  Settings as SettingsIcon,
  Shield,
  Sun,
  User as UserIcon,
  X,
} from 'lucide-react';
import { alertsApi, dashboardApi } from '@/services/api';
import { useAuth } from '@/hooks/useAuth';
import { useTheme } from '@/hooks/useTheme';
import type { SecurityAlert } from '@/types';
import { SeverityBadge } from '@/components/CyberBadges';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/monitoring', label: 'Threat Monitoring', icon: Activity },
  { to: '/network-intrusion', label: 'Network Intrusion Detection', icon: Network },
  { to: '/phishing-scanner', label: 'Phishing URL Scanner', icon: Link2 },
  { to: '/anomaly-detection', label: 'Anomaly Detection', icon: Radar },
  { to: '/threat-intelligence', label: 'Threat Intelligence', icon: Globe },
  { to: '/analytics', label: 'Security Analytics', icon: BarChart3 },
  { to: '/history', label: 'Prediction History', icon: History },
  { to: '/models', label: 'Model Performance', icon: Cpu },
  { to: '/settings', label: 'Settings', icon: SettingsIcon },
];

export const DashboardLayout: React.FC = () => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [activeAlerts, setActiveAlerts] = useState<SecurityAlert[]>([]);
  const [systemHealthy, setSystemHealthy] = useState(true);

  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    const fetchHeaderState = async () => {
      try {
        const [health, alerts] = await Promise.all([
          dashboardApi.getHealth(),
          alertsApi.list({ status: 'New' }),
        ]);
        setSystemHealthy(health?.status === 'operational');
        setActiveAlerts(alerts.slice(0, 6));
      } catch {
        setSystemHealthy(false);
      }
    };
    fetchHeaderState();
    const timer = setInterval(fetchHeaderState, 25000);
    return () => clearInterval(timer);
  }, [location.pathname]);

  const handleGlobalSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;
    if (q.startsWith('http://') || q.startsWith('https://')) {
      navigate(`/phishing-scanner?url=${encodeURIComponent(q)}`);
    } else {
      navigate(`/monitoring?search=${encodeURIComponent(q)}`);
    }
    setSearchQuery('');
  };

  return (
    <div className="min-h-screen bg-slate-100 text-slate-900 dark:bg-[#040711] dark:bg-cyber-radial dark:text-slate-100">
      {/* Subtle grid overlay in dark mode */}
      <div className="pointer-events-none fixed inset-0 hidden bg-cyber-grid bg-[size:42px_42px] opacity-30 dark:block" />

      {/* Top Navigation */}
      <header className="sticky top-0 z-40 border-b border-slate-200/80 bg-white/85 backdrop-blur-xl dark:border-white/10 dark:bg-[#070D1D]/85">
        <div className="flex h-16 items-center justify-between gap-4 px-4 lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(!mobileOpen)}
              className="rounded-lg p-2 text-slate-600 hover:bg-slate-200/70 dark:text-slate-300 dark:hover:bg-white/10 lg:hidden"
              aria-label="Toggle Menu"
            >
              {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>

            <div
              onClick={() => navigate('/')}
              className="flex cursor-pointer items-center gap-2.5"
            >
              <div className="relative flex h-9 w-9 items-center justify-center rounded-xl border border-[#00FF9D]/40 bg-gradient-to-br from-[#00FF9D]/20 via-cyan-500/15 to-purple-600/25 shadow-neon-green">
                <Shield className="h-5 w-5 text-emerald-600 dark:text-[#00FF9D]" />
                <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-[#00FF9D] ring-2 ring-[#070D1D]" />
              </div>
              <div className="leading-none">
                <span className="font-display text-base font-bold tracking-wide text-slate-900 dark:text-white">
                  CYBERSHIELD <span className="text-emerald-600 dark:text-[#00FF9D]">AI</span>
                </span>
                <p className="mt-0.5 hidden font-mono text-[10px] uppercase tracking-widest text-slate-500 dark:text-slate-400 sm:block">
                  SOC Threat Intelligence
                </p>
              </div>
            </div>
          </div>

          {/* Global Search */}
          <form onSubmit={handleGlobalSearch} className="hidden max-w-md flex-1 md:flex">
            <div className="relative w-full">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IPs, alerts, or paste URL to scan..."
                className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pl-10 pr-4 text-sm text-slate-800 placeholder-slate-400 outline-none transition focus:border-emerald-500/60 focus:ring-2 focus:ring-[#00FF9D]/20 dark:border-white/10 dark:bg-[#0B132B]/80 dark:text-slate-100"
              />
            </div>
          </form>

          {/* Right controls */}
          <div className="flex items-center gap-2 sm:gap-3">
            {/* System Status Indicator */}
            <div
              className={`hidden items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium sm:flex ${
                systemHealthy
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-[#00FF9D]'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-400'
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  systemHealthy ? 'animate-pulse bg-[#00FF9D]' : 'bg-rose-500'
                }`}
              />
              <span>{systemHealthy ? 'ML Engine Online' : 'Backend Offline'}</span>
            </div>

            {/* Theme Toggle */}
            <button
              type="button"
              onClick={toggleTheme}
              className="rounded-xl border border-slate-200 bg-white p-2 text-slate-600 transition hover:border-emerald-400/50 dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-300"
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4" />}
            </button>

            {/* Notification Center */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen(!notifOpen);
                  setProfileOpen(false);
                }}
                className="relative rounded-xl border border-slate-200 bg-white p-2 text-slate-600 transition hover:border-emerald-400/50 dark:border-white/10 dark:bg-[#0B132B] dark:text-slate-300"
                aria-label="Notifications"
              >
                <Bell className="h-4 w-4" />
                {activeAlerts.length > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 w-4 items-center justify-center rounded-full bg-rose-500 text-[10px] font-bold text-white">
                    {activeAlerts.length}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="soc-card absolute right-0 mt-2 w-80 overflow-hidden shadow-2xl">
                  <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 dark:border-white/10">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-300">
                      Active Security Alerts
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setNotifOpen(false);
                        navigate('/monitoring');
                      }}
                      className="text-xs font-medium text-emerald-600 hover:underline dark:text-[#00FF9D]"
                    >
                      Manage All
                    </button>
                  </div>
                  <div className="max-h-72 divide-y divide-slate-200/70 overflow-y-auto dark:divide-white/5">
                    {activeAlerts.length === 0 ? (
                      <p className="p-4 text-center text-xs text-slate-400">No unacknowledged alerts.</p>
                    ) : (
                      activeAlerts.map((al) => (
                        <button
                          key={al.id}
                          type="button"
                          onClick={() => {
                            setNotifOpen(false);
                            navigate('/monitoring');
                          }}
                          className="flex w-full flex-col gap-1 px-4 py-3 text-left transition hover:bg-slate-100/70 dark:hover:bg-white/5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <SeverityBadge severity={al.severity} />
                            <span className="font-mono text-[10px] text-slate-400">
                              {new Date(al.created_at).toLocaleTimeString()}
                            </span>
                          </div>
                          <p className="line-clamp-1 text-xs font-medium text-slate-800 dark:text-slate-100">
                            {al.title}
                          </p>
                        </button>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* User Profile */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setProfileOpen(!profileOpen);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-2.5 rounded-xl border border-slate-200 bg-white py-1.5 pl-2 pr-3 text-left transition hover:border-emerald-400/50 dark:border-white/10 dark:bg-[#0B132B]"
              >
                <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-purple-600 to-blue-600 text-xs font-bold text-white">
                  {user?.full_name?.charAt(0).toUpperCase() || 'A'}
                </div>
                <div className="hidden sm:block">
                  <p className="text-xs font-semibold leading-tight text-slate-800 dark:text-white">
                    {user?.username || 'analyst'}
                  </p>
                  <p className="text-[10px] text-emerald-600 dark:text-[#00FF9D]">
                    {user?.role || 'Security Analyst'}
                  </p>
                </div>
              </button>

              {profileOpen && (
                <div className="soc-card absolute right-0 mt-2 w-56 p-2 shadow-2xl">
                  <div className="border-b border-slate-200 px-3 py-2 dark:border-white/10">
                    <p className="text-xs font-semibold text-slate-800 dark:text-white">{user?.full_name}</p>
                    <p className="truncate text-[11px] text-slate-400">{user?.email}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      navigate('/settings');
                    }}
                    className="mt-1 flex w-full items-center gap-2 rounded-lg px-3 py-2 text-xs text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-white/5"
                  >
                    <UserIcon className="h-3.5 w-3.5" /> Account & Settings
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      logout();
                      navigate('/login');
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-xs text-rose-500 hover:bg-rose-500/10"
                  >
                    <LogOut className="h-3.5 w-3.5" /> Sign Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </header>

      <div className="relative flex">
        {/* Desktop Collapsible Sidebar */}
        <aside
          className={`sticky top-16 hidden h-[calc(100vh-4rem)] shrink-0 flex-col border-r border-slate-200/80 bg-white/80 backdrop-blur-xl transition-all duration-300 dark:border-white/10 dark:bg-[#070D1D]/80 lg:flex ${
            collapsed ? 'w-20' : 'w-64'
          }`}
        >
          <div className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  title={collapsed ? item.label : undefined}
                  className={({ isActive }) =>
                    `group relative flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-all ${
                      isActive
                        ? 'border border-[#00FF9D]/30 bg-gradient-to-r from-[#00FF9D]/15 via-blue-500/10 to-transparent text-emerald-700 shadow-neon-green dark:text-[#00FF9D]'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/5 dark:hover:text-slate-100'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      {isActive && (
                        <span className="absolute left-0 top-2 bottom-2 w-1 rounded-r-full bg-[#00FF9D]" />
                      )}
                      <Icon className="h-4 w-4 shrink-0" />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </>
                  )}
                </NavLink>
              );
            })}
          </div>

          <div className="border-t border-slate-200/80 p-3 dark:border-white/10">
            <button
              type="button"
              onClick={() => setCollapsed(!collapsed)}
              className="flex w-full items-center justify-center gap-2 rounded-xl border border-slate-200 py-2 text-xs font-medium text-slate-500 transition hover:border-emerald-400/40 hover:text-slate-900 dark:border-white/10 dark:text-slate-400 dark:hover:text-white"
            >
              {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
              {!collapsed && <span>Collapse Sidebar</span>}
            </button>
          </div>
        </aside>

        {/* Mobile Drawer */}
        <AnimatePresence>
          {mobileOpen && (
            <motion.aside
              initial={{ x: -280 }}
              animate={{ x: 0 }}
              exit={{ x: -280 }}
              transition={{ duration: 0.2 }}
              className="fixed inset-y-16 left-0 z-50 w-64 border-r border-white/10 bg-[#070D1D] p-3 lg:hidden"
            >
              <div className="space-y-1">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/'}
                      className={({ isActive }) =>
                        `flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium ${
                          isActive
                            ? 'border border-[#00FF9D]/30 bg-[#00FF9D]/15 text-[#00FF9D]'
                            : 'text-slate-300 hover:bg-white/5'
                        }`
                      }
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span>{item.label}</span>
                    </NavLink>
                  );
                })}
              </div>
            </motion.aside>
          )}
        </AnimatePresence>

        {/* Main Content */}
        <main className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <motion.div
            key={location.pathname}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.25 }}
            className="mx-auto max-w-[1600px]"
          >
            <Outlet />
          </motion.div>
        </main>
      </div>
    </div>
  );
};
