import { Link, useLocation } from 'react-router-dom';
import { LogOut, Shield, ShieldCheck, Terminal, UserCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function AppShell({ children, title, subtitle }) {
  const { user, logout } = useAuth();
  const { pathname } = useLocation();

  const navItems = [];
  if (user?.role === 'analyst') {
    navItems.push({ to: '/analyst', label: 'SOC Analyst Console', icon: Terminal });
  } else if (user?.role === 'admin') {
    navItems.push({ to: '/admin', label: 'Admin Control Center', icon: ShieldCheck });
  } else if (user?.role === 'user') {
    navItems.push({ to: '/user', label: 'Threat & Phishing Scanner', icon: UserCheck });
  }

  return (
    <div className="min-h-dvh bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-40 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <span className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </span>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-extrabold tracking-tight text-white">AegisAI</span>
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-emerald-300">
                  Unified Cyber Defence
                </span>
              </div>
              <p className="text-xs text-slate-400">Intrusion Detection · Log Correlation · Phishing ML</p>
            </div>
          </div>

          <nav aria-label="Role navigation" className="flex flex-wrap items-center gap-2">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = pathname === item.to;
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  aria-current={active ? 'page' : undefined}
                  className={`inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                    active
                      ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'
                      : 'border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700 hover:text-white'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  {item.label}
                </Link>
              );
            })}

            {user && (
              <div className="ml-2 flex items-center gap-2 border-l border-slate-800 pl-3">
                <div className="text-right leading-tight">
                  <div className="text-xs font-semibold text-white">{user.full_name}</div>
                  <div className="font-mono text-[11px] uppercase text-emerald-400">
                    {user.username} · {user.role}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={logout}
                  className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/20"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  Sign Out
                </button>
              </div>
            )}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-7 sm:px-6 lg:px-8">
        {(title || subtitle) && (
          <div className="mb-6">
            {title && <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">{title}</h1>}
            {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
          </div>
        )}
        {children}
      </main>
    </div>
  );
}
