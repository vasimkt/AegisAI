import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Activity, Eye, EyeOff, Lock, Shield, ShieldCheck } from 'lucide-react';
import { roleHomePath, useAuth } from '../context/AuthContext';

const DEMO_ACCOUNTS = [
  { role: 'Security Analyst', username: 'analyst', password: 'Analyst@123', desc: 'Alerts, logs, intrusions & correlated incidents' },
  { role: 'Administrator', username: 'admin', password: 'Admin@123', desc: 'Log sources, users, rules, thresholds & reports' },
  { role: 'Corporate User', username: 'user', password: 'User@123', desc: 'Suspicious email, URL & domain checker' },
];

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const user = await login(username.trim(), password);
      navigate(roleHomePath(user.role), { replace: true });
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  function fillDemo(acc) {
    setUsername(acc.username);
    setPassword(acc.password);
    setError('');
  }

  return (
    <div className="relative flex min-h-dvh items-center justify-center bg-slate-950 px-4 py-12">
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            'radial-gradient(ellipse 70% 55% at 50% 15%, rgba(16, 185, 129, 0.14) 0%, rgba(2, 6, 23, 0.96) 72%)',
        }}
        aria-hidden="true"
      />

      <div className="relative z-10 grid w-full max-w-4xl gap-8 lg:grid-cols-12">
        {/* Left: Platform Capabilities */}
        <section className="flex flex-col justify-center space-y-5 lg:col-span-6">
          <div className="inline-flex w-fit items-center gap-2 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-xs font-bold uppercase tracking-wider text-emerald-300">
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            AegisAI Cyber Defence
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-white sm:text-4xl">
            Unified Intrusion Detection &amp; Log Correlation
          </h1>
          <p className="text-sm leading-relaxed text-slate-300">
            Three scikit-learn AI detectors inspect phishing links, network intrusion flows, and abnormal
            system logs together—linking alerts by user, device, and time into prioritized incidents with
            human-readable explanations.
          </p>

          <div className="grid gap-3 pt-1 text-xs text-slate-300">
            <div className="flex items-start gap-2.5 rounded-xl border border-slate-800 bg-slate-900/70 p-3">
              <Activity className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
              <div>
                <strong className="text-white">3 AI Modules + Cross-Module Correlation</strong>
                <p className="mt-0.5 text-slate-400">Phishing/Domain ML, NSL-KDD-style Network Intrusion, and Behavioral Log Anomaly unified into single risk scores.</p>
              </div>
            </div>
            <div className="flex items-start gap-2.5 rounded-xl border border-slate-800 bg-slate-900/70 p-3">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              <div>
                <strong className="text-white">JWT Auth, Bcrypt &amp; Immutable Audit Trail</strong>
                <p className="mt-0.5 text-slate-400">Strict Analyst, Administrator, and User role separation backed by MySQL.</p>
              </div>
            </div>
          </div>
        </section>

        {/* Right: Sign-In Form */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/90 p-6 shadow-2xl sm:p-8 lg:col-span-6">
          <div className="mb-5 flex items-center gap-2.5">
            <Lock className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h2 className="text-xl font-bold text-white">Portal Sign In</h2>
          </div>

          {error && (
            <div role="alert" className="mb-4 rounded-xl border border-rose-500/40 bg-rose-500/15 px-4 py-3 text-sm text-rose-200">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-username" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-300">
                Username
              </label>
              <input
                id="login-username"
                name="username"
                type="text"
                required
                autoComplete="username"
                autoCapitalize="none"
                spellCheck="false"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="analyst, admin, or user"
                className="min-h-[44px] w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 text-sm text-white placeholder-slate-500"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-300">
                Password
              </label>
              <div className="relative">
                <input
                  id="login-password"
                  name="password"
                  type={showPw ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="min-h-[44px] w-full rounded-xl border border-slate-700 bg-slate-950 py-2 pr-12 pl-3.5 text-sm text-white placeholder-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPw((v) => !v)}
                  aria-pressed={showPw}
                  aria-label={showPw ? 'Hide password' : 'Show password'}
                  className="absolute inset-y-1.5 right-1.5 inline-flex items-center rounded-lg px-2.5 text-xs font-semibold text-slate-300 hover:bg-slate-800"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={busy}
              className="min-h-[44px] w-full rounded-xl bg-emerald-500 px-4 py-2.5 text-sm font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-60"
            >
              {busy ? 'Authenticating…' : 'Sign In to AegisAI'}
            </button>
          </form>

          <div className="mt-6 border-t border-slate-800 pt-4">
            <p className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Role Quick-Fill (Seeded Demo Accounts)
            </p>
            <div className="space-y-2">
              {DEMO_ACCOUNTS.map((acc) => (
                <button
                  key={acc.username}
                  type="button"
                  onClick={() => fillDemo(acc)}
                  className="flex w-full items-center justify-between rounded-xl border border-slate-800 bg-slate-950/70 px-3 py-2 text-left transition hover:border-emerald-500/40 hover:bg-slate-800/70"
                >
                  <div>
                    <div className="text-xs font-bold text-emerald-300">{acc.role}</div>
                    <div className="text-[11px] text-slate-400">{acc.desc}</div>
                  </div>
                  <code className="rounded bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-200">
                    {acc.username} / {acc.password}
                  </code>
                </button>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
