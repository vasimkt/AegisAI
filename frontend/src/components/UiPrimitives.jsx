import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';

export function formatUtc(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString();
  } catch {
    return ts;
  }
}

export function SeverityBadge({ severity = 'medium', riskScore = null }) {
  const s = String(severity).toLowerCase();
  const styles = {
    critical: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
    high: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
    medium: 'border-yellow-500/35 bg-yellow-500/10 text-yellow-200',
    low: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200',
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${styles[s] || styles.medium}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${s === 'critical' ? 'bg-rose-400' : s === 'high' ? 'bg-amber-400' : s === 'low' ? 'bg-emerald-400' : 'bg-yellow-400'}`} aria-hidden="true" />
      {s}{riskScore !== null ? ` · ${riskScore}/100` : ''}
    </span>
  );
}

export function ModuleBadge({ moduleName }) {
  const map = {
    phishing: { label: 'Phishing AI', cls: 'border-violet-400/35 bg-violet-500/15 text-violet-200' },
    intrusion: { label: 'Network Intrusion AI', cls: 'border-rose-400/35 bg-rose-500/15 text-rose-200' },
    log_anomaly: { label: 'Log Anomaly AI', cls: 'border-cyan-400/35 bg-cyan-500/15 text-cyan-200' },
    soc_analyst: { label: 'SOC Analyst', cls: 'border-emerald-400/35 bg-emerald-500/15 text-emerald-200' },
  };
  const cfg = map[moduleName] || { label: moduleName, cls: 'border-slate-600 bg-slate-800 text-slate-200' };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
}

export function StatusBadge({ status }) {
  const st = String(status || '').toLowerCase();
  const styles = {
    open: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
    investigating: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
    correlated: 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200',
    resolved: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
    active: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
    paused: 'border-slate-500/40 bg-slate-700/40 text-slate-300',
    safe: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200',
    suspicious: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
    dangerous: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
  };
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold capitalize ${styles[st] || 'border-slate-700 bg-slate-800 text-slate-300'}`}>
      {st === 'safe' || st === 'resolved' || st === 'active' ? (
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
      ) : st === 'dangerous' || st === 'open' ? (
        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
      ) : (
        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
      )}
      {st}
    </span>
  );
}

export function StatCard({ label, value, hint, icon: Icon, tone = 'emerald' }) {
  const toneRing = {
    emerald: 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300',
    rose: 'border-rose-500/25 bg-rose-500/10 text-rose-300',
    amber: 'border-amber-500/25 bg-amber-500/10 text-amber-300',
    cyan: 'border-cyan-500/25 bg-cyan-500/10 text-cyan-300',
  };
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-4 shadow-sm">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">{label}</p>
          <p className="tabular-nums mt-1.5 text-2xl font-bold text-white">{value}</p>
          {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
        </div>
        {Icon && (
          <span className={`inline-flex h-10 w-10 items-center justify-center rounded-lg border ${toneRing[tone] || toneRing.emerald}`}>
            <Icon className="h-5 w-5" aria-hidden="true" />
          </span>
        )}
      </div>
    </div>
  );
}

export function VerdictHeroCard({ result }) {
  if (!result) return null;
  const { verdict, risk_score, confidence, reasons = [], target_value, submission_type } = result.submission || result;
  const isSafe = verdict === 'safe';
  const isWarn = verdict === 'suspicious';

  return (
    <div
      role="status"
      aria-live="polite"
      className={`rounded-2xl border p-5 ${
        isSafe
          ? 'border-emerald-500/40 bg-emerald-950/35'
          : isWarn
          ? 'border-amber-500/40 bg-amber-950/30'
          : 'border-rose-500/45 bg-rose-950/35'
      }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <span
            className={`mt-0.5 inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ${
              isSafe ? 'bg-emerald-500/20 text-emerald-300' : isWarn ? 'bg-amber-500/20 text-amber-300' : 'bg-rose-500/20 text-rose-300'
            }`}
          >
            {isSafe ? <ShieldCheck className="h-6 w-6" /> : <ShieldAlert className="h-6 w-6" />}
          </span>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-lg font-bold text-white">
                Verdict: {verdict === 'safe' ? 'SAFE' : verdict === 'suspicious' ? 'SUSPICIOUS' : 'DANGEROUS THREAT'}
              </h3>
              <StatusBadge status={verdict} />
            </div>
            <p className="mt-1 break-all font-mono text-xs text-slate-300">
              [{submission_type?.toUpperCase()}] {target_value}
            </p>
          </div>
        </div>

        <div className="flex gap-4 text-right">
          <div>
            <div className="text-[11px] font-semibold uppercase text-slate-400">Risk Score</div>
            <div className={`tabular-nums text-2xl font-extrabold ${isSafe ? 'text-emerald-300' : isWarn ? 'text-amber-300' : 'text-rose-300'}`}>
              {risk_score}/100
            </div>
          </div>
          <div>
            <div className="text-[11px] font-semibold uppercase text-slate-400">ML Confidence</div>
            <div className="tabular-nums text-2xl font-bold text-slate-100">{confidence}%</div>
          </div>
        </div>
      </div>

      <div className="mt-4 border-t border-white/10 pt-3">
        <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">AI Explanation</p>
        <ul className="mt-2 space-y-1.5 text-sm text-slate-200">
          {reasons.map((r, i) => (
            <li key={i} className="flex items-start gap-2">
              <span className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${isSafe ? 'bg-emerald-400' : isWarn ? 'bg-amber-400' : 'bg-rose-400'}`} />
              <span>{r}</span>
            </li>
          ))}
        </ul>
      </div>

      {result.correlated_incident && (
        <div className="mt-4 rounded-xl border border-cyan-500/40 bg-cyan-950/40 p-3 text-xs text-cyan-100">
          <strong>Correlated Incident Escalation ({result.correlated_incident.incident_code} · Risk {result.correlated_incident.risk_score}/100):</strong>{' '}
          {result.correlated_incident.short_reason}
        </div>
      )}
    </div>
  );
}
