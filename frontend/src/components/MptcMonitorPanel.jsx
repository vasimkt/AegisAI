import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  FileCheck2,
  Globe,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { SeverityBadge, StatusBadge, formatUtc } from './UiPrimitives';

export default function MptcMonitorPanel({ isAdmin = false, onNotice }) {
  const [data, setData] = useState(null);
  const [files, setFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);

  const loadMonitor = useCallback(async () => {
    try {
      const [ov, fl] = await Promise.all([
        apiRequest('/api/monitor/overview'),
        apiRequest('/api/monitor/files'),
      ]);
      setData(ov);
      setFiles(fl?.items || []);
    } catch (err) {
      onNotice?.('error', err.message || 'Failed to load MPTC watchdog status.');
    } finally {
      setLoading(false);
    }
  }, [onNotice]);

  useEffect(() => {
    loadMonitor();
    const timer = setInterval(loadMonitor, 15000);
    return () => clearInterval(timer);
  }, [loadMonitor]);

  async function handleScanNow() {
    setScanning(true);
    try {
      await apiRequest('/api/monitor/scan-now', { method: 'POST' });
      onNotice?.('success', 'MPTC watchdog scan completed (logs, MySQL, files & security posture).');
      await loadMonitor();
    } catch (err) {
      onNotice?.('error', err.message);
    } finally {
      setScanning(false);
    }
  }

  async function handleRebaseline() {
    setScanning(true);
    try {
      const res = await apiRequest('/api/admin/mptc/rebaseline', { method: 'POST' });
      onNotice?.('success', `Approved SHA-256 baseline for ${res.rebaselined} MPTC files.`);
      await loadMonitor();
    } catch (err) {
      onNotice?.('error', err.message);
    } finally {
      setScanning(false);
    }
  }

  async function handleAcknowledge(checkCode) {
    try {
      await apiRequest(`/api/monitor/advisories/${encodeURIComponent(checkCode)}/acknowledge`, {
        method: 'POST',
      });
      onNotice?.('success', `Marked ${checkCode} as reviewed.`);
      await loadMonitor();
    } catch (err) {
      onNotice?.('error', err.message);
    }
  }

  if (loading && !data) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 text-sm text-slate-300">
        Loading integrated MPTC website monitor…
      </div>
    );
  }

  const mptc = data?.mptc || {};
  const lastRun = mptc.last_run || {};
  const mysqlSnap = lastRun.mysql_snapshot || {};
  const counts = mysqlSnap.counts || {};
  const score = Number(mptc.security_score ?? 85);
  const fim = mptc.fim_summary || {};
  const advisories = mptc.advisories || [];
  const activity = mptc.recent_website_activity || [];
  const ringColor = score >= 85 ? '#10b981' : score >= 65 ? '#f59e0b' : '#f43f5e';

  return (
    <div className="space-y-6">
      {/* Top Hero Strip */}
      <section className="grid gap-5 rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:grid-cols-12">
        <div className="flex items-center gap-5 lg:col-span-5">
          <div className="progress-ring-wrapper shrink-0">
            <progress
              value={score}
              max="100"
              aria-label="MPTC website security posture score"
              aria-valuetext={`${score} out of 100`}
              className="progress-ring"
              style={{ '--value': score, '--fill-color': ringColor }}
            />
            <div className="progress-ring-content text-center" aria-hidden="true">
              <div className="tabular-nums text-2xl font-extrabold text-white">{score}</div>
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Score</div>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-bold uppercase tracking-wider text-emerald-300">
              <Globe className="h-3 w-3" aria-hidden="true" />
              MPTC Read-Only Watchdog Active
            </div>
            <h2 className="text-lg font-bold text-white">College Website Continuous Security</h2>
            <p className="text-xs text-slate-400">
              Monitors MPTC login audits, brute-force buckets, Apache HTTP attacks, `mptc_vadakara` DB &amp; PHP file checksums with zero edits to website code.
            </p>
            <p className="text-[11px] font-mono text-slate-400">
              Last scan: {lastRun.last_scan_at ? formatUtc(lastRun.last_scan_at) : 'Initializing…'} · Interval {mptc.poll_interval_seconds ?? 12}s
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:col-span-5">
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3">
            <p className="text-[11px] uppercase text-slate-400">MPTC Users</p>
            <p className="tabular-nums mt-1 text-lg font-bold text-white">{counts.users ?? '—'}</p>
            <p className="text-[11px] text-slate-400">{counts.students ?? 0} students · {counts.teachers ?? 0} staff</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3">
            <p className="text-[11px] uppercase text-slate-400">Protected Files</p>
            <p className="tabular-nums mt-1 text-lg font-bold text-white">{fim.total ?? 0}</p>
            <p className={`text-[11px] ${fim.issues ? 'text-rose-300 font-semibold' : 'text-emerald-300'}`}>
              {fim.issues ? `${fim.issues} tampered/missing` : 'All SHA-256 verified'}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3">
            <p className="text-[11px] uppercase text-slate-400">MySQL &amp; Apache</p>
            <p className="mt-1 text-sm font-bold text-white">
              {mysqlSnap.database || 'DB'} {mysqlSnap.connected ? 'Live' : 'Offline'}
            </p>
            <p className="text-[11px] text-slate-400">
              HTTP {lastRun.apache_http_reachable ? 'Online' : 'Offline'}
              {mysqlSnap.json_sync_drift ? (mysqlSnap.json_sync_drift.in_sync ? ' · Sync OK' : ' · Sync Drift!') : ''}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3">
            <p className="text-[11px] uppercase text-slate-400">Exams &amp; Materials</p>
            <p className="tabular-nums mt-1 text-lg font-bold text-white">{counts.examinations ?? 0}</p>
            <p className="text-[11px] text-slate-400">{counts.study_materials ?? 0} notes · {counts.public_enquiries ?? 0} enquiries</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3 sm:col-span-2">
            <p className="text-[11px] uppercase text-slate-400">Watched Folder Path</p>
            <p className="mt-1 truncate font-mono text-xs text-cyan-300" title={lastRun.mptc_path_found || 'Auto-detecting'}>
              {lastRun.mptc_path_found || 'Not detected yet'}
            </p>
          </div>
        </div>

        <div className="flex flex-col justify-center gap-2 lg:col-span-2">
          <button
            type="button"
            disabled={scanning}
            onClick={handleScanNow}
            className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl bg-emerald-500 px-3 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-400 disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} aria-hidden="true" />
            Run Scan Now
          </button>
          {isAdmin && (
            <button
              type="button"
              disabled={scanning}
              onClick={handleRebaseline}
              className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-bold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-60"
            >
              <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
              Approve File Baseline
            </button>
          )}
        </div>
      </section>

      {/* Security Advisor Recommendations */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-white">Security Advisor &amp; Website Hardening Checklist</h3>
            <p className="text-xs text-slate-400">Live read-only audit of MPTC portal security settings, headers, database config &amp; integrity.</p>
          </div>
          <span className="text-xs text-slate-400">{advisories.filter((a) => a.status === 'pass').length}/{advisories.length} checks passing</span>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          {advisories.map((adv) => {
            const isPass = adv.status === 'pass';
            const isAck = adv.status === 'acknowledged';
            return (
              <div
                key={adv.check_code}
                className={`rounded-xl border p-4 ${
                  adv.status === 'fail'
                    ? 'border-rose-500/40 bg-rose-950/20'
                    : adv.status === 'warn'
                    ? 'border-amber-500/35 bg-amber-950/15'
                    : 'border-slate-800 bg-slate-950/60'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {isPass ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                    ) : adv.status === 'fail' ? (
                      <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 text-amber-400" aria-hidden="true" />
                    )}
                    <span className="font-mono text-[11px] font-bold text-slate-300">{adv.check_code}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">{adv.category}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={adv.severity} />
                    <StatusBadge status={isPass ? 'safe' : isAck ? 'resolved' : adv.status === 'fail' ? 'dangerous' : 'suspicious'} />
                  </div>
                </div>
                <h4 className="mt-2 text-sm font-bold text-white">{adv.title}</h4>
                <p className="mt-1 text-xs text-cyan-200">{adv.current_value}</p>
                <p className="mt-1.5 text-xs text-slate-300">{adv.recommendation}</p>
                {!isPass && !isAck && (
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-2.5">
                    <span className="text-[11px] text-slate-400">{adv.auto_fix_hint}</span>
                    <button
                      type="button"
                      onClick={() => handleAcknowledge(adv.check_code)}
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-slate-200 hover:bg-slate-800"
                    >
                      Mark Mitigated
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Bottom split: Live Website Activity + Protected File Integrity */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-7">
          <div className="mb-3 flex items-center gap-2">
            <Terminal className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            <h3 className="text-sm font-bold text-white">Live MPTC Website Activity &amp; Attack Feed</h3>
          </div>
          <div className="space-y-2 max-h-[340px] overflow-y-auto pr-1">
            {activity.length === 0 ? (
              <p className="text-xs text-slate-400">No MPTC website events recorded yet.</p>
            ) : (
              activity.map((ev) => (
                <div key={ev.id} className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-bold text-cyan-300">{ev.event_type}</span>
                    <span className="text-[11px] text-slate-400">{formatUtc(ev.timestamp)}</span>
                  </div>
                  <p className="mt-1 text-slate-200">{ev.message}</p>
                  <p className="mt-1 font-mono text-[11px] text-slate-400">
                    Actor: {ev.actor_user || '—'} · IP: {ev.source_ip || '127.0.0.1'} · Level: {ev.log_level}
                  </p>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h3 className="text-sm font-bold text-white">SHA-256 File Integrity ({files.length})</h3>
            </div>
            <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <div className="space-y-1.5 max-h-[340px] overflow-y-auto pr-1 font-mono text-[11px]">
            {files.slice(0, 40).map((f) => (
              <div key={f.id} className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-950/75 px-3 py-2">
                <span className="truncate text-slate-200" title={f.rel_path}>{f.rel_path}</span>
                <span className={`shrink-0 rounded px-1.5 py-0.5 uppercase font-bold ${
                  f.status === 'baseline'
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'bg-rose-500/20 text-rose-300'
                }`}>
                  {f.status}
                </span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
