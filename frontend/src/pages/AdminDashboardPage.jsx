import { useCallback, useEffect, useState } from 'react';
import {
  Cpu,
  Database,
  Download,
  FileBarChart2,
  Globe,
  ScrollText,
  Sliders,
  Users,
} from 'lucide-react';
import AppShell from '../components/AppShell';
import MptcMonitorPanel from '../components/MptcMonitorPanel';
import { StatusBadge, formatUtc } from '../components/UiPrimitives';
import { apiRequest } from '../lib/api';

const ADMIN_TABS = [
  { id: 'sources', label: 'Log Sources', icon: Database },
  { id: 'mptc', label: 'MPTC Watchdog', icon: Globe },
  { id: 'users', label: 'User Management', icon: Users },
  { id: 'rules', label: 'Rules & Thresholds', icon: Sliders },
  { id: 'reports', label: 'Security Reports & AI', icon: FileBarChart2 },
  { id: 'audit', label: 'System Audit Log', icon: ScrollText },
];

export default function AdminDashboardPage() {
  const [tab, setTab] = useState('sources');
  const [sources, setSources] = useState([]);
  const [users, setUsers] = useState([]);
  const [rules, setRules] = useState([]);
  const [reports, setReports] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [modelsMeta, setModelsMeta] = useState(null);
  const [flash, setFlash] = useState({ type: '', text: '' });

  // Forms
  const [srcForm, setSrcForm] = useState({
    name: '',
    source_type: 'syslog',
    host_or_ip: '',
    ingest_protocol: 'JSON/HTTPS',
    description: '',
  });
  const [userForm, setUserForm] = useState({
    username: '',
    email: '',
    full_name: '',
    password: '',
    role: 'analyst',
  });
  const [ruleEdits, setRuleEdits] = useState({});
  const [reportForm, setReportForm] = useState({
    report_title: 'Weekly AegisAI Cyber Defence Posture Report',
    report_type: 'Executive Summary',
    period_days: 7,
  });
  const [auditQuery, setAuditQuery] = useState('');
  const [auditRoleFilter, setAuditRoleFilter] = useState('');

  const loadAdminData = useCallback(async () => {
    try {
      const audQs = new URLSearchParams();
      if (auditRoleFilter) audQs.set('actor_role', auditRoleFilter);
      if (auditQuery) audQs.set('q', auditQuery);
      const [s, u, r, rep, aud, health] = await Promise.all([
        apiRequest('/api/admin/sources'),
        apiRequest('/api/admin/users'),
        apiRequest('/api/admin/rules'),
        apiRequest('/api/admin/reports'),
        apiRequest(`/api/admin/audit-logs?${audQs.toString()}`),
        apiRequest('/api/auth/health'),
      ]);
      setSources(s || []);
      setUsers(u || []);
      setRules(r || []);
      setReports(rep || []);
      setAuditLogs(aud || []);
      setModelsMeta(health?.models || null);
    } catch (err) {
      setFlash({ type: 'error', text: err.message || 'Failed to load admin configuration.' });
    }
  }, [auditRoleFilter, auditQuery]);

  useEffect(() => {
    loadAdminData();
  }, [loadAdminData]);

  async function handleAddSource(e) {
    e.preventDefault();
    setFlash({ type: '', text: '' });
    try {
      await apiRequest('/api/admin/sources', { method: 'POST', body: JSON.stringify(srcForm) });
      setSrcForm({ name: '', source_type: 'syslog', host_or_ip: '', ingest_protocol: 'JSON/HTTPS', description: '' });
      setFlash({ type: 'success', text: 'Log source added and recorded in audit log.' });
      await loadAdminData();
    } catch (err) {
      setFlash({ type: 'error', text: err.message });
    }
  }

  async function handleToggleSource(src) {
    try {
      const nextStatus = src.status === 'active' ? 'paused' : 'active';
      await apiRequest(`/api/admin/sources/${src.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      setFlash({ type: 'success', text: `Log source '${src.name}' set to ${nextStatus}.` });
      await loadAdminData();
    } catch (err) {
      setFlash({ type: 'error', text: err.message });
    }
  }

  async function handleCreateUser(e) {
    e.preventDefault();
    setFlash({ type: '', text: '' });
    try {
      await apiRequest('/api/admin/users', { method: 'POST', body: JSON.stringify(userForm) });
      setUserForm({ username: '', email: '', full_name: '', password: '', role: 'analyst' });
      setFlash({ type: 'success', text: 'User created with bcrypt password hash and audited.' });
      await loadAdminData();
    } catch (err) {
      setFlash({ type: 'error', text: err.message });
    }
  }

  async function handleToggleUser(u) {
    try {
      await apiRequest(`/api/admin/users/${u.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_active: !u.is_active }),
      });
      setFlash({ type: 'success', text: `Updated active state for '${u.username}'.` });
      await loadAdminData();
    } catch (err) {
      setFlash({ type: 'error', text: err.message });
    }
  }

  async function handleSaveRule(rule) {
    const patch = ruleEdits[rule.id] || {};
    try {
      await apiRequest(`/api/admin/rules/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setFlash({ type: 'success', text: `Updated rule ${rule.rule_code} and recorded change in audit log.` });
      await loadAdminData();
    } catch (err) {
      setFlash({ type: 'error', text: err.message });
    }
  }

  async function handleGenerateReport(e) {
    e.preventDefault();
    try {
      await apiRequest('/api/admin/reports', { method: 'POST', body: JSON.stringify(reportForm) });
      setFlash({ type: 'success', text: 'Security report generated and saved to MySQL.' });
      await loadAdminData();
    } catch (err) {
      setFlash({ type: 'error', text: err.message });
    }
  }

  async function handleDownloadCsv(reportId) {
    try {
      const csvText = await apiRequest(`/api/admin/reports/${reportId}/csv`);
      const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegisai-report-${reportId}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setFlash({ type: 'error', text: err.message });
    }
  }

  return (
    <AppShell
      title="Administrator Governance & Configuration"
      subtitle="Manage log ingestion sources, role-based users, AI detection thresholds, security reports, and immutable audit logs."
    >
      {flash.text && (
        <div
          role="status"
          aria-live="polite"
          className={`mb-5 rounded-xl border px-4 py-3 text-sm ${
            flash.type === 'error'
              ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
              : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
          }`}
        >
          {flash.text}
        </div>
      )}

      <div role="tablist" aria-label="Administrator tabs" className="mb-6 flex overflow-x-auto border-b border-slate-800">
        {ADMIN_TABS.map((t) => {
          const Icon = t.icon;
          const selected = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={selected}
              onClick={() => setTab(t.id)}
              className={`relative flex shrink-0 items-center gap-2 px-4 py-3 text-sm font-semibold transition ${
                selected ? 'text-emerald-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {t.label}
              {selected && <span className="absolute inset-x-0 bottom-0 h-[3px] bg-emerald-400" aria-hidden="true" />}
            </button>
          );
        })}
      </div>

      {/* MPTC INTEGRATED WATCHDOG */}
      {tab === 'mptc' && (
        <MptcMonitorPanel
          isAdmin
          onNotice={(type, text) => setFlash({ type, text })}
        />
      )}

      {/* LOG SOURCES */}
      {tab === 'sources' && (
        <div className="grid gap-6 lg:grid-cols-12">
          <form onSubmit={handleAddSource} className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-4">
            <h2 className="text-base font-bold text-white">Add Log Source</h2>
            <div>
              <label htmlFor="src-name" className="mb-1 block text-xs text-slate-300">Source Name *</label>
              <input id="src-name" type="text" required value={srcForm.name} onChange={(e) => setSrcForm({ ...srcForm, name: e.target.value })} placeholder="e.g. Core Linux Bastion" className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white" />
            </div>
            <div>
              <label htmlFor="src-type" className="mb-1 block text-xs text-slate-300">Source Type</label>
              <select id="src-type" value={srcForm.source_type} onChange={(e) => setSrcForm({ ...srcForm, source_type: e.target.value })} className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white">
                <option value="syslog">Syslog Server</option>
                <option value="firewall">Firewall / Network Flow</option>
                <option value="auth">IAM / Auth Gateway</option>
                <option value="dns">DNS / Mail Relay</option>
                <option value="web_proxy">Web Proxy</option>
                <option value="endpoint">Endpoint EDR</option>
              </select>
            </div>
            <div>
              <label htmlFor="src-host" className="mb-1 block text-xs text-slate-300">Host or IP *</label>
              <input id="src-host" type="text" required value={srcForm.host_or_ip} onChange={(e) => setSrcForm({ ...srcForm, host_or_ip: e.target.value })} placeholder="10.0.5.20 or fw-core.local" className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 font-mono text-xs text-white" />
            </div>
            <div>
              <label htmlFor="src-desc" className="mb-1 block text-xs text-slate-300">Description</label>
              <input id="src-desc" type="text" value={srcForm.description} onChange={(e) => setSrcForm({ ...srcForm, description: e.target.value })} placeholder="Optional notes..." className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white" />
            </div>
            <button type="submit" className="min-h-[40px] w-full rounded-xl bg-emerald-500 text-xs font-bold text-slate-950 hover:bg-emerald-400">
              Register Log Source
            </button>
          </form>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-8">
            <h2 className="mb-3 text-base font-bold text-white">Configured Log Sources ({sources.length})</h2>
            <div tabIndex={0} role="region" aria-label="Configured log sources" className="soc-table-wrap">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400 uppercase">
                  <tr>
                    <th scope="col" className="px-4 py-3">Name</th>
                    <th scope="col" className="px-4 py-3">Type</th>
                    <th scope="col" className="px-4 py-3">Host / IP</th>
                    <th scope="col" className="px-4 py-3">Events</th>
                    <th scope="col" className="px-4 py-3">Status</th>
                    <th scope="col" className="px-4 py-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {sources.map((s) => (
                    <tr key={s.id} className="hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-semibold text-white">{s.name}</td>
                      <td className="px-4 py-3 font-mono text-cyan-300 uppercase">{s.source_type}</td>
                      <td className="px-4 py-3 font-mono text-slate-300">{s.host_or_ip}</td>
                      <td className="tabular-nums px-4 py-3 text-slate-200">{s.events_ingested}</td>
                      <td className="px-4 py-3"><StatusBadge status={s.status} /></td>
                      <td className="px-4 py-3">
                        <button type="button" onClick={() => handleToggleSource(s)} className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs font-semibold text-slate-200 hover:bg-slate-800">
                          {s.status === 'active' ? 'Pause' : 'Activate'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* USER MANAGEMENT */}
      {tab === 'users' && (
        <div className="grid gap-6 lg:grid-cols-12">
          <form onSubmit={handleCreateUser} className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-4">
            <h2 className="text-base font-bold text-white">Create User Account (bcrypt)</h2>
            <div>
              <label htmlFor="u-name" className="mb-1 block text-xs text-slate-300">Username *</label>
              <input id="u-name" type="text" required value={userForm.username} onChange={(e) => setUserForm({ ...userForm, username: e.target.value })} placeholder="soc_neha" className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white" />
            </div>
            <div>
              <label htmlFor="u-full" className="mb-1 block text-xs text-slate-300">Full Name *</label>
              <input id="u-full" type="text" required value={userForm.full_name} onChange={(e) => setUserForm({ ...userForm, full_name: e.target.value })} placeholder="Neha Thomas" className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white" />
            </div>
            <div>
              <label htmlFor="u-email" className="mb-1 block text-xs text-slate-300">Email *</label>
              <input id="u-email" type="email" required value={userForm.email} onChange={(e) => setUserForm({ ...userForm, email: e.target.value })} placeholder="neha@aegisai.local" className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white" />
            </div>
            <div>
              <label htmlFor="u-role" className="mb-1 block text-xs text-slate-300">Role Access</label>
              <select id="u-role" value={userForm.role} onChange={(e) => setUserForm({ ...userForm, role: e.target.value })} className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white">
                <option value="analyst">Security Analyst</option>
                <option value="admin">Administrator</option>
                <option value="user">User (Phishing &amp; Link Checker)</option>
              </select>
            </div>
            <div>
              <label htmlFor="u-pw" className="mb-1 block text-xs text-slate-300">Password (min 6 chars) *</label>
              <input id="u-pw" type="password" required minLength={6} value={userForm.password} onChange={(e) => setUserForm({ ...userForm, password: e.target.value })} className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white" />
            </div>
            <button type="submit" className="min-h-[40px] w-full rounded-xl bg-emerald-500 text-xs font-bold text-slate-950 hover:bg-emerald-400">
              Create User
            </button>
          </form>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-8">
            <h2 className="mb-3 text-base font-bold text-white">Registered Users ({users.length})</h2>
            <div tabIndex={0} role="region" aria-label="Registered users table" className="soc-table-wrap">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400 uppercase">
                  <tr>
                    <th scope="col" className="px-4 py-3">Username</th>
                    <th scope="col" className="px-4 py-3">Full Name</th>
                    <th scope="col" className="px-4 py-3">Role</th>
                    <th scope="col" className="px-4 py-3">Status</th>
                    <th scope="col" className="px-4 py-3">Last Login</th>
                    <th scope="col" className="px-4 py-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-mono font-bold text-white">{u.username}</td>
                      <td className="px-4 py-3 text-slate-200">{u.full_name}</td>
                      <td className="px-4 py-3 font-mono uppercase text-emerald-300">{u.role}</td>
                      <td className="px-4 py-3"><StatusBadge status={u.is_active ? 'active' : 'paused'} /></td>
                      <td className="whitespace-nowrap px-4 py-3 text-slate-400">{formatUtc(u.last_login_at)}</td>
                      <td className="px-4 py-3">
                        <button type="button" onClick={() => handleToggleUser(u)} className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs font-semibold text-slate-200 hover:bg-slate-800">
                          {u.is_active ? 'Disable' : 'Enable'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* DETECTION RULES & THRESHOLDS */}
      {tab === 'rules' && (
        <div className="space-y-4">
          {rules.map((r) => {
            const draft = ruleEdits[r.id] || {};
            const thr = draft.risk_threshold ?? r.risk_threshold;
            const win = draft.time_window_minutes ?? r.time_window_minutes;
            const minEv = draft.min_events_to_correlate ?? r.min_events_to_correlate;
            const en = draft.enabled ?? r.enabled;

            return (
              <div key={r.id} className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs font-bold text-cyan-300">{r.rule_code}</span>
                      <span className="text-xs font-semibold uppercase text-emerald-400">{r.module_name}</span>
                    </div>
                    <h3 className="mt-1 text-base font-bold text-white">{r.name}</h3>
                    <p className="mt-0.5 text-xs text-slate-400">{r.description}</p>
                  </div>
                  <StatusBadge status={en ? 'active' : 'paused'} />
                </div>

                <div className="mt-4 grid gap-3 sm:grid-cols-4">
                  <div>
                    <label htmlFor={`thr-${r.id}`} className="mb-1 block text-[11px] font-semibold text-slate-300">
                      Risk Threshold (10–100)
                    </label>
                    <input
                      id={`thr-${r.id}`}
                      type="number"
                      min={10}
                      max={100}
                      value={thr}
                      onChange={(e) => setRuleEdits({ ...ruleEdits, [r.id]: { ...draft, risk_threshold: Number(e.target.value) } })}
                      className="min-h-[38px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white"
                    />
                  </div>
                  <div>
                    <label htmlFor={`win-${r.id}`} className="mb-1 block text-[11px] font-semibold text-slate-300">
                      Time Window (Minutes)
                    </label>
                    <input
                      id={`win-${r.id}`}
                      type="number"
                      min={1}
                      max={240}
                      value={win}
                      onChange={(e) => setRuleEdits({ ...ruleEdits, [r.id]: { ...draft, time_window_minutes: Number(e.target.value) } })}
                      className="min-h-[38px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white"
                    />
                  </div>
                  <div>
                    <label htmlFor={`min-${r.id}`} className="mb-1 block text-[11px] font-semibold text-slate-300">
                      Min Events to Correlate
                    </label>
                    <input
                      id={`min-${r.id}`}
                      type="number"
                      min={1}
                      max={20}
                      value={minEv}
                      onChange={(e) => setRuleEdits({ ...ruleEdits, [r.id]: { ...draft, min_events_to_correlate: Number(e.target.value) } })}
                      className="min-h-[38px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white"
                    />
                  </div>
                  <div className="flex items-end gap-2">
                    <button
                      type="button"
                      onClick={() => setRuleEdits({ ...ruleEdits, [r.id]: { ...draft, enabled: !en } })}
                      className="min-h-[38px] rounded-lg border border-slate-700 px-3 text-xs font-semibold text-slate-200 hover:bg-slate-800"
                    >
                      {en ? 'Disable' : 'Enable'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleSaveRule(r)}
                      className="min-h-[38px] flex-1 rounded-lg bg-emerald-500 px-3 text-xs font-bold text-slate-950 hover:bg-emerald-400"
                    >
                      Save Rule
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* SECURITY REPORTS & ML HEALTH */}
      {tab === 'reports' && (
        <div className="space-y-6">
          {modelsMeta && (
            <div className="grid gap-4 md:grid-cols-3">
              {Object.entries(modelsMeta).map(([key, info]) => (
                <div key={key} className="rounded-2xl border border-slate-800 bg-slate-900/75 p-4">
                  <div className="flex items-center gap-2 text-xs font-bold uppercase text-emerald-300">
                    <Cpu className="h-4 w-4" aria-hidden="true" />
                    {key.replace('_', ' ')} AI
                  </div>
                  <p className="mt-1 text-xs font-semibold text-white">{info.algorithm}</p>
                  <p className="mt-1 text-[11px] text-slate-400">{info.dataset}</p>
                  <div className="mt-3 flex gap-4 font-mono text-xs text-slate-200">
                    <span>Accuracy: <strong className="text-emerald-300">{(info.accuracy * 100).toFixed(1)}%</strong></span>
                    <span>F1: <strong className="text-cyan-300">{(info.f1_score * 100).toFixed(1)}%</strong></span>
                    <span>Samples: <strong>{info.samples}</strong></span>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="grid gap-6 lg:grid-cols-12">
            <form onSubmit={handleGenerateReport} className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-4">
              <h2 className="text-base font-bold text-white">Generate Security Report</h2>
              <div>
                <label htmlFor="rep-title" className="mb-1 block text-xs text-slate-300">Report Title *</label>
                <input id="rep-title" type="text" required value={reportForm.report_title} onChange={(e) => setReportForm({ ...reportForm, report_title: e.target.value })} className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white" />
              </div>
              <div>
                <label htmlFor="rep-days" className="mb-1 block text-xs text-slate-300">Time Window</label>
                <select id="rep-days" value={reportForm.period_days} onChange={(e) => setReportForm({ ...reportForm, period_days: Number(e.target.value) })} className="min-h-[40px] w-full rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white">
                  <option value={7}>Last 7 Days</option>
                  <option value={30}>Last 30 Days</option>
                  <option value={90}>Last 90 Days</option>
                </select>
              </div>
              <button type="submit" className="min-h-[40px] w-full rounded-xl bg-emerald-500 text-xs font-bold text-slate-950 hover:bg-emerald-400">
                Generate &amp; Save Snapshot
              </button>
            </form>

            <div className="space-y-3 lg:col-span-8">
              {reports.map((rep) => (
                <div key={rep.id} className="rounded-2xl border border-slate-800 bg-slate-900/75 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="text-sm font-bold text-white">{rep.report_title}</h3>
                      <p className="text-[11px] text-slate-400">
                        Window: {rep.period_days} day(s) · Generated {formatUtc(rep.created_at)}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDownloadCsv(rep.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-bold text-emerald-200 hover:bg-emerald-500/25"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      Download CSV
                    </button>
                  </div>
                  <div className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
                    <div className="rounded-lg bg-slate-950 p-2.5"><span className="block text-slate-400">Alerts</span><strong className="text-white">{rep.summary?.total_alerts ?? 0}</strong></div>
                    <div className="rounded-lg bg-slate-950 p-2.5"><span className="block text-slate-400">Incidents</span><strong className="text-amber-300">{rep.summary?.correlated_incidents ?? 0}</strong></div>
                    <div className="rounded-lg bg-slate-950 p-2.5"><span className="block text-slate-400">Resolved</span><strong className="text-emerald-300">{rep.summary?.resolved_incidents ?? 0}</strong></div>
                    <div className="rounded-lg bg-slate-950 p-2.5"><span className="block text-slate-400">Phishing Blocked</span><strong className="text-rose-300">{rep.summary?.dangerous_phishing_blocked ?? 0}</strong></div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* FULL SYSTEM AUDIT LOG */}
      {tab === 'audit' && (
        <section className="space-y-4">
          <div className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
            <select
              aria-label="Filter audit logs by actor role"
              value={auditRoleFilter}
              onChange={(e) => setAuditRoleFilter(e.target.value)}
              className="min-h-[38px] rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white"
            >
              <option value="">All Roles</option>
              <option value="admin">Admin</option>
              <option value="analyst">Analyst</option>
              <option value="user">User</option>
            </select>
            <input
              type="search"
              aria-label="Search audit log"
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              placeholder="Search actor, action, rule change..."
              className="min-h-[38px] flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-white placeholder-slate-500"
            />
          </div>

          <div tabIndex={0} role="region" aria-label="Full system audit trail" className="soc-table-wrap">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400 uppercase">
                <tr>
                  <th scope="col" className="px-4 py-3">Timestamp</th>
                  <th scope="col" className="px-4 py-3">User &amp; Role</th>
                  <th scope="col" className="px-4 py-3">Action</th>
                  <th scope="col" className="px-4 py-3">Resource</th>
                  <th scope="col" className="px-4 py-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {auditLogs.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-800/40">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-400">{formatUtc(a.created_at)}</td>
                    <td className="px-4 py-3 font-semibold text-white">{a.actor_username} <span className="text-emerald-400">({a.actor_role})</span></td>
                    <td className="px-4 py-3 font-mono text-cyan-300">{a.action}</td>
                    <td className="px-4 py-3 font-mono text-slate-300">{a.resource_type}#{a.resource_id}</td>
                    <td className="px-4 py-3 text-slate-300">{a.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </AppShell>
  );
}
