import { useEffect, useState } from 'react';
import { Globe, Link2, Mail, SearchCheck } from 'lucide-react';
import AppShell from '../components/AppShell';
import { StatusBadge, VerdictHeroCard, formatUtc } from '../components/UiPrimitives';
import { apiRequest } from '../lib/api';

const PRESETS = [
  {
    label: 'Safe Link (GitHub)',
    submission_type: 'url',
    target_value: 'https://github.com/scikit-learn/scikit-learn',
    email_subject: '',
    email_body: '',
  },
  {
    label: 'Fake Lookalike Domain',
    submission_type: 'domain',
    target_value: 'micros0ft-verify-login.tk',
    email_subject: '',
    email_body: '',
  },
  {
    label: 'Phishing Email Lure',
    submission_type: 'email',
    target_value: 'security-alert@paypa1-support.xyz',
    email_subject: 'URGENT: Account Suspended Within 24 Hours',
    email_body: 'Click http://paypa1-billing-update.xyz/verify-otp immediately to avoid account lock.',
  },
];

export default function UserPortalPage() {
  const [subType, setSubType] = useState('url');
  const [targetValue, setTargetValue] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [emailBody, setEmailBody] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);

  async function loadHistory() {
    try {
      const rows = await apiRequest('/api/user/submissions');
      setHistory(rows || []);
    } catch {
      /* ignore initial error */
    }
  }

  useEffect(() => {
    loadHistory();
  }, []);

  function applyPreset(p) {
    setSubType(p.submission_type);
    setTargetValue(p.target_value);
    setEmailSubject(p.email_subject);
    setEmailBody(p.email_body);
    setError('');
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      const res = await apiRequest('/api/user/phishing-check', {
        method: 'POST',
        body: JSON.stringify({
          submission_type: subType,
          target_value: targetValue.trim(),
          email_subject: emailSubject.trim(),
          email_body: emailBody.trim(),
        }),
      });
      setResult(res);
      await loadHistory();
    } catch (err) {
      setError(err.message || 'Scan failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <AppShell
      title="Phishing, Link & Domain Safety Checker"
      subtitle="Submit any suspicious link, domain name, or email message to check whether it is safe or dangerous in real time."
    >
      <div className="grid gap-6 lg:grid-cols-12">
        <section className="rounded-2xl border border-slate-800 bg-slate-900/75 p-6 lg:col-span-6">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-lg font-bold text-white">Submit Suspicious Artifact</h2>
            <div className="flex flex-wrap gap-1.5">
              {PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => applyPreset(p)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-200"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div role="radiogroup" aria-label="Submission type" className="grid grid-cols-3 gap-2">
              {[
                { key: 'url', label: 'Suspicious URL', icon: Link2 },
                { key: 'domain', label: 'Domain Name', icon: Globe },
                { key: 'email', label: 'Email Content', icon: Mail },
              ].map((opt) => {
                const Icon = opt.icon;
                const active = subType === opt.key;
                return (
                  <button
                    key={opt.key}
                    type="button"
                    onClick={() => setSubType(opt.key)}
                    className={`flex min-h-[42px] items-center justify-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-semibold transition ${
                      active
                        ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200'
                        : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-white'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                    {opt.label}
                  </button>
                );
              })}
            </div>

            <div>
              <label htmlFor="target-input" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-300">
                {subType === 'email' ? 'Sender Email or Embedded Link *' : subType === 'domain' ? 'Domain Name *' : 'URL to Inspect *'}
              </label>
              <input
                id="target-input"
                type="text"
                required
                minLength={3}
                value={targetValue}
                onChange={(e) => setTargetValue(e.target.value)}
                placeholder={
                  subType === 'domain'
                    ? 'e.g. micros0ft-verify.tk'
                    : subType === 'email'
                    ? 'e.g. alert@paypa1-support.xyz'
                    : 'e.g. https://example.com/login'
                }
                className="min-h-[44px] w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 font-mono text-sm text-white placeholder-slate-500"
              />
            </div>

            {subType === 'email' && (
              <>
                <div>
                  <label htmlFor="email-subject" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-300">
                    Email Subject
                  </label>
                  <input
                    id="email-subject"
                    type="text"
                    value={emailSubject}
                    onChange={(e) => setEmailSubject(e.target.value)}
                    placeholder="e.g. URGENT: Verify your password now"
                    className="min-h-[44px] w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 text-sm text-white placeholder-slate-500"
                  />
                </div>
                <div>
                  <label htmlFor="email-body" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-slate-300">
                    Email Body Snippet
                  </label>
                  <textarea
                    id="email-body"
                    rows={3}
                    value={emailBody}
                    onChange={(e) => setEmailBody(e.target.value)}
                    placeholder="Paste suspicious email message text or links here..."
                    className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 text-sm text-white placeholder-slate-500"
                  />
                </div>
              </>
            )}

            {error && (
              <div role="alert" className="rounded-xl border border-rose-500/40 bg-rose-500/15 px-3.5 py-2.5 text-sm text-rose-200">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-sm font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-60"
            >
              <SearchCheck className="h-4 w-4" aria-hidden="true" />
              {loading ? 'Analyzing with Phishing AI…' : 'Check Safety Now'}
            </button>
          </form>
        </section>

        <section className="space-y-4 lg:col-span-6">
          {result ? (
            <VerdictHeroCard result={result} />
          ) : (
            <div className="flex h-full min-h-[260px] flex-col items-center justify-center rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-6 text-center">
              <SearchCheck className="mb-3 h-9 w-9 text-emerald-400/75" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">Ready to Analyze Links, Domains &amp; Emails</h2>
              <p className="mt-1 max-w-sm text-xs text-slate-400">
                Results explain lookalike brand impersonation, risky TLDs, urgency lures, and link directly into AegisAI SOC correlation if dangerous.
              </p>
            </div>
          )}
        </section>
      </div>

      {/* Submission History */}
      <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
        <h2 className="mb-3 text-base font-bold text-white">My Recent Safety Checks ({history.length})</h2>
        <div tabIndex={0} role="region" aria-label="My recent phishing submissions" className="soc-table-wrap">
          <table className="w-full border-collapse text-left text-sm">
            <thead className="border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <tr>
                <th scope="col" className="px-4 py-3">Type</th>
                <th scope="col" className="px-4 py-3">Target</th>
                <th scope="col" className="px-4 py-3">Verdict</th>
                <th scope="col" className="px-4 py-3">Risk</th>
                <th scope="col" className="px-4 py-3">Top Reason</th>
                <th scope="col" className="px-4 py-3">Checked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-xs text-slate-400">
                    No checks submitted by your account yet.
                  </td>
                </tr>
              ) : (
                history.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3 font-mono text-xs uppercase text-slate-300">{item.submission_type}</td>
                    <td className="max-w-xs truncate px-4 py-3 font-mono text-xs text-white" title={item.target_value}>
                      {item.target_value}
                    </td>
                    <td className="px-4 py-3"><StatusBadge status={item.verdict} /></td>
                    <td className="tabular-nums px-4 py-3 font-bold text-slate-200">{item.risk_score}/100</td>
                    <td className="max-w-md px-4 py-3 text-xs text-slate-300">{item.reasons?.[0] || '—'}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-400">{formatUtc(item.created_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </AppShell>
  );
}
