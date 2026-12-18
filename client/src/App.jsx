import { useEffect, useState } from 'react';

const API_BASE = 'http://localhost:5000/api';

const QUICK_USERS = [
  { label: 'Viewer (Limited)', email: 'viewer@guardgate.io', password: 'Password123!' },
  { label: 'Analyst (Read + Export)', email: 'analyst@guardgate.io', password: 'Password123!' },
  { label: 'Admin (Full + Policy)', email: 'admin@guardgate.io', password: 'Password123!' },
];

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('gg_token') || '');
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('gg_user');
    return saved ? JSON.parse(saved) : null;
  });

  const [email, setEmail] = useState('viewer@guardgate.io');
  const [password, setPassword] = useState('Password123!');

  const [summary, setSummary] = useState(null);
  const [records, setRecords] = useState([]);
  const [logs, setLogs] = useState([]);
  const [feedback, setFeedback] = useState(null);

  // Step-Up MFA modal state
  const [mfaOpen, setMfaOpen] = useState(false);
  const [otp, setOtp] = useState('123456');
  const [pendingAction, setPendingAction] = useState(null);

  // Policy form state
  const [timeoutMin, setTimeoutMin] = useState(15);
  const [threshold, setThreshold] = useState(3);

  const [logFilter, setLogFilter] = useState('ALL');
  const [logSearch, setLogSearch] = useState('');

  function authHeaders() {
    return {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };
  }

  async function loginWith(targetEmail, targetPassword) {
    setFeedback(null);
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: targetEmail, password: targetPassword }),
    });
    const data = await res.json();
    if (!res.ok) {
      setFeedback({ type: 'error', text: data.message });
      return;
    }
    localStorage.setItem('gg_token', data.token);
    localStorage.setItem('gg_user', JSON.stringify(data.user));
    setToken(data.token);
    setUser(data.user);
    setEmail(targetEmail);
    setPassword(targetPassword);
    setFeedback({ type: 'success', text: `Signed in as ${data.user.name} (${data.user.role})` });
  }

  function logout() {
    localStorage.removeItem('gg_token');
    localStorage.removeItem('gg_user');
    setToken('');
    setUser(null);
    setRecords([]);
    setLogs([]);
    setSummary(null);
  }

  async function refreshDashboard() {
    if (!token) return;

    const sumRes = await fetch(`${API_BASE}/dashboard/summary`, { headers: authHeaders() });
    if (sumRes.ok) {
      const sumData = await sumRes.json();
      setSummary(sumData);
      setTimeoutMin(sumData.policy.sessionTimeoutMinutes);
      setThreshold(sumData.policy.alertThresholdDenials);
    }

    const logRes = await fetch(`${API_BASE}/audit-logs`, { headers: authHeaders() });
    if (logRes.ok) {
      const logData = await logRes.json();
      setLogs(logData.logs);
    } else {
      setLogs([]);
    }
  }

  useEffect(() => {
    if (token) refreshDashboard();
  }, [token]);

  async function fetchSensitiveRecords() {
    setFeedback(null);
    const res = await fetch(`${API_BASE}/records`, { headers: authHeaders() });
    const data = await res.json();
    await refreshDashboard();

    if (!res.ok) {
      setRecords([]);
      setFeedback({ type: 'error', text: data.message });
      return;
    }
    setRecords(data.records);
    setFeedback({ type: 'success', text: `Loaded ${data.records.length} sensitive customer records.` });
  }

  async function exportRecords() {
    setFeedback(null);
    const res = await fetch(`${API_BASE}/records/export`, {
      method: 'POST',
      headers: authHeaders(),
    });
    const data = await res.json();
    await refreshDashboard();

    if (res.status === 428 && data.mfaRequired) {
      setPendingAction(() => exportRecords);
      setMfaOpen(true);
      setFeedback({ type: 'warn', text: data.message });
      return;
    }
    if (!res.ok) {
      setFeedback({ type: 'error', text: data.message });
      return;
    }
    setFeedback({ type: 'success', text: `${data.message} (${data.data.length} records exported)` });

    downloadCsv(data.data);
      setFeedback({
        type: 'success',
        text: `${data.message} Downloaded sensitive_customers_export.csv (${data.data.length} records).`,
      });
  }

  async function updatePolicy(e) {
    e.preventDefault();
    setFeedback(null);
    const res = await fetch(`${API_BASE}/policy`, {
      method: 'PUT',
      headers: authHeaders(),
      body: JSON.stringify({
        sessionTimeoutMinutes: timeoutMin,
        alertThresholdDenials: threshold,
      }),
    });
    const data = await res.json();
    await refreshDashboard();

    if (res.status === 428 && data.mfaRequired) {
      setPendingAction(() => () =>
        fetch(`${API_BASE}/policy`, {
          method: 'PUT',
          headers: authHeaders(),
          body: JSON.stringify({
            sessionTimeoutMinutes: timeoutMin,
            alertThresholdDenials: threshold,
          }),
        }).then(async (r) => {
          const d = await r.json();
          await refreshDashboard();
          setFeedback({
            type: r.ok ? 'success' : 'error',
            text: d.message,
          });
        })
      );
      setMfaOpen(true);
      setFeedback({ type: 'warn', text: data.message });
      return;
    }

    setFeedback({ type: res.ok ? 'success' : 'error', text: data.message });
  }

  async function submitMfa(e) {
    e.preventDefault();
    const res = await fetch(`${API_BASE}/mfa/verify`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ otp }),
    });
    const data = await res.json();
    await refreshDashboard();

    if (!res.ok) {
      setFeedback({ type: 'error', text: data.message });
      return;
    }

    setMfaOpen(false);
    setFeedback({ type: 'success', text: 'Step-Up MFA verified! Retrying protected action...' });
    if (pendingAction) {
      const actionToRun = pendingAction;
      setPendingAction(null);
      await actionToRun();
    }
  }

  function downloadCsv(rows) {
    const headers = ['ID', 'Customer Name', 'National ID', 'Account Balance', 'Risk Tier'];
    const csvLines = [
      headers.join(','),
      ...rows.map((r) =>
        [r.id, r.name, r.nationalId, r.accountBalance, r.riskTier]
          .map((val) => `"${String(val).replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([csvLines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', 'sensitive_customers_export.csv');
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  const filteredLogs = logs.filter((l) => {
    const matchesStatus = logFilter === 'ALL' || l.status === logFilter;
    const q = logSearch.toLowerCase();
    const matchesSearch =
      !q ||
      l.userEmail.toLowerCase().includes(q) ||
      l.action.toLowerCase().includes(q) ||
      (l.ibmPillar || '').toLowerCase().includes(q) ||
      l.details.toLowerCase().includes(q);
    return matchesStatus && matchesSearch;
  });

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6">
      <div className="max-w-6xl mx-auto space-y-6">
        {/* Header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white">
              GuardGate IAM &amp; Security Audit Portal
            </h1>
            <p className="text-sm text-slate-400">
              RBAC Enforcement, Step-Up MFA &amp; Activity Monitoring Demo
            </p>
          </div>
          {user && (
            <div className="flex items-center gap-3">
              <span className="px-3 py-1 rounded-full text-xs font-semibold bg-indigo-500/20 text-indigo-300 border border-indigo-500/40">
                {user.name} · {user.role}
              </span>
              <button
                onClick={logout}
                className="px-3 py-1.5 rounded-lg text-sm bg-slate-800 hover:bg-slate-700 cursor-pointer"
              >
                Sign Out
              </button>
            </div>
          )}
        </header>

        {/* Feedback Banner */}
        {feedback && (
          <div
            className={`p-3.5 rounded-lg border text-sm ${
              feedback.type === 'success'
                ? 'bg-emerald-950/60 border-emerald-700 text-emerald-200'
                : feedback.type === 'warn'
                ? 'bg-amber-950/60 border-amber-700 text-amber-200'
                : 'bg-rose-950/60 border-rose-700 text-rose-200'
            }`}
          >
            {feedback.text}
          </div>
        )}

        {/* Quick Role Switcher */}
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
              Quick Demo Role Switcher (Password: Password123!)
            </h2>
            <div className="flex flex-wrap gap-2">
              {QUICK_USERS.map((u) => (
                <button
                  key={u.email}
                  onClick={() => loginWith(u.email, u.password)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-indigo-600 transition cursor-pointer"
                >
                  {u.label}
                </button>
              ))}
            </div>
          </div>

          {!token && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                loginWith(email, password);
              }}
              className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2"
            >
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Email"
                className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
              />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password"
                className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
              />
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium cursor-pointer"
              >
                Sign In
              </button>
            </form>
          )}
        </section>

        {token && summary && (
          <>
            {/* Metrics Row */}
            <section className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">Protected Records</div>
                <div className="text-2xl font-bold mt-1">{summary.totalCustomers}</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">Total Audit Events</div>
                <div className="text-2xl font-bold mt-1">{summary.totalAuditEvents}</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">Denied Attempts</div>
                <div className="text-2xl font-bold mt-1 text-rose-400">{summary.deniedAttempts}</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">Active Anomaly Alerts</div>
                <div className="text-2xl font-bold mt-1 text-amber-400">{summary.activeAlerts}</div>
              </div>
            </section>

            {/* Protected Actions + Policy Panel */}
            <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
                <h2 className="font-semibold text-lg">Protected Resource Actions</h2>
                <p className="text-xs text-slate-400">
                  Test how Viewer, Analyst, and Admin behave—and how Step-Up MFA protects exports.
                </p>
                <div className="flex flex-wrap gap-3">
                  <button
                    onClick={fetchSensitiveRecords}
                    className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm font-medium cursor-pointer"
                  >
                    View Sensitive Records
                  </button>
                  <button
                    onClick={exportRecords}
                    className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium cursor-pointer"
                  >
                    Export Records (Step-Up MFA)
                  </button>
                  <button
                    onClick={refreshDashboard}
                    className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm font-medium cursor-pointer"
                  >
                    Refresh Logs
                  </button>
                </div>

                {records.length > 0 && (
                  <div className="overflow-x-auto pt-2">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-400">
                          <th className="py-2 pr-3">ID</th>
                          <th className="py-2 pr-3">Customer</th>
                          <th className="py-2 pr-3">Balance</th>
                          <th className="py-2">Risk</th>
                        </tr>
                      </thead>
                      <tbody>
                        {records.map((r) => (
                          <tr key={r.id} className="border-b border-slate-800/60">
                            <td className="py-2 pr-3 font-mono">{r.id}</td>
                            <td className="py-2 pr-3">{r.name}</td>
                            <td className="py-2 pr-3">{r.accountBalance}</td>
                            <td className="py-2">{r.riskTier}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
                <h2 className="font-semibold text-lg">Security Policy (Admin + Step-Up MFA)</h2>
                <form onSubmit={updatePolicy} className="space-y-3">
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">
                      Session Timeout (minutes)
                    </label>
                    <input
                      type="number"
                      min="1"
                      max="120"
                      value={timeoutMin}
                      onChange={(e) => setTimeoutMin(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">
                      Alert Threshold (consecutive/total denials before alert)
                    </label>
                    <input
                      type="number"
                      min="1"
                      max="20"
                      value={threshold}
                      onChange={(e) => setThreshold(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
                    />
                  </div>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-medium cursor-pointer"
                  >
                    Save Security Policy
                  </button>
                </form>
              </div>
            </section>

            {/* Audit Log Table */}
            <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-semibold text-lg">Security Audit &amp; Activity Log</h2>
                <div className="flex flex-wrap items-center gap-2">
                  {['ALL', 'ALLOWED', 'DENIED', 'ALERT'].map((status) => (
                    <button
                      key={status}
                      onClick={() => setLogFilter(status)}
                      className={`px-3 py-1 rounded-full text-xs font-semibold cursor-pointer transition ${
                        logFilter === status
                          ? 'bg-indigo-600 text-white'
                          : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                      }`}
                    >
                      {status}
                    </button>
                  ))}
                  <input
                    type="text"
                    value={logSearch}
                    onChange={(e) => setLogSearch(e.target.value)}
                    placeholder="Search user, action, pillar..."
                    className="px-3 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs w-52"
                  />
                </div>
              </div>

              {filteredLogs.length === 0 ? (
                <p className="text-xs text-slate-400">
                  No matching audit events found (or audit log stream is restricted for your current role).
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 pr-3">Time</th>
                        <th className="py-2 pr-3">User</th>
                        <th className="py-2 pr-3">Role</th>
                        <th className="py-2 pr-3">Action</th>
                        <th className="py-2 pr-3">IBM Pillar</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2">Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredLogs.map((l) => (
                        <tr key={l.id} className="border-b border-slate-800/60">
                          <td className="py-2 pr-3 font-mono text-slate-400">
                            {new Date(l.timestamp).toLocaleTimeString()}
                          </td>
                          <td className="py-2 pr-3">{l.userEmail}</td>
                          <td className="py-2 pr-3">{l.role}</td>
                          <td className="py-2 pr-3 font-mono">{l.action}</td>
                          <td className="py-2 pr-3">
                            <span className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30 whitespace-nowrap">
                              {l.ibmPillar || 'IBM QRadar SIEM'}
                            </span>
                          </td>
                          <td className="py-2 pr-3">
                            <span
                              className={`px-2 py-0.5 rounded font-semibold ${
                                l.status === 'ALLOWED'
                                  ? 'bg-emerald-500/20 text-emerald-300'
                                  : l.status === 'ALERT'
                                  ? 'bg-amber-500/20 text-amber-300'
                                  : 'bg-rose-500/20 text-rose-300'
                              }`}
                            >
                              {l.status}
                            </span>
                          </td>
                          <td className="py-2 text-slate-300">{l.details}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}

        {/* Step-Up MFA Modal */}
        {mfaOpen && (
          <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
            <div className="bg-slate-900 border border-slate-700 rounded-xl p-6 max-w-sm w-full space-y-4">
              <h3 className="text-lg font-semibold">Step-Up MFA Verification</h3>
              <p className="text-xs text-slate-400">
                Enter your 6-digit one-time code to continue. Demo code:{' '}
                <span className="font-mono text-indigo-300">123456</span>
              </p>
              <form onSubmit={submitMfa} className="space-y-3">
                <input
                  type="text"
                  maxLength={6}
                  value={otp}
                  onChange={(e) => setOtp(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono text-center tracking-widest text-lg"
                />
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setMfaOpen(false);
                      setPendingAction(null);
                    }}
                    className="px-3 py-1.5 rounded-lg text-sm bg-slate-800 hover:bg-slate-700 cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-lg text-sm bg-indigo-600 hover:bg-indigo-500 font-medium cursor-pointer"
                  >
                    Verify &amp; Continue
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

