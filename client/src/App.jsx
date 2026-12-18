import { useEffect, useState } from "react";

const API_BASE = 'http://localhost:5000/api';

const QUICK_USERS = [
  { label: 'Viewer (Limited)', email: 'viewer@guardgate.io', password: 'Password123!' },
  { label: 'Analyst (Read + Export)', email: 'analyst@guardgate.io', password: 'Password123!' },
  { label: 'Admin (Full + Policy)', email: 'admin@guardgate.io', password: 'Password123!' },
];

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('gg_token') || '');
  const[user, setUser] = useState(() => {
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

  function authHeader(){
    return {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };
  }

  async function loginWith(targetEmail, targetPassword){
    setFeedback(null);
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json'},
      body: JSON.stringify({email: targetEmail, password: targetPassword}),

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
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6">
      
    </div>
  );
}