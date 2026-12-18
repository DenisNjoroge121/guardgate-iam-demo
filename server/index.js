const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { randomUUID } = require('node:crypto');

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = 'guardgate-demo-secret-key-2026';
const DEMO_OTP = '123456';

const users = [
    {id: 1, name: 'Alice Wanjiku', email: 'viewer@guardgate.io', password: 'Password123!', role: "Viewer"},
    {id: 2, name: 'Bob Kamau', email: 'analyst@guardgate.io', password: 'Password123!', role: "Analyst"},
    {id: 3, name: 'Charlie Mwangi', email: 'admin@guardgate.io', password: 'Password123!', role: "Admin"}
];

const sensitiveRecords = [
    { id: 'CUST-101', name: 'Amina Hassan', nationalId: '3298****', accountBalance: 'KES 450,000', riskTier: 'Low' },
    { id: 'CUST-102', name: 'Kevin Mwangi', nationalId: '2911****', accountBalance: 'KES 1,820,000', riskTier: 'High' },
    { id: 'CUST-103', name: 'Grace Mutua', nationalId: '3540****', accountBalance: 'KES 620,500', riskTier: 'Medium' },

];

let securityPolicy = {
    mfaRequiredForExport: true,
    sessionTimeoutMinutes: 15,
    alertThresholdDenials: 3,
};

const mfaVerifiedUntil = new Map(); // Store MFA verification timestamps per session
const sessionLastActivity = new Map();

const auditLogs = [
    {
        id: 1,
        timestamp: new Date().toISOString(),
        userEmail: 'system@guardgate.io',
        role: 'System',
        action: 'POLICY_ENGINE_INITIALIZED',
        status: 'ALLOWED',
        details: 'RBAC & Step-UP MFA enforcement active',
    },
];

function getIbmPillar(action) {
  if (action.includes('LOGIN') || action.includes('MFA') || action.includes('POLICY')) {
    return 'IBM Verify';
  }
  if (action.includes('RECORD') || action.includes('EXPORT')) {
    return 'IBM Guardium';
  }
  return 'IBM QRadar SIEM';
}

// Helper to record security events
function logEvent({ userEmail, role, action, status, details }) {
  const entry = {
    id: auditLogs.length + 1,
    timestamp: new Date().toISOString(),
    userEmail,
    role,
    action,
    ibmPillar: getIbmPillar(action),
    status, // 'ALLOWED' | 'DENIED' | 'ALERT'
    details,
  };
  auditLogs.unshift(entry);

  // Anomaly check: 3+ denials by the same user
  if (status === 'DENIED') {
    const userDenials = auditLogs.filter(
      (l) => l.userEmail === userEmail && l.status === 'DENIED'
    ).length;
    if (userDenials >= securityPolicy.alertThresholdDenials) {
      auditLogs.unshift({
        id: auditLogs.length + 1,
        timestamp: new Date().toISOString(),
        userEmail,
        role,
        action: 'BRUTE_FORCE_OR_PRIVILEGE_ABUSE_ALERT',
        ibmPillar: 'IBM QRadar SIEM',
        status: 'ALERT',
        details: `Threshold reached: ${userDenials} denied attempts detected for ${userEmail}`,
      });
    }
  }
}

//Auth & Security middleware
function authenticate(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader) {
        return res.status(401).json({ message: 'Missing token' });
    }

    const [scheme, token] = authHeader.split(' ');
    if (scheme !== 'Bearer' || !token) {
        return res.status(401).json({ message: 'Invalid authorization header' });
    }

    try {
        req.user = jwt.verify(token, JWT_SECRET);
        const { jti: sessionId } = req.user;
        const lastActivity = sessionLastActivity.get(sessionId);
        const timeoutMs = securityPolicy.sessionTimeoutMinutes * 60 * 1000;

        if (!lastActivity || Date.now() - lastActivity > timeoutMs) {
            sessionLastActivity.delete(sessionId);
            mfaVerifiedUntil.delete(sessionId);
            return res.status(401).json({ message: 'Session timed out. Please sign in again.' });
        }

        sessionLastActivity.set(sessionId, Date.now());
        next();
    } catch(err) {
        return res.status(401).json({message: 'Invalid or expired token'});
    }
}

function authorize(allowedRoles, actionName, requireMfa = false) {
    return (req, res, next) => {
        const { email, role, jti: sessionId } = req.user;

        //check role permission (RBAC)
        if (!allowedRoles.includes(role)) {
            logEvent({
                userEmail: email,
                role,
                action: actionName,
                status: 'DENIED',
                details: `Role '${role}' lacks permission (requires: ${allowedRoles.join(', ')})`,
            });
            return res.status(403).json({
                message: `Access Denied: Role '${role}' is not authorized for ${actionName}.`,
            });
        }

        //check step-up MFA if required
        if(requireMfa){
            const validUntil = mfaVerifiedUntil.get(sessionId) || 0;
            if (Date.now() > validUntil) {
                logEvent({
                    userEmail: email,
                    role,
                    action: actionName,
                    status: 'DENIED',
                    details: 'Step-up MFA verification required before executing sensitive action',
                });
                return res.status(428).json({
                    mfaRequired: true,
                    message: 'Step-Up MFA required. Please verify your 6-digit security code.'
                });
            }
        }

        logEvent({
            userEmail: email,
            role,
            action: actionName,
            status: 'ALLOWED',
            details: requireMfa ? 'Authorized with valid Step-Up MFA' : 'Authorized via RBAC',
        });

        next();
    };
}

// Routes

//login

app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;
    const user = users.find((u) => u.email === email && u.password === password);

    if (!user) {
        logEvent({
            userEmail: email || 'unknown',
            role: 'Unauthenticated',
            action: 'LOGIN_ATTEMPT',
            status: 'DENIED',
            details: 'Invalid email or password',
        });
        return res.status(401).json({message: 'Invalid email or password'})
    }

    const sessionId = randomUUID();
    const token = jwt.sign({
        id: user.id, name: user.name, email: user.email, role: user.role
    }, JWT_SECRET, { expiresIn: '2h', jwtid: sessionId });
    sessionLastActivity.set(sessionId, Date.now());

    logEvent({
        userEmail: user.email,
        role: user.role,
        action: 'LOGIN_SUCCESS',
        status: 'ALLOWED',
        details: 'Session established',
    });

    res.json({
        token,
        user: { id: user.id, name: user.name, email: user.email, role: user.role },
    });
});

// Step-Up MFA Verification
app.post('/api/mfa/verify', authenticate, (req, res) => {
  const { otp } = req.body;
  const { jti: sessionId, email, role } = req.user;

  if (otp !== DEMO_OTP) {
    logEvent({
      userEmail: email,
      role,
      action: 'STEP_UP_MFA_VERIFY',
      status: 'DENIED',
      details: 'Invalid 6-digit MFA code entered',
    });
    return res.status(401).json({ message: 'Invalid MFA code. Hint for demo: 123456' });
  }

  // Grant 5 minutes of elevated MFA session
  mfaVerifiedUntil.set(sessionId, Date.now() + 5 * 60 * 1000);

  logEvent({
    userEmail: email,
    role,
    action: 'STEP_UP_MFA_VERIFY',
    status: 'ALLOWED',
    details: 'Elevated MFA session granted for 5 minutes',
  });

  res.json({ message: 'MFA Verified', mfaVerified: true });
});

// Public Dashboard Summary (All Authenticated Roles)
app.get(
  '/api/dashboard/summary',
  authenticate,
  authorize(['Viewer', 'Analyst', 'Admin'], 'VIEW_PUBLIC_SUMMARY'),
  (req, res) => {
    res.json({
      totalCustomers: sensitiveRecords.length,
      totalAuditEvents: auditLogs.length,
      deniedAttempts: auditLogs.filter((l) => l.status === 'DENIED').length,
      activeAlerts: auditLogs.filter((l) => l.status === 'ALERT').length,
      policy: securityPolicy,
    });
  }
);

// Sensitive Records (Analyst & Admin only)
app.get(
  '/api/records',
  authenticate,
  authorize(['Analyst', 'Admin'], 'VIEW_SENSITIVE_RECORDS'),
  (req, res) => {
    res.json({ records: sensitiveRecords });
  }
);

// Export Sensitive Records (Analyst & Admin + Step-Up MFA required)
app.post(
  '/api/records/export',
  authenticate,
  authorize(['Analyst', 'Admin'], 'EXPORT_SENSITIVE_RECORDS', true),
  (req, res) => {
    res.json({
      message: 'Export authorized and generated.',
      exportedAt: new Date().toISOString(),
      data: sensitiveRecords,
    });
  }
);

// Update Security Policy (Admin ONLY + Step-Up MFA required)
app.put(
  '/api/policy',
  authenticate,
  authorize(['Admin'], 'UPDATE_SECURITY_POLICY', true),
  (req, res) => {
    const { sessionTimeoutMinutes, alertThresholdDenials } = req.body;
    if (sessionTimeoutMinutes) securityPolicy.sessionTimeoutMinutes = Number(sessionTimeoutMinutes);
    if (alertThresholdDenials) securityPolicy.alertThresholdDenials = Number(alertThresholdDenials);

    res.json({ message: 'Security policy updated.', policy: securityPolicy });
  }
);

// View Security Audit Logs (Analyst & Admin)
app.get(
  '/api/audit-logs',
  authenticate,
  authorize(['Analyst', 'Admin'], 'VIEW_AUDIT_LOGS'),
  (req, res) => {
    res.json({ logs: auditLogs });
  }
);

const PORT = 5000;
app.listen(PORT, () => {
  console.log(`GuardGate IAM Server running on http://localhost:${PORT}`);
});
