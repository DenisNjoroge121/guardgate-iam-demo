# GuardGate IAM & Security Audit Portal

A lightweight, full-stack Identity & Access Management (IAM) and Security Activity Monitoring prototype built for the **MC Studio — IBM Technology Training Curriculum v2.0 (Cybersecurity Pathway)**.

GuardGate demonstrates zero-trust access controls—combining **JWT authentication**, **Role-Based Access Control (RBAC)**, **time-bound Step-Up MFA**, **real-time audit logging**, and **threshold-based anomaly alerting**—in a clean, interactive web dashboard.

---

## IBM Cybersecurity Pathway Alignment

| IBM Security Pillar | Pathway Focus | GuardGate Implementation |
| :--- | :--- | :--- |
| **IBM Verify** | Identity & Access Management (IAM) | JWT session handling, 3-tier RBAC (`Viewer`, `Analyst`, `Admin`), and 6-digit Step-Up MFA verification (`POST /api/mfa/verify`). |
| **IBM Guardium** | Data Security & Activity Monitoring | Protected sensitive customer PII endpoints (`GET /api/records`), MFA-gated CSV export (`POST /api/records/export`), and full access audit trails. |
| **IBM QRadar SIEM** | Threat Detection & Incident Triage | Structured security event stream with `ALLOWED` / `DENIED` / `ALERT` tagging, status filtering, search, and automated `BRUTE_FORCE_OR_PRIVILEGE_ABUSE_ALERT` generation when repeated denials hit the configured threshold. |

---

## Features

- **Quick Demo Role Switcher:** Switch instantly between `Viewer`, `Analyst`, and `Admin` roles to demonstrate least-privilege enforcement.
- **Role-Based Access Control (RBAC):** Server-side middleware enforces permissions and returns `HTTP 403 Forbidden` for unauthorized actions.
- **Step-Up MFA Protection:** High-risk operations (exporting sensitive records, updating security policies) return `HTTP 428 Precondition Required` and prompt a 6-digit OTP modal before elevating the session for 5 minutes and automatically retrying the request.
- **Real CSV Data Export:** Upon successful Step-Up MFA verification, downloads `sensitive_customers_export.csv`.
- **Real-Time Audit Log & Anomaly Detection:** Every action is tagged with its IBM pillar, filterable by status (`ALL`, `ALLOWED`, `DENIED`, `ALERT`), and searchable by user, action, or pillar. Reaching the configured denial threshold triggers a high-priority `ALERT`.

---

## Tech Stack

- **Frontend:** React (Vite), Tailwind CSS
- **Backend:** Node.js, Express.js, `jsonwebtoken`, `cors`
- **Storage:** In-memory seed store (zero database setup required for instant demos)

---

## Getting Started

### Prerequisites
- Node.js (v18+ recommended)
- npm

### 1. Start the Backend API (`server`)

```bash
cd server
npm install
node index.js
```

The API will run at `http://localhost:5000`.

### 2. Start the Frontend (`client`)

In a separate terminal:

```bash
cd client
npm install
npm run dev
```

Open the local Vite URL printed in your terminal (typically `http://localhost:5173`).

---

## Demo Credentials

All demo accounts share the same password for quick switching during presentations:

- **Password:** `Password123!`
- **Step-Up MFA Demo Code:** `123456`

| Name | Email | Role | Access Level |
| :--- | :--- | :--- | :--- |
| Alice Wanjiku | `viewer@guardgate.io` | `Viewer` | Public summary only |
| Brian Omondi | `analyst@guardgate.io` | `Analyst` | Summary, view/export sensitive records (MFA required for export), view audit logs |
| Denis Admin | `admin@guardgate.io` | `Admin` | Full access including security policy updates (MFA required) |

---

## Access Control Matrix

| Action | Endpoint | `Viewer` | `Analyst` | `Admin` | Step-Up MFA? |
| :--- | :--- | :---: | :---: | :---: | :---: |
| View Public Summary | `GET /api/dashboard/summary` | Allowed | Allowed | Allowed | No |
| View Sensitive Records | `GET /api/records` | Denied (`403`) | Allowed | Allowed | No |
| Export Sensitive Records (CSV) | `POST /api/records/export` | Denied (`403`) | Allowed | Allowed | **Yes (`428`)** |
| Update Security Policy | `PUT /api/policy` | Denied (`403`) | Denied (`403`) | Allowed | **Yes (`428`)** |
| View Security Audit Logs | `GET /api/audit-logs` | Denied (`403`) | Allowed | Allowed | No |

---

## 5-Minute Live Demo Script

1. **Least-Privilege Denial (`Viewer`):** Sign in as **Viewer (Limited)** and click **View Sensitive Records**. Point out the `403 Forbidden` banner and the incremented **Denied Attempts** counter.
2. **Data Access & Step-Up MFA (`Analyst`):** Switch to **Analyst**, load sensitive records, then click **Export Records (Step-Up MFA)**. Show the OTP modal, submit `123456`, and show `sensitive_customers_export.csv` downloading automatically.
3. **Policy Management (`Admin`):** Switch to **Admin**, lower the **Alert Threshold** from `3` to `2`, save (completing Step-Up MFA with `123456`), and confirm the policy update event in the audit log.
4. **Anomaly Alerting (QRadar Concept):** Switch back to **Viewer**, click **View Sensitive Records** twice in a row, then return to **Admin** / **Analyst** and filter the Audit Log by **`ALERT`** to show the triggered `BRUTE_FORCE_OR_PRIVILEGE_ABUSE_ALERT`.

---

## Project Structure

```text
guardgate-iam-demo/
├── server/
│   ├── index.js          # Express API, JWT auth, RBAC, MFA & audit/anomaly engine
│   └── package.json
├── client/
│   ├── src/
│   │   ├── App.jsx       # React dashboard, role switcher, MFA modal, CSV export & log filters
│   │   └── index.css     # Tailwind CSS entry
│   └── package.json
└── README.md
```

---

## Note on Demo Security

This project uses an in-memory store, a hardcoded JWT secret, and a predictable OTP (`123456`) strictly for local educational demonstration. Before any production deployment, replace these with a persistent database, environment-managed secrets, hashed passwords (`bcrypt`/`argon2`), and a real TOTP/OIDC identity provider.