# CyberShield AI — Enterprise SOC & Threat Intelligence Platform

**CyberShield AI** is a full-stack, AI-powered Security Operations Center (SOC) platform for network intrusion detection, static phishing URL inspection, behavioral anomaly detection, threat intelligence aggregation, incident alert triage, and explainable ML model evaluation.

Built as a B.Tech Computer Science final-year project with an enterprise SOC command-center UI, a Python **FastAPI** backend, **MySQL (`cybershield_db`) + SQLAlchemy** persistence, and real **Scikit-learn, XGBoost, Isolation Forest, and SHAP** pipelines.

---

## Key Features

- **SOC Command Center (`Overview`)**
  - Real-time KPIs: Total Network Events, Threats Detected, Critical Threats, Suspicious IP Events, Phishing URLs Detected, and dynamic Security Risk Score.
  - Interactive visualizations (Threat Activity Over Time, Attack Category Distribution, Network Traffic Volume & Packets, Severity Breakdown, Model Prediction Confidence).
  - Live / replayed telemetry feed with explicit source provenance tags (`dataset_replay`, `uploaded_csv`, `user_input`).
- **Network Intrusion Detection (`CICIDS2017` & `UNSW-NB15`)**
  - CSV upload, schema validation, dataset preview, and automated preprocessing (missing value imputation, duplicate removal, categorical One-Hot Encoding, StandardScaler, `SelectFromModel` feature selection).
  - **Random Forest** & **XGBoost** multi-class inference restricted strictly to dataset-supported categories (`Benign`, `DoS`, `DDoS`, `PortScan`, `Brute Force`, `Botnet`, `Web Attack` for CICIDS2017; `Normal`, `Generic`, `Exploits`, `Fuzzers`, `DoS`, `Reconnaissance`, `Backdoor` for UNSW-NB15).
  - Per-flow **SHAP** contributing features, defensive playbooks, severity/category filtering, and downloadable CSV reports.
- **Static Phishing URL Scanner**
  - Extracts 26 lexical and structural features (length, Shannon entropy, subdomains, raw IPv4 detection, HTTPS flag, suspicious lure tokens, punycode, TLD risk, shorteners) **without ever visiting or executing submitted URLs**.
  - Supports **XGBoost**, **Random Forest**, and **Logistic Regression** with per-prediction feature attribution and mandatory uncertainty warnings.
- **Behavioral Anomaly Detection**
  - Unsupervised **Isolation Forest** trained on baseline network telemetry (`packet_rate`, `byte_volume`, `duration`, `avg_packet_size`, `connection_frequency`, `syn_ack_ratio`, `failed_conn_ratio`) with scatter timelines and baseline z-score deviation explanations.
- **Threat Intelligence, Alert Management, Analytics & Model Performance**
  - Incident triage workflow (`New` → `Investigating` → `Resolved`) with analyst notes and audit trail logging.
  - Holdout evaluation dashboards showing real Accuracy, Precision, Recall, F1-Score, ROC-AUC, False Positive Rate, Confusion Matrices, and Global SHAP Importances.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, Framer Motion, Recharts, Lucide React, React Router, Axios |
| **Backend** | Python 3.13, FastAPI, Uvicorn, Pydantic v2, PyJWT, bcrypt |
| **Database** | MySQL 8.0 (`cybershield_db`), SQLAlchemy 2.0, PyMySQL |
| **Machine Learning** | Scikit-learn (Random Forest, Logistic Regression, Isolation Forest), XGBoost, SHAP, Pandas, NumPy, Joblib |

---

## Architecture

```mermaid
flowchart LR
    UI["React + Vite SOC UI (:5173)"] -->|"JWT Bearer + REST /api/*"| API["FastAPI Backend (:8000)"]
    API -->|"SQLAlchemy + PyMySQL"| DB[("MySQL 8.0: cybershield_db")]
    API -->|"Joblib Pipelines + SHAP"| ML["ML Inference Engine (RF, XGBoost, LR, Isolation Forest)"]
    ML -->|"Evaluation & Artifacts"| ART["ml/saved_models & evaluation_report.json"]
```

### Project Structure

```text
cybershield-ai/
├── frontend/
│   ├── src/
│   │   ├── components/         # Badges, StatCards, PageHeader
│   │   ├── hooks/              # AuthContext, ThemeContext
│   │   ├── layouts/            # Collapsible SOC Sidebar & Top Nav
│   │   ├── pages/              # 10 SOC views + Login/Register
│   │   ├── services/           # Typed Axios API client
│   │   └── types/              # TypeScript domain interfaces
│   ├── package.json
│   ├── vite.config.ts
│   └── vercel.json
├── backend/
│   ├── app/
│   │   ├── api/routes/         # auth, dashboard, network, phishing, anomaly, threats, alerts, analytics
│   │   ├── core/               # Settings, JWT & bcrypt security, logging
│   │   ├── database/           # SQLAlchemy session, schema.sql, seed.py
│   │   ├── models/             # 8 ORM tables
│   │   └── schemas/            # Pydantic request/response contracts
│   ├── ml/
│   │   ├── datasets/           # Benchmark & sample CSVs + prepare_datasets.py
│   │   ├── evaluation/         # Real holdout evaluation_report.json
│   │   ├── inference/          # CyberShieldInferenceEngine + SHAP
│   │   ├── preprocessing/      # Network & static URL feature pipelines
│   │   ├── saved_models/       # Serialized .joblib bundles
│   │   └── training/           # train_all.py
│   ├── tests/                  # Pytest integration suite
│   ├── main.py
│   ├── render.yaml
│   └── requirements.txt
├── docs/
│   └── DEPLOYMENT_AND_API.md
├── .env.example
└── .gitignore
```

---

## Setup Instructions

### 1. Configure Environment & MySQL (`cybershield_db`)

1. Copy `.env.example` to `.env` in `cybershield-ai/`:
   ```bash
   cp .env.example .env
   ```
2. Set `MYSQL_USER`, `MYSQL_PASSWORD`, and a strong `JWT_SECRET_KEY` in `.env` (leave `DATABASE_URL=` blank unless using a full URI override).
3. Ensure MySQL 8.0 is running; FastAPI automatically creates `cybershield_db`, all 8 tables, and initial seed data on startup (or run `mysql -u root -p < backend/app/database/schema.sql`).

### 2. Backend Setup & ML Training

```bash
cd backend
pip install -r requirements.txt

# Optional: retrain ML models (pre-trained .joblib bundles are already included)
python ml/training/train_all.py

# Start FastAPI
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

API documentation is available at `http://localhost:8000/docs`.

### 3. Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Default seeded accounts:
- **SOC Admin:** `admin` / `CyberAdmin@2026`
- **Security Analyst:** `analyst` / `Analyst@2026`

---

## Screenshots

| SOC View | Route | Description |
|---|---|---|
| **Command Center Overview** | `/` | Dark-navy glassmorphism SOC dashboard with KPIs, risk score, live replay stream & Recharts telemetry |
| **Network Intrusion Detection** | `/network-intrusion` | CSV upload, schema validator, XGBoost/RF predictions, SHAP feature drivers & CSV report export |
| **Phishing URL Scanner** | `/phishing-scanner` | Zero-execution static URL analyzer with 26 extracted lexical features & uncertainty notice |
| **Anomaly Detection** | `/anomaly-detection` | Isolation Forest scatter timeline & baseline z-score deviation breakdown |
| **Model Performance & SHAP** | `/models` | Cross-model Accuracy/F1/ROC-AUC comparisons, confusion matrices & SHAP global importances |
| **Threat Monitoring & Alerts** | `/monitoring` | Incident queue with `New` → `Investigating` → `Resolved` triage drawer |

*(Add captured UI screenshots under `docs/screenshots/` and embed them here before final submission.)*

---

## Documentation & Tests

- API & Deployment Guide: [docs/DEPLOYMENT_AND_API.md](docs/DEPLOYMENT_AND_API.md)
- Run Backend Tests:
  ```bash
  cd backend
  pytest -v tests/test_api_and_ml.py
  ```
