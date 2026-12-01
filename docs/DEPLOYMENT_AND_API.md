# CyberShield AI — API Reference & Deployment Guide

## 1. Backend REST API Reference

All endpoints except `/api/health`, `/api/auth/register`, and `/api/auth/login` require `Authorization: Bearer <jwt_token>`.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Service status & loaded ML bundle readiness |
| `POST` | `/api/auth/register` | Register Security Analyst account & return JWT |
| `POST` | `/api/auth/login` | Authenticate username/email & return JWT |
| `GET` | `/api/auth/me` | Current authenticated operator profile |
| `GET` | `/api/dashboard/stats` | SOC KPIs, timelines, severity, incidents, live stream |
| `POST` | `/api/dashboard/replay-event` | Replay benchmark records through ML pipeline (`dataset_replay`) |
| `POST` | `/api/network/upload` | Validate CSV upload & return preview + schema check |
| `POST` | `/api/network/analyze` | Run Random Forest / XGBoost + SHAP on uploaded CSV |
| `GET` | `/api/network/samples/{profile}` | Download sample `cicids2017`, `unsw_nb15`, or `anomaly` CSV |
| `POST` | `/api/phishing/scan` | Static lexical phishing classification + uncertainty notice |
| `POST` | `/api/anomaly/detect` | Isolation Forest scoring on `upload_id` or JSON records |
| `POST` | `/api/anomaly/upload-detect` | Upload CSV directly and run Isolation Forest anomaly scoring |
| `GET` | `/api/threats` | Threat intelligence indicators, suspicious IPs & timelines |
| `GET` | `/api/alerts` | List & filter security alerts |
| `PATCH` | `/api/alerts/{id}` | Update alert status (`New`, `Investigating`, `Resolved`) & notes |
| `GET` | `/api/history` | Paginated/filtered ML prediction history |
| `GET` | `/api/models/metrics` | Evaluated model metrics, confusion matrices & SHAP importances |
| `GET` | `/api/analytics` | Date/category/severity filtered security analytics |
| `GET` | `/api/audit-logs` | Security audit log ledger |

---

## 2. Production Deployment

### Database (Hosted MySQL — Railway / Aiven / AWS RDS)
1. Provision a MySQL 8.0 instance and create database `cybershield_db`.
2. Execute `backend/app/database/schema.sql` (or allow FastAPI startup `init_database()` to create tables & sync ML metrics).
3. Copy the connection URI in SQLAlchemy format:
   `mysql+pymysql://<user>:<password>@<host>:<port>/cybershield_db?charset=utf8mb4`

### Backend (Render)
1. Connect repository with root directory `cybershield-ai/backend` (or deploy using `backend/render.yaml`).
2. Build Command: `pip install -r requirements.txt && python ml/training/train_all.py`
3. Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
4. Set Environment Variables:
   - `DATABASE_URL` = Hosted MySQL SQLAlchemy URI
   - `JWT_SECRET_KEY` = Strong 64-char random secret
   - `CORS_ORIGINS` = `https://<your-vercel-domain>.vercel.app`
   - `APP_ENV` = `production`

### Frontend (Vercel)
1. Import repository in Vercel and set **Root Directory** to `cybershield-ai/frontend`.
2. Build Command: `npm run build` | Output Directory: `dist` (`vercel.json` handles SPA rewrites).
3. Set Environment Variable:
   - `VITE_API_BASE_URL` = `https://<your-render-backend>.onrender.com`
