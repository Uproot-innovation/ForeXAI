# ForeXAI

Explainable deep learning for insider threat detection and forensic log investigation, using
dual SHAP + LIME attribution. See `ForeXAI_Study_Guide.pdf` for a full project write-up.

## Requirements

- [Node.js](https://nodejs.org) 18+
- [Python](https://python.org) 3.10+ on `PATH` (Windows: the `py` launcher also works)

## Run it — 3 commands

```bash
npm install              # installs the frontend AND sets up the backend (Python venv + deps)
cd frontend && npm run dev   # → http://localhost:5173
cd backend  && npm run dev   # → http://127.0.0.1:8000  (run in a second terminal)
```

That's it — open **http://localhost:5173**.

### What each command does

- **`npm install`** (repo root) installs the frontend's `node_modules`, then creates a
  project-local Python virtual environment at `backend/.venv` and installs every backend
  dependency into it (FastAPI, PyTorch, SHAP, LIME, scikit-learn, …) from
  `backend/requirements.txt`. Safe to re-run any time.
- **`cd frontend && npm run dev`** starts the Vite dev server on port `5173`. It proxies
  `/api/*` requests to `127.0.0.1:8000`, so the frontend and backend can run in separate
  terminals without a CORS setup.
- **`cd backend && npm run dev`** starts the backend. The first time it runs, if no trained
  model exists yet in `backend/artifacts/`, it automatically runs the full pipeline
  (`python -m forexai.main`) to train the model and generate every artifact the UI needs —
  this can take a few minutes. On every run after that, artifacts already exist, so it skips
  straight to starting the API (`uvicorn forexai.api:app --reload --port 8000`).

### Re-training the model manually

Artifacts are already committed under `backend/artifacts/`, so retraining is optional. To force
a fresh run (new synthetic data, different hyperparameters, or after dropping real CERT CSVs
into `backend/data/raw/`):

```bash
cd backend
.venv/Scripts/python -m forexai.main   # Windows
.venv/bin/python3 -m forexai.main      # macOS/Linux
```

Or delete `backend/artifacts/model.pt` and run `npm run dev` again — it will retrain automatically.

## Project layout

```
frontend/   React 19 + TypeScript console (Dashboard, Detection, User Risk, Report)
backend/    FastAPI + PyTorch pipeline (data → model → SHAP/LIME → forensic report)
```
