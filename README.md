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
  straight to starting the API (`uvicorn forexai.api:app --reload --port 8000 --host 0.0.0.0`).
  It binds `0.0.0.0`, not just `127.0.0.1`, so other devices on your network — e.g. a phone —
  can reach it too; see "Go live" below.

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

## Go live — test with a real device

Everything above scores the CERT/synthetic dataset. The **Live** tab in the app instead
scores real activity from devices you actually connect, in real time, through the same
trained model — proof the whole pipeline works end to end, not just on canned data. The
architecture supports any number of devices; this walkthrough connects two of your own to
show it.

1. Start the backend and frontend as usual (`npm run dev` in each). The backend now listens
   on `0.0.0.0:8000`, i.e. your whole local network, not just this PC.
2. **Desktop** — in a third terminal:
   ```bash
   cd backend
   .venv\Scripts\python live_agent\agent.py   # Windows
   ```
   It reports, in real time: session/logon activity, USB and other removable-drive connects,
   file activity in Desktop/Documents/Downloads (plus anything written to a connected drive),
   and browser history (Chrome and/or Edge, whichever you have) — all 11 non-email signals the
   model was trained on. It's pure standard library, so this one file can be copied to any
   other Windows machine and run there too, with no `pip install`. Stop it with Ctrl+C any time.
   The startup banner prints exactly which folders/browsers it found on your machine.

   **Email (optional, off by default).** To also report outbound-mail signals from a Gmail
   account:
   1. Turn on [2-Step Verification](https://myaccount.google.com/security) on that account if
      it isn't already (required for the next step).
   2. Create a [Gmail App Password](https://myaccount.google.com/apppasswords) — a 16-character
      code scoped to this one use, separate from your real password and revocable any time.
   3. Create `backend/live_agent/email_config.json` (never committed — it's git-ignored)
      containing:
      ```json
      { "email": "you@gmail.com", "app_password": "xxxx xxxx xxxx xxxx" }
      ```
   4. Restart the agent — the startup banner will show `email: ON`. It polls the Sent folder
      over IMAP every 60s, reading headers and size only (never marks mail as read, never
      downloads message bodies). "External" means "different domain than your own address" —
      there's no real corporate domain to compare against on a personal inbox, so this is the
      closest honest equivalent. Gmail may send a "new sign-in" security alert the first time;
      that's expected, just confirm it was you.
3. **Phone (check-in page, no cable)** — find this PC's LAN IP (`ipconfig`, the IPv4 address on
   your active adapter), then on a phone connected to the **same Wi-Fi**, open:
   ```
   http://<this-PC-LAN-IP>:8000/live/checkin
   ```
   and tap **Check in**. This is a live device reporting a real presence heartbeat — the point
   isn't deep telemetry, it's proving more than one device can connect.
4. **Android phone (real telemetry, via ADB)** — for actual session and file-activity signals
   from the phone itself, not just a heartbeat:
   1. On the phone: Settings → About phone → tap **Build number** 7 times to unlock Developer
      options → Settings → Developer options → turn on **USB debugging**.
   2. Plug the phone into this PC with a USB cable. A prompt appears on the phone asking to
      allow USB debugging from this computer — tap **Allow** (tick "always allow" so you don't
      need to repeat this every time).
   3. In a new terminal:
      ```bash
      cd backend
      .venv\Scripts\python live_agent\agent_android.py   # Windows
      ```
      It needs `adb` (Android SDK Platform Tools) — it looks on `PATH`, then at the default
      Android Studio install location, and tells you exactly what to install if it can't find
      it anywhere.
   4. It reports session activity (screen on/off), file activity in Download, DCIM/Camera and
      Documents, and **app activity** — every foreground-app switch, flagged if the app is on
      a small "worth a look" list (job-hunting, cloud storage/file-transfer apps). That's the
      closest honest equivalent of browsing history a non-rooted phone can give over ADB —
      literal Chrome history is in app-private storage ADB can't reach without root, so that
      signal is repurposed to app-switching instead of left empty. Email is **not** collected
      here: it's the same account the desktop agent already tracks, so tracking it twice would
      just double-count it, not add signal. The startup banner spells all of this out every
      time you run it, and the **Live** tab only shows the signals that actually apply to a
      phone — no empty USB/email rows next to real numbers.
5. Open the **Live** tab in the app (`http://localhost:5173/live`) and watch every connected
   device score in real time, including on-demand SHAP/LIME explanations for any of them.

Windows may prompt to allow Python through the firewall the first time a phone connects —
allow it on **Private networks**. This deliberately exposes the dev API on your local network
with no authentication while it's running; that's fine for a LAN demo, but don't leave
`npm run dev` running on an untrusted network.

**What the desktop agent actually reads**, in full: idle-time (to infer session activity —
not keystrokes or window content), which drive letters are attached, file *names* and
modification times (not contents) in Desktop/Documents/Downloads and any drive connected while
it runs, browser history *URLs and visit times* (not page content) from Chrome/Edge's local
history file, and — only if you complete the optional setup above — your Gmail Sent folder's
headers and message sizes (not body content). Everything stays on your PC and goes only to
your own backend; nothing is uploaded anywhere else. Stopping the agent (Ctrl+C) stops all of
it immediately.

### Why a real device usually scores low — and where to see the model's full range

Ordinary activity is *supposed* to score low. On the actual training data, benign user-days
average a 10% probability and labeled-malicious ones average 87% — the gap is the whole point
of the model, and it only opens up when **several signals move together** (after-hours + USB +
sensitive files + external mail, not just one of them). A live device doing one ordinary thing
at a time will correctly look unremarkable to it.

To see the model's full range on demand instead of waiting for a connected device to happen to
do something dramatic, use the **Simulate** tab — a what-if sandbox over the same 14-signal
contract, with presets built from real labeled cases in the training data (a 96%-scored "mild
insider" day and a 100%-scored "severe" one). It's clearly a hypothetical scenario, not live
telemetry, which is exactly why it's the right tool for exploring high scores: it shows what
the detector is capable of without ever having to loosen what it flags for real.

## Project layout

```
frontend/     React 19 + TypeScript console (Dashboard, Live, Simulate, Detection, User Risk, Report)
backend/      FastAPI + PyTorch pipeline (data → model → SHAP/LIME → forensic report)
live_agent/   Standalone agents for the Live tab:
                agent.py          — this PC (session, USB, files, browser, optional email)
                agent_android.py  — an Android phone over ADB (session, files)
```
