// `npm run dev` for the backend: makes sure the Python env exists, trains the
// model if no artifacts are present yet (first run only — safe to skip once
// backend/artifacts/model.pt exists), then starts the FastAPI server with
// auto-reload. One command runs everything: env, model, API.
'use strict'

const path = require('path')
const fs = require('fs')
const { spawnSync, spawn } = require('child_process')
const { setup, VENV_PYTHON } = require('./setup-env')

const BACKEND_DIR = path.join(__dirname, '..')
const MODEL_PATH = path.join(BACKEND_DIR, 'artifacts', 'model.pt')

function ensureModel() {
  if (fs.existsSync(MODEL_PATH)) return
  console.log(
    '[forexai] No trained model in backend/artifacts — running the pipeline once ' +
    '(python -m forexai.main) to train it and generate every artifact the UI needs. ' +
    'This can take a few minutes; it will not run again once artifacts exist.',
  )
  const res = spawnSync(VENV_PYTHON, ['-m', 'forexai.main'], {
    stdio: 'inherit',
    cwd: BACKEND_DIR,
  })
  if (res.error) throw res.error
  if (res.status !== 0) process.exit(res.status ?? 1)
}

function startServer() {
  // Bound to 0.0.0.0 (not just 127.0.0.1) so a phone on the same Wi-Fi can
  // reach /live/checkin — see README.md "Go live" for the LAN-IP walkthrough.
  console.log('[forexai] Starting the API at http://127.0.0.1:8000 (auto-reload on) ...')
  console.log('[forexai] Also reachable from other devices on this network at http://<this-PC-LAN-IP>:8000')
  const server = spawn(
    VENV_PYTHON,
    ['-m', 'uvicorn', 'forexai.api:app', '--reload', '--port', '8000', '--host', '0.0.0.0'],
    { stdio: 'inherit', cwd: BACKEND_DIR },
  )

  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => server.kill(sig))
  }
  server.on('exit', (code) => process.exit(code ?? 0))
}

function main() {
  if (!fs.existsSync(VENV_PYTHON)) setup()
  ensureModel()
  startServer()
}

main()
