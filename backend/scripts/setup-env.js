// Creates backend/.venv on first run and (re)installs requirements.txt into it.
// Runs automatically as the "postinstall" step of `npm install`, and as a
// fallback from dev.js if the venv is somehow missing when `npm run dev` starts.
'use strict'

const path = require('path')
const fs = require('fs')
const { spawnSync } = require('child_process')
const { findPython } = require('./pyfind')

const BACKEND_DIR = path.join(__dirname, '..')
const VENV_DIR = path.join(BACKEND_DIR, '.venv')
const VENV_PYTHON = path.join(
  VENV_DIR,
  process.platform === 'win32' ? 'Scripts\\python.exe' : 'bin/python3',
)

function run(cmd, args) {
  const res = spawnSync(cmd, args, { stdio: 'inherit', cwd: BACKEND_DIR })
  if (res.error) throw res.error
  if (res.status !== 0) process.exit(res.status ?? 1)
}

function ensureVenv() {
  if (fs.existsSync(VENV_PYTHON)) {
    const check = spawnSync(
      VENV_PYTHON,
      ['-c', 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")'],
      { encoding: 'utf8' },
    )
    if (!check.error && check.status === 0) {
      const [major, minor] = check.stdout.trim().split('.').map(Number)
      if (major === 3 && minor >= 10) return
      console.log('[forexai] Existing virtual environment uses an unsupported Python version; recreating it.')
    }
    fs.rmSync(VENV_DIR, { recursive: true, force: true })
  }
  console.log('[forexai] Creating a Python virtual environment in backend/.venv ...')
  const { cmd, args } = findPython()
  run(cmd, [...args, '-m', 'venv', '.venv'])
  run(VENV_PYTHON, ['-m', 'pip', 'install', '--upgrade', 'pip'])
}

function installDeps() {
  console.log('[forexai] Installing Python dependencies from requirements.txt ' +
    '(first run can take a few minutes — PyTorch is a large download) ...')
  run(VENV_PYTHON, ['-m', 'pip', 'install', '-r', 'requirements.txt'])
  console.log('[forexai] Python dependencies ready.')
}

function setup() {
  ensureVenv()
  installDeps()
}

if (require.main === module) setup()

module.exports = { setup, VENV_PYTHON, VENV_DIR }
