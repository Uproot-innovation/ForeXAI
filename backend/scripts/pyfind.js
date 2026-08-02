// Locates a working Python 3 interpreter on PATH, tried in platform order of
// reliability. The Windows `py` launcher is preferred there because a bare
// `python`/`python3` is not guaranteed to exist even when Python is installed.
'use strict'

const { spawnSync } = require('child_process')

const CANDIDATES = process.platform === 'win32'
  ? [['py', ['-3']], ['python', []], ['python3', []]]
  : [['python3', []], ['python', []]]

function works(cmd, args) {
  const res = spawnSync(cmd, [...args, '--version'], { stdio: 'ignore' })
  return !res.error && res.status === 0
}

function findPython() {
  for (const [cmd, args] of CANDIDATES) {
    if (works(cmd, args)) return { cmd, args }
  }
  throw new Error(
    'No Python 3 interpreter found on PATH.\n' +
    'Install Python 3.10+ from https://python.org/downloads (Windows: tick ' +
    '"Add python.exe to PATH") and re-run.'
  )
}

module.exports = { findPython }
