#!/usr/bin/env python3
"""
ForeXAI — desktop live agent.

Reports REAL activity from this Windows PC to a running ForeXAI backend, so
the trained detector scores genuine behaviour instead of the CERT/synthetic
dataset. Collects all 14 signals the model was trained on:

  * session/logon-style activity, via idle-time (no admin rights needed)
  * USB / removable-drive connects
  * file activity in Desktop, Documents and Downloads, plus anything written
    to a connected removable drive (both shallow, top-level-only scans)
  * browser history (Chrome and/or Edge, whichever are installed)
  * outbound email — OPTIONAL, off unless you create
    `live_agent/email_config.json` (see README.md "Go live" for the
    one-time Gmail app-password setup; nothing email-related runs without it)

Pure standard library — no `pip install` needed, so this one file (plus your
own `email_config.json`, if you use it) can be copied to any other Windows
machine and run as-is to add another live device to the same backend.

Run it (in its own terminal, from the `backend/` directory):

    .venv\\Scripts\\python live_agent\\agent.py

Stop it any time with Ctrl+C. See ../../README.md ("Go live") for the full
walkthrough, including reaching a phone over the same Wi-Fi.
"""
from __future__ import annotations

import ctypes
import email as email_lib
import imaplib
import json
import os
import platform
import random
import re
import shutil
import socket
import sqlite3
import sys
import tempfile
import time
import urllib.error
import urllib.request
from ctypes import wintypes
from datetime import date, datetime
from email.utils import getaddresses
from pathlib import Path

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
API_URL = "http://127.0.0.1:8000"
POLL_SECONDS = 5
IDLE_LOGOFF_SECONDS = 300          # 5 minutes idle -> the session is treated as ended
REQUEST_TIMEOUT_SECONDS = 3
EMAIL_POLL_SECONDS = 60            # IMAP is comparatively slow — checked far less often

# Mirrors backend/forexai/config.py — kept as plain constants here so this
# script has zero dependency on the `forexai` package and stays a true
# standalone, copy-and-run file.
WORK_START_HOUR = 7
WORK_END_HOUR = 19
FEATURES = [
    "logon_count", "after_hours_logon_count", "weekend_logon_count", "distinct_pcs_used",
    "device_connect_count", "after_hours_device_count",
    "file_event_count", "file_to_removable_count", "sensitive_file_count",
    "http_request_count", "suspicious_site_visits",
    "email_sent_count", "external_email_count", "email_attachment_mb",
]
SENSITIVE_EXTENSIONS = (".doc", ".docx", ".pdf", ".zip", ".exe", ".dll", ".sql", ".csv")
SUSPICIOUS_DOMAINS = (
    "wikileaks", "job", "career", "monster", "indeed", "linkedin/jobs",
    "dropbox", "mega.nz", "pastebin", "wetransfer", "hotjobs", "simplyhired",
    "lucasbros", "recruit",
)

DEVICE_ID_FILE = Path(__file__).resolve().parent / "device_id.json"
EMAIL_CONFIG_FILE = Path(__file__).resolve().parent / "email_config.json"

if sys.platform != "win32":
    sys.exit("This agent uses Windows-only APIs (user32/kernel32 via ctypes) — "
             "run it on the Windows PC you want to monitor.")

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


# Explicit signatures — ctypes defaults to a signed 32-bit return type, which
# silently misreads GetTickCount() as negative once a PC has been up for
# more than ~24.8 days. Declaring DWORD/UINT return types avoids that.
user32.GetLastInputInfo.argtypes = [ctypes.POINTER(_LASTINPUTINFO)]
user32.GetLastInputInfo.restype = wintypes.BOOL
kernel32.GetTickCount.restype = wintypes.DWORD
kernel32.GetLogicalDrives.restype = wintypes.DWORD
kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
kernel32.GetDriveTypeW.restype = wintypes.UINT


def _now() -> str:
    return datetime.now().strftime("%H:%M:%S")


# --------------------------------------------------------------------------- #
# Device identity — stable across restarts, unique per machine
# --------------------------------------------------------------------------- #
def _random_hex(n: int) -> str:
    return "".join(f"{random.randint(0, 255):02x}" for _ in range(n))


def device_identity() -> tuple[str, str]:
    """Return (device_id, device_name), persisted locally so restarts keep the same identity."""
    if DEVICE_ID_FILE.exists():
        try:
            data = json.loads(DEVICE_ID_FILE.read_text(encoding="utf-8"))
            if data.get("device_id"):
                return data["device_id"], data.get("device_name", platform.node())
        except (json.JSONDecodeError, OSError):
            pass
    name = platform.node() or socket.gethostname() or "This PC"
    device_id = f"desktop-{name}-{_random_hex(4)}"
    DEVICE_ID_FILE.write_text(
        json.dumps({"device_id": device_id, "device_name": name}, indent=2), encoding="utf-8")
    return device_id, name


# --------------------------------------------------------------------------- #
# Sensor 1+2: session activity (idle-time) and drive connects
# --------------------------------------------------------------------------- #
def idle_seconds() -> float:
    """Seconds since the last keyboard/mouse input, anywhere on this session."""
    info = _LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(_LASTINPUTINFO)
    if not user32.GetLastInputInfo(ctypes.byref(info)):
        return 0.0
    millis = kernel32.GetTickCount() - info.dwTime
    return max(0.0, millis / 1000.0)


# GetDriveTypeW results. A real USB flash drive or external HDD very often
# reports DRIVE_FIXED (3), not DRIVE_REMOVABLE (2) — that's a firmware/format
# choice on the device, not something the drive letter reveals up front. The
# only type we deliberately exclude is DRIVE_REMOTE: mapping a network share
# isn't a "you plugged something in" event. Everything else that newly
# appears after this agent started is treated as attached media.
DRIVE_REMOTE = 4
_EXCLUDED_DRIVE_TYPES = {0, 1, DRIVE_REMOTE}  # unknown, no-root-dir, network


def attached_drives() -> set[str]:
    """Currently-attached drive letters that could plausibly be removable media."""
    mask = kernel32.GetLogicalDrives()
    out = set()
    for i in range(26):
        if not (mask & (1 << i)):
            continue
        letter = f"{chr(65 + i)}:\\"
        if kernel32.GetDriveTypeW(letter) not in _EXCLUDED_DRIVE_TYPES:
            out.add(letter)
    return out


# --------------------------------------------------------------------------- #
# Sensor 3: file activity — Desktop/Documents/Downloads + removable drives
# --------------------------------------------------------------------------- #
def watched_folders() -> list[Path]:
    """Desktop/Documents/Downloads, including OneDrive-redirected copies if present."""
    roots = [Path.home()]
    onedrive = os.environ.get("OneDrive") or os.environ.get("OneDriveConsumer")
    if onedrive:
        roots.append(Path(onedrive))
    out: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        for name in ("Desktop", "Documents", "Downloads"):
            folder = root / name
            if folder.exists() and folder not in seen:
                seen.add(folder)
                out.append(folder)
    return out


def folder_label(folder: Path) -> str:
    """Short, disambiguated display name — a plain Documents and an
    OneDrive-redirected Documents are two different real folders."""
    if folder.parent == Path.home():
        return folder.name
    return f"{folder.parent.name}/{folder.name}"


def scan_folder(folder: Path) -> dict[str, float]:
    """path -> mtime for regular files directly inside `folder` (shallow, non-recursive)."""
    out: dict[str, float] = {}
    try:
        with os.scandir(folder) as it:
            for entry in it:
                try:
                    if entry.is_file(follow_symlinks=False):
                        out[entry.path] = entry.stat().st_mtime
                except OSError:
                    continue
    except OSError:
        pass
    return out


def _is_sensitive(path: str) -> bool:
    return path.lower().endswith(SENSITIVE_EXTENSIONS)


def diff_folder(folder: Path, known: dict[str, dict[str, float]]) -> tuple[int, int]:
    """
    New-or-changed files in `folder` since the last call, updating `known` in
    place. Returns (file_events, sensitive_events).
    """
    key = str(folder)
    current = scan_folder(folder)
    previous = known.get(key, {})
    events = sensitive = 0
    for path, mtime in current.items():
        if previous.get(path) != mtime:
            events += 1
            if _is_sensitive(path):
                sensitive += 1
    known[key] = current
    return events, sensitive


# --------------------------------------------------------------------------- #
# Sensor 4: browser history — Chrome and/or Edge (both Chromium, same schema)
# --------------------------------------------------------------------------- #
_CHROME_EPOCH_OFFSET = 11_644_473_600  # seconds between 1601-01-01 and 1970-01-01


def _unix_to_chrome_time(ts: float) -> int:
    return int((ts + _CHROME_EPOCH_OFFSET) * 1_000_000)


def browser_history_paths() -> list[Path]:
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    candidates = [
        local / "Google" / "Chrome" / "User Data" / "Default" / "History",
        local / "Microsoft" / "Edge" / "User Data" / "Default" / "History",
    ]
    return [p for p in candidates if p.exists()]


def poll_browser_history(paths: list[Path], watermarks: dict[str, int],
                         file_stamps: dict[str, float]) -> tuple[int, int]:
    """
    New visits (and how many hit a suspicious domain) since each browser's
    stored watermark. The History file is locked while the browser is open,
    so we copy it before reading; skipped entirely if it hasn't changed since
    the last check, to avoid needless copies every cycle.
    """
    total = suspicious = 0
    for path in paths:
        key = str(path)
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if file_stamps.get(key) == mtime:
            continue
        file_stamps[key] = mtime

        since = watermarks.get(key, _unix_to_chrome_time(time.time() - 86400))  # first run: last 24h
        tmp = Path(tempfile.gettempdir()) / f"forexai_hist_{abs(hash(key)):x}.sqlite"
        try:
            shutil.copy2(path, tmp)
            conn = sqlite3.connect(str(tmp))
            try:
                rows = conn.execute(
                    "SELECT url, last_visit_time FROM urls WHERE last_visit_time > ? "
                    "ORDER BY last_visit_time", (since,)).fetchall()
            finally:
                conn.close()
        except (OSError, sqlite3.Error) as exc:
            print(f"[{_now()}] Could not read browser history at {path.parents[2].name} ({exc}) "
                  f"— skipping this cycle.")
            continue
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

        if not rows:
            continue
        total += len(rows)
        suspicious += sum(1 for url, _ in rows
                          if any(d in url.lower() for d in SUSPICIOUS_DOMAINS))
        watermarks[key] = max(t for _, t in rows)
    return total, suspicious


# --------------------------------------------------------------------------- #
# Sensor 5: outbound email — OPTIONAL, Gmail via IMAP + an app password
# --------------------------------------------------------------------------- #
def load_email_config() -> dict | None:
    """`{"email": "...", "app_password": "..."}` in email_config.json, or None if unset."""
    if not EMAIL_CONFIG_FILE.exists():
        return None
    try:
        cfg = json.loads(EMAIL_CONFIG_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if cfg.get("email") and cfg.get("app_password"):
        return cfg
    return None


def _find_sent_folder(conn: imaplib.IMAP4_SSL) -> str | None:
    """Gmail's Sent folder is `[Gmail]/Sent Mail` in English — fall back to
    scanning folder names for the account's own locale."""
    status, folders = conn.list()
    if status != "OK" or not folders:
        return None
    for raw in folders:
        line = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        m = re.search(r'"([^"]*sent[^"]*)"\s*$', line, re.IGNORECASE)
        if m:
            return m.group(1)
    return None


class EmailWatcher:
    """Polls a Gmail account's Sent folder over IMAP for new outbound mail.

    Only ever instantiated when `email_config.json` exists — the agent runs
    perfectly well without it, simply reporting 0 for the 3 email features.
    Reads headers + size only (`BODY.PEEK[...]`, never marks mail as read,
    never downloads message bodies).
    """

    def __init__(self, cfg: dict):
        self.email = cfg["email"]
        self.app_password = cfg["app_password"]
        self.host = cfg.get("imap_host", "imap.gmail.com")
        # No real "corporate domain" for a personal inbox — an address at the
        # SAME domain as this mailbox counts as "internal"; everything else
        # is external. That's the closest honest analogue of the CERT
        # feature's original dtaa.com-vs-everyone-else definition.
        self.home_domain = self.email.rsplit("@", 1)[-1].lower()
        self.last_uid = 0

    def poll(self) -> tuple[int, int, float]:
        """Returns (sent_count, external_count, attachment_mb_estimate) since last poll."""
        # Explicit timeout — without one, a stalled connection here would hang
        # the whole agent, including the session/USB/file sensors that have
        # nothing to do with email.
        conn = imaplib.IMAP4_SSL(self.host, timeout=10)
        try:
            conn.login(self.email, self.app_password)
            status, _ = conn.select('"[Gmail]/Sent Mail"', readonly=True)
            if status != "OK":
                folder = _find_sent_folder(conn)
                if not folder:
                    raise RuntimeError("could not find a Sent-mail folder on this account")
                status, _ = conn.select(f'"{folder}"', readonly=True)
                if status != "OK":
                    raise RuntimeError(f"could not open Sent folder {folder!r}")

            # First-ever poll: don't dump the whole mailbox — just today's
            # mail, matching the "today so far" framing of every other
            # feature. From then on, incrementally by UID.
            if self.last_uid:
                search_args = ("UID", f"{self.last_uid + 1}:*")
            else:
                search_args = ("SINCE", datetime.now().strftime("%d-%b-%Y"))
            status, data = conn.uid("search", None, *search_args)
            if status != "OK" or not data or not data[0]:
                return 0, 0, 0.0
            uids = sorted({int(u) for u in data[0].split() if int(u) > self.last_uid})
            if not uids:
                return 0, 0, 0.0

            sent = external = 0
            mb = 0.0
            for uid in uids:
                status, msg_data = conn.uid(
                    "fetch", str(uid), "(RFC822.SIZE BODY.PEEK[HEADER.FIELDS (TO CC BCC)])")
                if status != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                    continue
                meta, header_bytes = msg_data[0]
                size_match = re.search(rb"RFC822\.SIZE (\d+)", meta)
                size = int(size_match.group(1)) if size_match else 0

                headers = email_lib.message_from_bytes(header_bytes)
                addrs = getaddresses(
                    headers.get_all("To", []) + headers.get_all("Cc", []) + headers.get_all("Bcc", []))
                recipients = [addr for _name, addr in addrs if "@" in addr]

                sent += 1
                # Note: this counts message size toward attachment volume for
                # every sent message, not only ones actually carrying an
                # attachment — reliably telling the two apart needs a full
                # BODYSTRUCTURE parse, which imaplib doesn't do for you and
                # is easy to get subtly wrong. Message size is a reasonable,
                # clearly-approximate stand-in: real attachments dominate it.
                mb += size / 1_048_576.0
                if any(addr.rsplit("@", 1)[-1].lower() != self.home_domain for addr in recipients):
                    external += 1
                self.last_uid = max(self.last_uid, uid)
            return sent, external, mb
        finally:
            try:
                conn.logout()
            except Exception:
                pass


# --------------------------------------------------------------------------- #
# Running counters for "today so far"
# --------------------------------------------------------------------------- #
class Counters:
    """The 14-feature snapshot this agent maintains and reports cumulatively
    for the current calendar day."""

    def __init__(self) -> None:
        self.day = date.today()
        self.session_active = False
        self.values: dict[str, float] = {}
        self.reset()

    def reset(self) -> None:
        self.values = {f: 0.0 for f in FEATURES}
        self.values["distinct_pcs_used"] = 1.0

    def roll_if_new_day(self) -> None:
        today = date.today()
        if today != self.day:
            self.day = today
            self.session_active = False
            self.reset()
            print(f"[{_now()}] New day — counters reset.")

    def logon_event(self) -> None:
        self.values["logon_count"] += 1
        now = datetime.now()
        if now.hour < WORK_START_HOUR or now.hour >= WORK_END_HOUR:
            self.values["after_hours_logon_count"] += 1
        if now.weekday() >= 5:
            self.values["weekend_logon_count"] += 1

    def device_connect_events(self, n: int) -> None:
        if n <= 0:
            return
        self.values["device_connect_count"] += n
        hour = datetime.now().hour
        if hour < WORK_START_HOUR or hour >= WORK_END_HOUR:
            self.values["after_hours_device_count"] += n

    def add(self, key: str, n: float) -> None:
        if n:
            self.values[key] += n


# --------------------------------------------------------------------------- #
# Backend I/O
# --------------------------------------------------------------------------- #
def post_snapshot(device_id: str, device_name: str, features: dict[str, float]) -> dict | None:
    payload = json.dumps({
        "device_id": device_id, "device_name": device_name,
        "kind": "desktop", "features": features,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{API_URL}/api/live/ingest", data=payload,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        print(f"[{_now()}] Could not reach {API_URL} ({exc}) — will retry next cycle.")
        return None


# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #
def main() -> None:
    device_id, device_name = device_identity()
    folders = watched_folders()
    browsers = browser_history_paths()
    email_cfg = load_email_config()
    email_watcher = EmailWatcher(email_cfg) if email_cfg else None

    print("ForeXAI desktop agent")
    print(f"  device        : {device_name}  ({device_id})")
    print(f"  reporting to  : {API_URL}  every {POLL_SECONDS}s")
    print("  session + USB : always on")
    print(f"  file activity : {', '.join(folder_label(f) for f in folders) or '(no Desktop/Documents/Downloads found)'}"
          f" + any drive connected while this agent is running")
    print(f"  browser hist. : {', '.join(p.parts[-4] for p in browsers) or '(no Chrome/Edge history found)'}")
    print(f"  email         : {'ON — ' + email_cfg['email'] if email_watcher else 'off (see README to enable)'}")
    print("  Ctrl+C to stop.\n")

    counters = Counters()
    # Baseline of drives present when the agent starts — this always includes
    # C:\ (and any drive already attached, e.g. an internal HDD reporting
    # DRIVE_FIXED). None of these are ever "newly connected", so none of them
    # are ever added to `removable_tracked` below — the system drive must
    # never be scanned as if it were removable media.
    known_drives = attached_drives()
    removable_tracked: set[str] = set()
    known_files: dict[str, dict[str, float]] = {str(f): scan_folder(f) for f in folders}
    known_removable_files: dict[str, dict[str, float]] = {}
    history_watermarks: dict[str, int] = {}
    history_file_stamps: dict[str, float] = {}
    last_email_poll = 0.0

    try:
        while True:
            counters.roll_if_new_day()

            # ---- session activity -------------------------------------- #
            idle = idle_seconds()
            if not counters.session_active and idle < IDLE_LOGOFF_SECONDS:
                counters.session_active = True
                counters.logon_event()
                print(f"[{_now()}] Session active — logon #{int(counters.values['logon_count'])} today.")
            elif counters.session_active and idle >= IDLE_LOGOFF_SECONDS:
                counters.session_active = False
                print(f"[{_now()}] Idle {IDLE_LOGOFF_SECONDS}s+ — session ended.")

            # ---- USB / removable drives ---------------------------------- #
            try:
                current_drives = attached_drives()
                newly_connected = current_drives - known_drives
                if newly_connected:
                    counters.device_connect_events(len(newly_connected))
                    print(f"[{_now()}] Drive connected: {', '.join(sorted(newly_connected))} "
                          f"(usb today: {int(counters.values['device_connect_count'])})")
                    for d in newly_connected:
                        known_removable_files[d] = scan_folder(Path(d))  # baseline, not an event
                        removable_tracked.add(d)
                for d in current_drives & removable_tracked:
                    events, sensitive = diff_folder(Path(d), known_removable_files)
                    if events:
                        counters.add("file_event_count", events)
                        counters.add("file_to_removable_count", events)
                        counters.add("sensitive_file_count", sensitive)
                for gone in removable_tracked - current_drives:
                    known_removable_files.pop(gone, None)
                    removable_tracked.discard(gone)
                known_drives = current_drives
            except OSError as exc:
                print(f"[{_now()}] Drive check failed ({exc}) — will retry next cycle.")

            # ---- file activity in watched folders -------------------------- #
            try:
                for folder in folders:
                    events, sensitive = diff_folder(folder, known_files)
                    counters.add("file_event_count", events)
                    counters.add("sensitive_file_count", sensitive)
            except OSError as exc:
                print(f"[{_now()}] File scan failed ({exc}) — will retry next cycle.")

            # ---- browser history -------------------------------------------- #
            try:
                visits, suspicious = poll_browser_history(browsers, history_watermarks, history_file_stamps)
                counters.add("http_request_count", visits)
                counters.add("suspicious_site_visits", suspicious)
                if suspicious:
                    print(f"[{_now()}] {suspicious} suspicious-site visit(s) observed.")
            except Exception as exc:                                     # noqa: BLE001
                print(f"[{_now()}] Browser history check failed ({exc}) — will retry next cycle.")

            # ---- email (optional) -------------------------------------------- #
            if email_watcher and (time.monotonic() - last_email_poll) >= EMAIL_POLL_SECONDS:
                last_email_poll = time.monotonic()
                try:
                    sent, external, mb = email_watcher.poll()
                    counters.add("email_sent_count", sent)
                    counters.add("external_email_count", external)
                    counters.add("email_attachment_mb", mb)
                    if sent:
                        print(f"[{_now()}] Email: {sent} sent ({external} external), +{mb:.2f} MB.")
                except Exception as exc:                                 # noqa: BLE001
                    print(f"[{_now()}] Email check failed ({exc}) — will retry in {EMAIL_POLL_SECONDS}s.")

            # ---- report ------------------------------------------------------- #
            result = post_snapshot(device_id, device_name, counters.values)
            if result:
                flag = " — WOULD ESCALATE" if result.get("would_flag") else ""
                print(f"[{_now()}] logons={int(counters.values['logon_count'])} "
                      f"usb={int(counters.values['device_connect_count'])} "
                      f"files={int(counters.values['file_event_count'])} "
                      f"http={int(counters.values['http_request_count'])} "
                      f"mail={int(counters.values['email_sent_count'])} "
                      f"-> probability={result['probability']:.3f} ({result['risk_band']}){flag}")

            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        print(f"\n[{_now()}] Stopped.")


if __name__ == "__main__":
    main()
