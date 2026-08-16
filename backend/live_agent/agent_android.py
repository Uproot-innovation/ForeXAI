#!/usr/bin/env python3
"""
ForeXAI — Android live agent.

Drives a real Android phone over ADB (Android Debug Bridge) — USB debugging,
same idea as plugging a phone into Android Studio — and reports genuine
signals to a running ForeXAI backend, exactly like the desktop agent does
for this PC.

What it can honestly collect from a *non-rooted* phone over ADB, no root:

  * session activity, via screen-on/screen-off state
  * file activity in Download, DCIM/Camera and Documents (shallow scans,
    same approach as the desktop agent's watched folders)
  * app activity — every time the foreground app changes, and whether that
    app is on a small "worth a second look" list (job-hunting, cloud
    storage/file-transfer, that kind of thing). This is a phone's closest
    honest equivalent of the desktop agent's web-browsing signal: Chrome's
    history on Android is off-limits without root, but which app just came
    to the foreground is not.

What it can't, and why — see the module-level NOTE below. Those features
are reported as 0, not faked.

Setup on the phone (one time): Settings -> About phone -> tap "Build number"
7 times to unlock Developer options -> Settings -> Developer options -> turn
on "USB debugging" -> plug the phone into this PC with a USB cable -> a
prompt appears on the phone asking to allow USB debugging from this
computer -> tap Allow (tick "always allow" so you don't need to repeat this).

Requires the Android SDK Platform Tools (`adb`) — this script looks for it
on PATH, then at the default Android Studio install location, and prints
clear instructions if it can't find it anywhere.

Run it (in its own terminal, from the `backend/` directory):

    .venv\\Scripts\\python live_agent\\agent_android.py

Stop it any time with Ctrl+C. See ../../README.md ("Go live") for the full
walkthrough.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import date, datetime
from pathlib import Path

# --------------------------------------------------------------------------- #
# NOTE — what a non-rooted phone cannot honestly give us over ADB
# --------------------------------------------------------------------------- #
# * Literal browser history: Chrome's history database lives in that app's
#   private storage, unreadable via `adb shell` as the "shell" user without
#   root. App-foreground tracking (below) is the honest substitute — it
#   reuses the same two model slots (http_request_count / suspicious_
#   site_visits) that browsing would otherwise fill, just driven by which
#   app opened rather than which URL loaded.
# * "USB / removable drive connects": doesn't map to a phone the way it does
#   to a PC — most phones have no removable media slot at all.
# * Email: it's the SAME Gmail account already tracked by the desktop
#   agent's optional email sensor (see email_config.json) — tracking it a
#   second time, per-device, would just double-count it, not add signal.
# USB and email are reported as 0.0, not estimated or faked.

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
API_URL = "http://127.0.0.1:8000"
POLL_SECONDS = 8            # a bit slower than the desktop agent — every
                             # cycle is at least one real adb round-trip
REQUEST_TIMEOUT_SECONDS = 3
ADB_TIMEOUT_SECONDS = 10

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

# App-package substrings worth a second look — the mobile analogue of the
# desktop agent's SUSPICIOUS_DOMAINS list: job-hunting and cloud-storage /
# file-transfer apps are the closest phone equivalent of job-board and
# cloud-drop sites. Illustrative, not exhaustive — extend freely.
SUSPICIOUS_APP_PACKAGES = (
    "com.linkedin.android", "com.indeed.android.jobsearch", "com.glassdoor.app",
    "com.zip.recruiter", "com.monster.android",
    "com.dropbox.android", "com.google.android.apps.docs", "com.microsoft.skydrive",
    "com.box.android", "com.mega.android", "com.wetransfer.wetransfer",
    "org.telegram.messenger",
)
# Returning to the home screen isn't "opening an app" — excluded so it
# doesn't inflate the count every time the phone goes idle and back.
_LAUNCHER_PACKAGES = (
    "launcher", "systemui", "com.android.systemui",
)

# Shallow (non-recursive) — same philosophy as the desktop agent's watched
# folders. These three exist on stock Android without any extra permission.
WATCHED_ANDROID_FOLDERS = ("/sdcard/Download", "/sdcard/DCIM/Camera", "/sdcard/Documents")

ID_CACHE_FILE = Path(__file__).resolve().parent / "android_device_id.json"


def _now() -> str:
    return datetime.now().strftime("%H:%M:%S")


# --------------------------------------------------------------------------- #
# Finding adb
# --------------------------------------------------------------------------- #
def locate_adb() -> str:
    on_path = shutil.which("adb")
    if on_path:
        return on_path

    candidates = []
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Android" / "Sdk" / "platform-tools" / "adb.exe")
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        root = os.environ.get(var)
        if root:
            candidates.append(Path(root) / "platform-tools" / "adb.exe")

    for c in candidates:
        if c.exists():
            return str(c)

    sys.exit(
        "Could not find `adb` (Android SDK Platform Tools).\n"
        "Install it from https://developer.android.com/tools/releases/platform-tools\n"
        "(a standalone ~10 MB download — you do not need all of Android Studio),\n"
        "then either add its folder to PATH or place it at\n"
        r"  %LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe"
        "\nand run this script again."
    )


def adb(adb_path: str, serial: str | None, *args: str) -> str | None:
    """Run one adb command, return stdout (stripped), or None on failure/timeout."""
    cmd = [adb_path]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    try:
        # adb's own output is UTF-8 (Android filenames, device strings, etc.
        # routinely aren't ASCII) — decode as that explicitly rather than
        # `text=True`'s locale default, which is cp1252 on this Windows
        # install and throws on the first non-ASCII byte it hits.
        res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=ADB_TIMEOUT_SECONDS)
        if res.returncode != 0:
            return None
        return res.stdout.strip()
    except (subprocess.TimeoutExpired, OSError):
        return None


# --------------------------------------------------------------------------- #
# Device discovery + identity
# --------------------------------------------------------------------------- #
def list_devices(adb_path: str) -> dict[str, str]:
    """serial -> state ('device' | 'unauthorized' | 'offline' | ...)."""
    out = adb(adb_path, None, "devices")
    if not out:
        return {}
    devices: dict[str, str] = {}
    for line in out.splitlines()[1:]:          # skip the "List of devices attached" header
        line = line.strip()
        if not line or "\t" not in line:
            continue
        serial, state = line.split("\t", 1)
        devices[serial] = state.strip()
    return devices


def device_identity(adb_path: str, serial: str) -> tuple[str, str]:
    model = adb(adb_path, serial, "shell", "getprop", "ro.product.model") or "Android device"
    device_id = f"android-{serial}"
    return device_id, model.strip()


# --------------------------------------------------------------------------- #
# Sensor 1: session activity, via screen-on/off state
# --------------------------------------------------------------------------- #
_AWAKE_PATTERNS = (
    re.compile(r"mWakefulness=(\w+)"),
    re.compile(r"mScreenOn=(true|false)", re.IGNORECASE),
    re.compile(r"Display Power:\s*state=(\w+)"),
)


def screen_is_on(adb_path: str, serial: str) -> bool | None:
    """True/False, or None if the phone's dumpsys output didn't match anything we recognise."""
    out = adb(adb_path, serial, "shell", "dumpsys", "power")
    if out is None:
        return None
    for pattern in _AWAKE_PATTERNS:
        m = pattern.search(out)
        if not m:
            continue
        val = m.group(1).lower()
        if val in ("awake", "true", "on"):
            return True
        if val in ("asleep", "dozing", "false", "off"):
            return False
    return None


# --------------------------------------------------------------------------- #
# Sensor 3: app activity — which app is in the foreground, no root needed
# --------------------------------------------------------------------------- #
_FOREGROUND_APP_PATTERNS = (
    re.compile(r"mResumedActivity:.*?\{\S+\s+u\d+\s+([\w.]+)/"),
    re.compile(r"mFocusedActivity:.*?\{\S+\s+u\d+\s+([\w.]+)/"),
    re.compile(r"mCurrentFocus=Window\{\S+\s+u\d+\s+([\w.]+)/"),
    re.compile(r"mFocusedApp=.*?\{\S+\s+u\d+\s+([\w.]+)/"),
)


def foreground_app(adb_path: str, serial: str) -> str | None:
    """The package name currently in the foreground, or None if unreadable this cycle."""
    out = adb(adb_path, serial, "shell", "dumpsys activity activities; dumpsys window")
    if not out:
        return None
    for pattern in _FOREGROUND_APP_PATTERNS:
        m = pattern.search(out)
        if m:
            return m.group(1)
    return None


def is_launcher(package: str) -> bool:
    p = package.lower()
    return any(l in p for l in _LAUNCHER_PACKAGES)


def is_suspicious_app(package: str) -> bool:
    p = package.lower()
    return any(s in p for s in SUSPICIOUS_APP_PACKAGES)


# --------------------------------------------------------------------------- #
# Sensor 2: file activity in watched Android folders
# --------------------------------------------------------------------------- #
def scan_android_folders(adb_path: str, serial: str) -> dict[str, float]:
    """path -> mtime for files directly inside the watched folders (one adb round-trip)."""
    folders = " ".join(f'"{f}"' for f in WATCHED_ANDROID_FOLDERS)
    # toybox find/stat, both broadly supported without root since Android 6.
    cmd = (
        f'for f in $(find {folders} -maxdepth 1 -type f 2>/dev/null); '
        f'do echo "$f|$(stat -c %Y "$f" 2>/dev/null)"; done'
    )
    out = adb(adb_path, serial, "shell", cmd)
    result: dict[str, float] = {}
    if not out:
        return result
    for line in out.splitlines():
        if "|" not in line:
            continue
        path, _, mtime = line.rpartition("|")
        try:
            result[path] = float(mtime)
        except ValueError:
            continue
    return result


def _is_sensitive(path: str) -> bool:
    return path.lower().endswith(SENSITIVE_EXTENSIONS)


def diff_snapshot(current: dict[str, float], previous: dict[str, float]) -> tuple[int, int]:
    events = sensitive = 0
    for path, mtime in current.items():
        if previous.get(path) != mtime:
            events += 1
            if _is_sensitive(path):
                sensitive += 1
    return events, sensitive


# --------------------------------------------------------------------------- #
# Running counters
# --------------------------------------------------------------------------- #
class Counters:
    def __init__(self) -> None:
        self.day = date.today()
        self.screen_on = False
        self.values: dict[str, float] = {}
        self.reset()

    def reset(self) -> None:
        self.values = {f: 0.0 for f in FEATURES}
        self.values["distinct_pcs_used"] = 1.0

    def roll_if_new_day(self) -> None:
        today = date.today()
        if today != self.day:
            self.day = today
            self.screen_on = False
            self.reset()
            print(f"[{_now()}] New day — counters reset.")

    def logon_event(self) -> None:
        self.values["logon_count"] += 1
        now = datetime.now()
        if now.hour < WORK_START_HOUR or now.hour >= WORK_END_HOUR:
            self.values["after_hours_logon_count"] += 1
        if now.weekday() >= 5:
            self.values["weekend_logon_count"] += 1

    def app_opened(self, suspicious: bool) -> None:
        # Reuses the http_request_count / suspicious_site_visits slots — see
        # the module NOTE on why app-foreground tracking is this phone's
        # honest substitute for browser history.
        self.values["http_request_count"] += 1
        if suspicious:
            self.values["suspicious_site_visits"] += 1

    def add(self, key: str, n: float) -> None:
        if n:
            self.values[key] += n


# --------------------------------------------------------------------------- #
# Backend I/O
# --------------------------------------------------------------------------- #
def post_snapshot(device_id: str, device_name: str, features: dict[str, float]) -> dict | None:
    payload = json.dumps({
        "device_id": device_id, "device_name": device_name,
        "kind": "phone", "features": features,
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
def wait_for_device(adb_path: str) -> str:
    """Block (with a friendly heartbeat) until exactly one authorized device is found."""
    printed_waiting = False
    while True:
        devices = list_devices(adb_path)
        authorized = [s for s, state in devices.items() if state == "device"]
        if len(authorized) == 1:
            return authorized[0]
        if len(authorized) > 1:
            sys.exit(f"Multiple authorized devices connected ({authorized}) — "
                     f"disconnect all but one, this agent monitors a single phone.")
        unauthorized = [s for s, state in devices.items() if state == "unauthorized"]
        if unauthorized and not printed_waiting:
            print(f"[{_now()}] Phone detected but not authorized yet — check its screen "
                  f"and tap Allow on the 'Allow USB debugging?' prompt.")
        elif not devices and not printed_waiting:
            print(f"[{_now()}] No Android device detected. Plug one in over USB with "
                  f"Developer options -> USB debugging turned on.")
        printed_waiting = True
        time.sleep(2)


def main() -> None:
    adb_path = locate_adb()
    print("ForeXAI Android agent")
    print(f"  adb           : {adb_path}")
    print(f"  reporting to  : {API_URL}  every {POLL_SECONDS}s")
    print("  waiting for a device...")
    serial = wait_for_device(adb_path)
    device_id, model = device_identity(adb_path, serial)

    print(f"  device        : {model}  ({device_id})")
    print("  session       : screen on/off")
    print(f"  file activity : {', '.join(WATCHED_ANDROID_FOLDERS)}")
    print("  app activity  : foreground-app switches, flagged against a small")
    print(f"                  {len(SUSPICIOUS_APP_PACKAGES)}-app 'worth a look' list")
    print("  NOT collected : literal browser history, USB/removable media, email — see")
    print("                  the NOTE at the top of this file for why")
    print("  Ctrl+C to stop.\n")

    counters = Counters()
    known_files = scan_android_folders(adb_path, serial)   # baseline — not events
    last_app = foreground_app(adb_path, serial)             # baseline — not an event either

    try:
        while True:
            counters.roll_if_new_day()

            # ---- reconnect handling ------------------------------------- #
            devices = list_devices(adb_path)
            if devices.get(serial) != "device":
                print(f"[{_now()}] Lost the device ({devices.get(serial, 'disconnected')}) "
                      f"— waiting for it to come back...")
                serial = wait_for_device(adb_path)
                device_id, model = device_identity(adb_path, serial)
                print(f"[{_now()}] Reconnected: {model} ({device_id})")
                known_files = scan_android_folders(adb_path, serial)
                last_app = foreground_app(adb_path, serial)

            # ---- session activity (screen on/off) ------------------------ #
            try:
                on = screen_is_on(adb_path, serial)
                if on is True and not counters.screen_on:
                    counters.screen_on = True
                    counters.logon_event()
                    print(f"[{_now()}] Screen on — logon #{int(counters.values['logon_count'])} today.")
                elif on is False and counters.screen_on:
                    counters.screen_on = False
                    print(f"[{_now()}] Screen off — session ended.")
                elif on is None:
                    print(f"[{_now()}] Could not read screen state this cycle — will retry.")
            except Exception as exc:                                     # noqa: BLE001
                print(f"[{_now()}] Session check failed ({exc}) — will retry next cycle.")

            # ---- file activity -------------------------------------------- #
            try:
                current = scan_android_folders(adb_path, serial)
                events, sensitive = diff_snapshot(current, known_files)
                known_files = current
                counters.add("file_event_count", events)
                counters.add("sensitive_file_count", sensitive)
            except Exception as exc:                                     # noqa: BLE001
                print(f"[{_now()}] File scan failed ({exc}) — will retry next cycle.")

            # ---- app activity (foreground-app switches) ------------------------ #
            try:
                app = foreground_app(adb_path, serial)
                if app and app != last_app and not is_launcher(app):
                    suspicious = is_suspicious_app(app)
                    counters.app_opened(suspicious)
                    flag = "  ** worth a look **" if suspicious else ""
                    print(f"[{_now()}] App opened: {app}{flag} "
                          f"(apps today: {int(counters.values['http_request_count'])})")
                if app:
                    last_app = app
            except Exception as exc:                                     # noqa: BLE001
                print(f"[{_now()}] App-activity check failed ({exc}) — will retry next cycle.")

            # ---- report ------------------------------------------------------- #
            result = post_snapshot(device_id, model, counters.values)
            if result:
                flag = " — WOULD ESCALATE" if result.get("would_flag") else ""
                print(f"[{_now()}] logons={int(counters.values['logon_count'])} "
                      f"files={int(counters.values['file_event_count'])} "
                      f"apps={int(counters.values['http_request_count'])} "
                      f"-> probability={result['probability']:.3f} ({result['risk_band']}){flag}")

            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        print(f"\n[{_now()}] Stopped.")


if __name__ == "__main__":
    main()
