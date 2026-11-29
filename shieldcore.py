"""GUBA Shield - detection logic (spyware hunter, malware scan, spam shield, live events).

Pure functions take plain data so they can be tested anywhere. The Android collectors need pyjnius and
raise ValueError on other systems. Everything here also runs inside the background service, so it must not
import Kivy.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

import core

STALKERWARE_HINTS = (
    "mspy", "flexispy", "spyera", "hoverwatch", "thetruthspy", "cocospy", "spyic", "spyzie", "ikeymonitor",
    "kidsguard", "xnspy", "eyezy", "webwatcher", "phonesheriff", "mobilespy", "stealthgenie", "keylogger",
    "stalker", "spyware", "spyphone", "trackview", "cerberus", "spyhide", "spybubble",
)
SURVEILLANCE_PERMS = {"RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_SMS",
                      "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS", "READ_CONTACTS"}
EVENTS_FILE = "shield_events.json"
RADAR_PERMS = {"Camera": "CAMERA", "Microphone": "RECORD_AUDIO", "Location": "ACCESS_FINE_LOCATION",
               "Background location": "ACCESS_BACKGROUND_LOCATION", "SMS": "READ_SMS", "Contacts": "READ_CONTACTS",
               "Call log": "READ_CALL_LOG"}
SU_PATHS = ["/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/data/local/xbin/su", "/data/local/bin/su",
            "/system/app/Superuser.apk"]


# ------------------------------------------------------------------ Android collectors

def get_context():
    """The activity inside the app, or the service context inside the background service."""
    try:
        from jnius import autoclass
    except ImportError:
        raise ValueError("This tool works inside the Android app only")
    try:
        ctx = autoclass("org.kivy.android.PythonService").mService
        if ctx is not None:
            return ctx
    except Exception:
        pass
    ctx = autoclass("org.kivy.android.PythonActivity").mActivity
    if ctx is None:
        raise ValueError("The app is not ready yet")
    return ctx


def list_apps_detailed(include_system: bool = False) -> list:
    """Installed apps with permissions, installer, APK path and whether they show in the launcher."""
    from jnius import autoclass
    ctx = get_context()
    pm = ctx.getPackageManager()
    flags = autoclass("android.content.pm.PackageManager").GET_PERMISSIONS
    pkgs = pm.getInstalledPackages(flags)
    apps = []
    for i in range(pkgs.size()):
        p = pkgs.get(i)
        info = p.applicationInfo
        system = bool(info.flags & 1)
        if system and not include_system:
            continue
        try:
            installer = pm.getInstallerPackageName(p.packageName)
        except Exception:
            installer = None
        try:
            launchable = pm.getLaunchIntentForPackage(p.packageName) is not None
        except Exception:
            launchable = True
        req = [str(x) for x in (p.requestedPermissions or [])]
        granted = []
        for perm in req:
            short = perm.rsplit(".", 1)[-1]
            if short in RADAR_PERMS.values() and perm.startswith("android.permission."):
                try:
                    if pm.checkPermission(perm, p.packageName) == 0:
                        granted.append(short)
                except Exception:
                    pass
        apps.append({"name": str(pm.getApplicationLabel(info)), "package": str(p.packageName), "granted": granted,
                     "perms": req,
                     "installer": str(installer) if installer else None, "apk": str(info.sourceDir or ""),
                     "launchable": launchable, "system": system})
    return apps


def collect_device_state() -> dict:
    """Which apps hold the powerful special accesses spyware needs."""
    from jnius import autoclass
    ctx = get_context()
    Secure = autoclass("android.provider.Settings$Secure")
    cr = ctx.getContentResolver()

    def packages(key):
        raw = Secure.getString(cr, key) or ""
        return {c.split("/")[0] for c in str(raw).split(":") if "/" in c}

    state = {"accessibility": packages("enabled_accessibility_services"),
             "listeners": packages("enabled_notification_listeners"),
             "keyboards": packages("enabled_input_methods"), "admins": set()}
    try:
        dpm = ctx.getSystemService("device_policy")
        lst = dpm.getActiveAdmins()
        if lst is not None:
            for i in range(lst.size()):
                state["admins"].add(str(lst.get(i).getPackageName()))
    except Exception:
        pass
    return state


def open_settings(action: str, package: str = "") -> bool:
    """Open an Android settings page (accessibility, notification access, app details ...)."""
    try:
        from jnius import autoclass
        Intent = autoclass("android.content.Intent")
        ctx = get_context()
        intent = Intent(action)
        if package:
            intent.setData(autoclass("android.net.Uri").parse("package:" + package))
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(intent)
        return True
    except Exception:
        return False


def notify(title: str, text: str, nid: int = 1) -> None:
    """Heads-up notification (works from the service too)."""
    try:
        from jnius import autoclass
        ctx = get_context()
        Context = autoclass("android.content.Context")
        nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE)
        sdk = autoclass("android.os.Build$VERSION").SDK_INT
        Builder = autoclass("android.app.Notification$Builder")
        if sdk >= 26:
            Channel = autoclass("android.app.NotificationChannel")
            nm.createNotificationChannel(Channel("guba_alerts", "GUBA alerts", 4))
            b = Builder(ctx, "guba_alerts")
        else:
            b = Builder(ctx)
        b.setContentTitle(title).setContentText(text).setSmallIcon(ctx.getApplicationInfo().icon).setAutoCancel(True)
        nm.notify(int(nid), b.build())
    except Exception:
        pass


def read_inbox(limit: int = 120, since_ms: int = 0) -> list:
    """SMS inbox rows [{sender, body, date}] newest first. Needs the READ_SMS permission."""
    from jnius import autoclass
    ctx = get_context()
    Uri = autoclass("android.net.Uri")
    try:
        cur = ctx.getContentResolver().query(Uri.parse("content://sms/inbox"), None,
                                             "date > ?" if since_ms else None,
                                             [str(int(since_ms))] if since_ms else None, "date DESC")
    except Exception as e:
        raise ValueError("Allow SMS permission first (" + type(e).__name__ + ")")
    rows = []
    if cur is None:
        return rows
    try:
        a, b, d = cur.getColumnIndex("address"), cur.getColumnIndex("body"), cur.getColumnIndex("date")
        while cur.moveToNext() and len(rows) < limit:
            rows.append({"sender": str(cur.getString(a) or ""), "body": str(cur.getString(b) or ""),
                         "date": int(cur.getLong(d))})
    finally:
        cur.close()
    return rows


# ------------------------------------------------------------------ spyware hunter

def analyze_spyware(apps: list, state: dict):
    """Ranks apps by stalkerware signs. Returns (overall 0-100, ranked list of dicts with score and reasons)."""
    trusted = core.TRUSTED_INSTALLERS
    ranked = []
    for a in apps:
        pkg = a["package"]
        low = (a.get("name", "") + " " + pkg).lower()
        side = a.get("installer") not in trusted
        perms = {p.rsplit(".", 1)[-1] for p in a.get("perms", [])}
        pts, why = 0, []
        if any(h in low for h in STALKERWARE_HINTS):
            pts += 45
            why.append("Its name matches known stalkerware or spy tools")
        if pkg in state.get("accessibility", ()):
            pts += 30 if side else 12
            why.append("Has an active accessibility service: it can read the screen and every tap")
        if pkg in state.get("listeners", ()):
            pts += 25 if side else 8
            why.append("Can read all your notifications, including codes and messages")
        if pkg in state.get("admins", ()):
            pts += 30 if side else 10
            why.append("Is a device administrator: hard to remove on purpose")
        if pkg in state.get("keyboards", ()) and side:
            pts += 25
            why.append("Is an enabled keyboard from outside the store: it can log every key")
        if not a.get("launchable", True) and side:
            pts += 30
            why.append("Has no launcher icon: it hides from your app list")
        watch = perms & SURVEILLANCE_PERMS
        if len(watch) >= 4 and side:
            pts += 20
            why.append("Asks for mic, camera, location, SMS or call access together")
        if "SYSTEM_ALERT_WINDOW" in perms and pkg in state.get("accessibility", ()):
            pts += 15
            why.append("Accessibility plus drawing over other apps: a banking-trojan pattern")
        base, _ = core.score_app(sorted(perms), a.get("installer"))
        pts += round(base * 0.3)
        ranked.append({**a, "score": min(100, pts), "reasons": why})
    ranked.sort(key=lambda r: -r["score"])
    top = [r["score"] for r in ranked[:3]]
    return (round(sum(top) / len(top)) if top else 0), ranked


# ------------------------------------------------------------------ malware scan

def file_sha256(path: str) -> str:
    return core.sha256_file(Path(path))


def vt_file_report(sha: str):
    """(malicious, total) from VirusTotal, or None if unknown / no key / error."""
    if not core.VT_API_KEY or not core.ensure_requests():
        return None
    try:
        r = core.vt_request(f"files/{sha}")
        if r.status_code != 200:
            return None
        st = r.json()["data"]["attributes"]["last_analysis_stats"]
        return int(st.get("malicious", 0)) + int(st.get("suspicious", 0)), sum(int(v) for v in st.values())
    except Exception:
        return None


def scan_apps(apps: list, state: dict, progress=None, vt_limit: int = 6, vt_pause: float = 16.0):
    """Behavior scan of every app, APK inspection, and a VirusTotal lookup for the most suspicious ones.
    Returns (overall, ranked list). Each entry gets score, reasons, sha, vt (None or (bad, total))."""
    _, ranked = analyze_spyware(apps, state)
    for n, r in enumerate(ranked):
        if progress:
            progress(n + 1, len(ranked))
        r["sha"], r["vt"] = "", None
        apk = r.get("apk")
        if not apk or not os.path.isfile(apk):
            continue
        try:
            if r["score"] >= 15 or n < 12:
                apk_score, findings, _info = core.inspect_apk(apk)
                for pts, txt in findings[:2]:
                    if pts >= 20 and txt not in r["reasons"] and txt != "No signature files found. A legitimate release is always signed.":
                        r["reasons"].append(txt)
                r["score"] = min(100, max(r["score"], round((r["score"] + apk_score * 0.4))))
        except (ValueError, OSError):
            pass
    looked = 0
    for r in sorted(ranked, key=lambda x: -x["score"]):
        if looked >= vt_limit or r["score"] < 20 or not core.VT_API_KEY:
            break
        try:
            r["sha"] = file_sha256(r["apk"])
        except OSError:
            continue
        if progress:
            progress(-1, r["name"])
        r["vt"] = vt_file_report(r["sha"])
        looked += 1
        if r["vt"] and r["vt"][0] >= 3:
            r["score"] = 100
            r["reasons"].insert(0, f"{r['vt'][0]} of {r['vt'][1]} antivirus engines flag this file")
        elif r["vt"] and r["vt"][0] == 0 and r["vt"][1] >= 40:
            r["reasons"].append(f"Clean on {r['vt'][1]} antivirus engines")
        time.sleep(vt_pause) if looked < vt_limit else None
    ranked.sort(key=lambda x: -x["score"])
    top = [r["score"] for r in ranked[:3]]
    return (round(sum(top) / len(top)) if top else 0), ranked


def scan_download_folders(folders=None, limit: int = 40):
    """APKs and dangerous executables in the usual download folders. Returns list of dicts."""
    out = []
    roots = folders or ["/storage/emulated/0/Download", "/storage/emulated/0/Downloads",
                        "/storage/emulated/0/Telegram", "/storage/emulated/0/WhatsApp/Media",
                        "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media"]
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for f in files:
                p = os.path.join(dirpath, f)
                low = f.lower()
                if low.endswith(".apk"):
                    try:
                        score, findings, info = core.inspect_apk(p)
                    except (ValueError, OSError):
                        continue
                    out.append({"path": p, "kind": "apk", "score": score, "reasons": [t for _, t in findings[:3]]})
                elif os.path.splitext(low)[1] in core.DANGEROUS_EXT and os.path.splitext(low)[1] not in (".js",):
                    out.append({"path": p, "kind": "exe", "score": 55,
                                "reasons": ["Runs on a PC. If it came to your phone, a scammer may have sent it."]})
                elif re.search(r"\.(pdf|jpg|png|doc|docx|mp4)\.(apk|exe|scr|bat)$", low):
                    out.append({"path": p, "kind": "double", "score": 90,
                                "reasons": ["Double extension: a program pretending to be a document or picture."]})
                if len(out) >= limit:
                    break
    out.sort(key=lambda r: -r["score"])
    return out


# ------------------------------------------------------------------ spam shield

_BRAND_SENDERS = ("bank", "cib", "nbe", "fawry", "vodafone", "orange", "etisalat", "paypal", "amazon", "dhl",
                  "aramex", "bosta", "visa", "mastercard", "meeza", "instapay")


def classify_sms(sender: str, body: str, blocked=()) -> dict:
    """Spam / scam verdict for one SMS. Returns {score, verdict, reasons}."""
    score, findings, urls = core.analyze_message(body or "")
    reasons = [t for _p, t in findings[:4]]
    s = (sender or "").strip()
    if s in set(blocked):
        return {"score": 100, "verdict": "BLOCKED", "reasons": ["Sender is on your block list"], "urls": urls}
    low = s.lower()
    if s and not re.fullmatch(r"[+\d][\d\s-]*", s) and any(b in low for b in _BRAND_SENDERS) and urls:
        score += 15
        reasons.append("A brand-like sender name with a link. Names can be faked; do not trust it.")
    if re.fullmatch(r"\+?\d{5,6}", s) and score >= 20:
        score += 10
        reasons.append("A short code asking for action")
    if re.fullmatch(r"\+(?!20)\d{8,}", s) and score >= 20:
        score += 10
        reasons.append("Foreign number")
    score = min(100, score)
    return {"score": score, "verdict": "SCAM" if score >= 55 else "SPAM" if score >= 30 else "OK", "reasons": reasons,
            "urls": urls}


def scan_inbox(rows: list, blocked=()):
    """Classify messages. Returns (counts dict, flagged list sorted by score)."""
    flagged, counts = [], {"OK": 0, "SPAM": 0, "SCAM": 0, "BLOCKED": 0}
    for m in rows:
        res = classify_sms(m["sender"], m["body"], blocked)
        counts[res["verdict"]] += 1
        if res["verdict"] != "OK":
            flagged.append({**m, **res})
    flagged.sort(key=lambda r: -r["score"])
    return counts, flagged


# ------------------------------------------------------------------ live event log (shared by app and service)

def events_path() -> Path:
    return Path(core.DATA_DIR) / EVENTS_FILE


def load_events() -> list:
    data = core.load_json(events_path(), [])
    return data if isinstance(data, list) else []


def add_event(kind: str, title: str, detail: str, score: int = 0, keep: int = 150) -> None:
    ev = load_events()
    ev.append({"t": int(time.time()), "kind": kind, "title": title[:80], "detail": detail[:240], "score": int(score)})
    tmp = events_path().with_suffix(".tmp")
    Path(core.DATA_DIR).mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(ev[-keep:]))
    os.replace(tmp, events_path())


def clear_events() -> None:
    try:
        events_path().unlink()
    except OSError:
        pass


def ago(ts: int, now: float | None = None) -> str:
    d = max(0, int((now or time.time()) - ts))
    if d < 60:
        return "now"
    if d < 3600:
        return f"{d // 60} min ago"
    if d < 86400:
        return f"{d // 3600} h ago"
    return f"{d // 86400} d ago"


def live_settings() -> dict:
    s = core.load_settings()
    return {"sms": s.get("live_sms", True), "downloads": s.get("live_downloads", True),
            "apps": s.get("live_apps", True), "on": s.get("live_on", False)}


def shield_checklist():
    """Home screen progress for GUBA Shield. Honest progress, not a guarantee."""
    data = core.load_settings()
    used = set(data.get("used", []))
    items = [
        (core.auth_exists(), "App password", "Create it on first launch"),
        (bool(data.get("vt_key")), "VirusTotal key", "Add it in Settings"),
        ("spy" in used, "Spyware hunt", "Run the Spyware Hunter once"),
        ("virus" in used, "Virus scan", "Scan your installed apps"),
        ("spam" in used, "Spam scan", "Scan your SMS inbox"),
        (bool(data.get("live_on")), "Live protection", "Turn it on in Live Shield"),
        (bool(data.get("ai_key")), "AI analyst key", "Add a free Gemini key in Settings"),
    ]
    return round(100 * sum(1 for ok, _, _ in items if ok) / len(items)), items


# ------------------------------------------------------------------ device health and permission radar

def collect_health() -> dict:
    """Security facts about this phone. Each probe is independent so one failure never hides the rest."""
    from jnius import autoclass
    ctx = get_context()
    V = autoclass("android.os.Build$VERSION")
    info = {"sdk": int(V.SDK_INT), "release": str(V.RELEASE), "patch": "", "tags": "", "lock": None, "adb": None,
            "dev": None, "enc": None, "su": [p for p in SU_PATHS if os.path.exists(p)]}
    for key, fn in (("patch", lambda: str(V.SECURITY_PATCH or "")), ("tags", lambda: str(autoclass("android.os.Build").TAGS or ""))):
        try:
            info[key] = fn()
        except Exception:
            pass
    try:
        info["lock"] = bool(ctx.getSystemService("keyguard").isDeviceSecure())
    except Exception:
        pass
    try:
        Gl = autoclass("android.provider.Settings$Global")
        cr = ctx.getContentResolver()
        info["adb"] = Gl.getInt(cr, "adb_enabled", 0) == 1
        info["dev"] = Gl.getInt(cr, "development_settings_enabled", 0) == 1
    except Exception:
        pass
    try:
        info["enc"] = int(ctx.getSystemService("device_policy").getStorageEncryptionStatus())
    except Exception:
        pass
    return info


def analyze_health(info: dict, apps=None, state=None, today=None):
    """Returns (risk 0-100, problems[(points, text)], goods[text])."""
    import datetime
    problems, goods = [], []
    if info.get("lock") is False:
        problems.append((40, "No screen lock. Anyone who holds the phone can open everything."))
    elif info.get("lock"):
        goods.append("Screen lock is set.")
    patch = info.get("patch") or ""
    try:
        d = datetime.date.fromisoformat(patch)
        age = ((today or datetime.date.today()) - d).days
        if age > 365:
            problems.append((30, "Security update is older than a year."))
        elif age > 180:
            problems.append((15, "Security update is older than six months."))
        else:
            goods.append("Security update is recent.")
    except ValueError:
        pass
    if info.get("sdk", 99) < 29:
        problems.append((20, "Old Android version that no longer gets security fixes."))
    if info.get("adb"):
        problems.append((20, "USB debugging is ON. Turn it off unless you need it."))
    elif info.get("adb") is False:
        goods.append("USB debugging is off.")
    if info.get("dev") and not info.get("adb"):
        problems.append((8, "Developer options are enabled."))
    if info.get("enc") == 1:
        problems.append((25, "Storage encryption is not active."))
    elif info.get("enc") in (3, 4, 5):
        goods.append("Storage is encrypted.")
    if info.get("su") or "test-keys" in (info.get("tags") or ""):
        problems.append((40, "Signs of root or a custom system. Rooted phones are easier to attack."))
    if any(a.get("package") in ("com.topjohnwu.magisk", "eu.chainfire.supersu") for a in (apps or [])):
        problems.append((30, "A root management app is installed."))
    if state and len(state.get("accessibility", ())) > 2:
        problems.append((10, "Several apps hold accessibility access. Keep only the ones you need."))
    return min(100, sum(p for p, _ in problems)), problems, goods


def permission_radar(apps: list, perm_short: str) -> list:
    """Apps that hold a granted dangerous permission. Apps from outside the store come first."""
    trusted = core.TRUSTED_INSTALLERS
    rows = [{"name": a["name"], "package": a["package"], "side": a.get("installer") not in trusted}
            for a in apps if perm_short in a.get("granted", [])]
    rows.sort(key=lambda r: (not r["side"], r["name"].lower()))
    return rows
