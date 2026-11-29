"""GUBA WhatsApp Guard - detection and bookkeeping logic.

Pure functions plus small file helpers. It runs in the app AND in the background service, so it must not import
Kivy. It never looks up who owns a number and never contacts WhatsApp: it only reads the notification lines that the
Java listener (WaListener) wrote into this app's private folder, classifies them on the phone, and keeps a private
ledger of numbers the USER decided are spam. Reporting is always done by the user inside WhatsApp.
(Arabic keywords are written as escapes by the build step so the shipped source stays ASCII.)
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import core
import shieldcore as sc

INBOX = "wa_inbox.jsonl"
LEDGER = "wa_ledger.json"
STATE = "wa_state.json"
PACKAGES = ("com.whatsapp", "com.whatsapp.w4b")
SPAM_CATS = ["Scam or fraud", "Fake job or task", "Investment or crypto", "Phishing link", "Harassment or threats",
             "Marketing spam", "Impersonation", "Other"]

# ------------------------------------------------------------------ WhatsApp specific scam rules
# (points, label, english keywords, arabic keywords)
WA_RULES = [
    (40, "Asks you to send a verification code",
     ("send me the code", "6-digit code", "6 digit code", "verification code", "code by mistake", "code i sent",
      "forward the code", "send the code", "sent you a code"),
     ("\u0643\u0648\u062f \u0628\u0627\u0644\u063a\u0644\u0637", "\u0628\u0639\u062a\u0644\u0643 \u0643\u0648\u062f", "\u0627\u0628\u0639\u062a\u0644\u064a \u0627\u0644\u0643\u0648\u062f", "\u0627\u0631\u0633\u0644 \u0627\u0644\u0643\u0648\u062f", "\u0631\u0645\u0632 \u0627\u0644\u062a\u062d\u0642\u0642", "\u0627\u0644\u0643\u0648\u062f \u0627\u0644\u0644\u064a \u0648\u0635\u0644\u0643", "\u0627\u0628\u0639\u062a\u0644\u064a \u0627\u0644\u0631\u0645\u0632")),
    (35, "Pretends to be a relative with a new number",
     ("hi mum", "hi mom", "hi dad", "new number", "lost my phone", "phone broke", "my phone is broken",
      "dropped my phone", "this is my new"),
     ("\u0631\u0642\u0645\u064a \u0627\u0644\u062c\u062f\u064a\u062f", "\u062a\u0644\u064a\u0641\u0648\u0646\u064a \u0628\u0627\u0638", "\u0645\u0648\u0628\u0627\u064a\u0644\u064a \u0628\u0627\u0638", "\u0645\u0648\u0628\u0627\u064a\u0644\u064a \u0648\u0642\u0639", "\u062f\u0647 \u0631\u0642\u0645\u064a \u0627\u0644\u062c\u062f\u064a\u062f", "\u0631\u0642\u0645 \u062c\u062f\u064a\u062f")),
    (30, "Investment or crypto promise",
     ("investment", "guaranteed profit", "usdt", "bitcoin", "crypto", "forex", "trading signal", "passive income",
      "double your money", "daily profit", "earn daily", "high returns"),
     ("\u0627\u0633\u062a\u062b\u0645\u0627\u0631", "\u0627\u0631\u0628\u0627\u062d", "\u0623\u0631\u0628\u0627\u062d", "\u062a\u062f\u0627\u0648\u0644", "\u0631\u0628\u062d \u064a\u0648\u0645\u064a", "\u0639\u0645\u0644\u0627\u062a \u0631\u0642\u0645\u064a\u0629", "\u0643\u0631\u064a\u0628\u062a\u0648", "\u0636\u0627\u0639\u0641")),
    (30, "Fake job or online task offer",
     ("part-time job", "part time job", "work from home", "commission", "like videos", "rate products",
      "daily task", "we are hiring", "job offer", "per day"),
     ("\u0648\u0638\u064a\u0641\u0629", "\u0634\u063a\u0644 \u0645\u0646 \u0627\u0644\u0628\u064a\u062a", "\u0639\u0645\u0648\u0644\u0629", "\u0645\u0647\u0645\u0629 \u064a\u0648\u0645\u064a\u0629", "\u0641\u0631\u0635\u0629 \u0639\u0645\u0644", "\u0627\u0631\u0628\u062d")),
    (30, "Fake WhatsApp warning or update",
     ("whatsapp will be suspended", "whatsapp account will", "whatsapp gold", "whatsapp plus", "verify your whatsapp",
      "account will be banned", "whatsapp support", "whatsapp team", "update whatsapp", "whatsapp premium"),
     ("\u0648\u0627\u062a\u0633\u0627\u0628 \u0647\u064a\u062a\u0648\u0642\u0641", "\u062d\u0633\u0627\u0628\u0643 \u0639\u0644\u0649 \u0648\u0627\u062a\u0633\u0627\u0628", "\u062a\u062d\u062f\u064a\u062b \u0648\u0627\u062a\u0633\u0627\u0628", "\u0648\u0627\u062a\u0633\u0627\u0628 \u0627\u0644\u0630\u0647\u0628\u064a", "\u062f\u0639\u0645 \u0648\u0627\u062a\u0633\u0627\u0628", "\u0641\u0631\u064a\u0642 \u0648\u0627\u062a\u0633\u0627\u0628",
      "\u0648\u0627\u062a\u0633\u0627\u0628 \u0628\u0644\u0633")),
    (25, "Pushes you into a group or channel",
     ("join my group", "join our group", "join group", "chat.whatsapp.com", "whatsapp.com/channel", "vip group",
      "signals group", "add you to a group"),
     ("\u0627\u0646\u0636\u0645 \u0644\u0644\u062c\u0631\u0648\u0628", "\u0627\u0646\u0636\u0645 \u0627\u0644\u0649 \u0627\u0644\u062c\u0631\u0648\u0628", "\u0627\u0646\u0636\u0645 \u0625\u0644\u0649 \u0627\u0644\u0645\u062c\u0645\u0648\u0639\u0629", "\u062c\u0631\u0648\u0628 vip", "\u0627\u0636\u063a\u0637 \u0648\u0627\u0646\u0636\u0645")),
    (25, "Wrong-number opener used to start a scam chat",
     ("wrong number", "do you remember me", "we met at", "hello dear", "hi dear", "dear friend", "are you still in"),
     ("\u0631\u0642\u0645 \u063a\u0644\u0637", "\u0646\u0645\u0631\u0629 \u063a\u0644\u0637", "\u0641\u0627\u0643\u0631\u0646\u064a", "\u0639\u0632\u064a\u0632\u064a", "\u0639\u0632\u064a\u0632\u062a\u064a")),
    (30, "Threat or blackmail",
     ("i have your photos", "i will leak", "leak your", "legal action against you", "arrest warrant", "send money or"),
     ("\u0647\u0641\u0636\u062d\u0643", "\u0647\u0646\u0634\u0631 \u0635\u0648\u0631\u0643", "\u0628\u0644\u0627\u063a \u0636\u062f\u0643", "\u0645\u0630\u0643\u0631\u0629", "\u0642\u0636\u064a\u0629 \u0636\u062f\u0643")),
    (20, "Asks for money or a transfer",
     ("send money", "western union", "recharge card", "top up", "gift card", "vodafone cash", "instapay", "send me a balance",
      "urgent loan", "lend me"),
     ("\u062d\u0648\u0644 \u0644\u064a", "\u062d\u0648\u0644\u064a", "\u0633\u0644\u0641\u0646\u064a", "\u0627\u0631\u0633\u0644 \u0641\u0644\u0648\u0633", "\u0643\u0627\u0631\u062a \u0634\u062d\u0646", "\u0631\u0635\u064a\u062f", "\u0641\u0648\u062f\u0627\u0641\u0648\u0646 \u0643\u0627\u0634", "\u0627\u0646\u0633\u062a\u0627\u0628\u0627\u064a")),
    (18, "Promotional mass message",
     ("special offer", "discount", "% off", "buy now", "limited time", "free delivery", "order now", "promo", "special price"),
     ("\u0639\u0631\u0636 \u062e\u0627\u0635", "\u062e\u0635\u0645", "\u0627\u0634\u062a\u0631\u064a", "\u062a\u062e\u0641\u064a\u0636\u0627\u062a", "\u0627\u0637\u0644\u0628 \u0627\u0644\u0627\u0646", "\u0627\u0637\u0644\u0628 \u0627\u0644\u0622\u0646", "\u0639\u0631\u0648\u0636", "\u0633\u0639\u0631 \u062e\u0627\u0635")),
]

MOD_NAMES = ("gbwhatsapp", "gb whatsapp", "whatsapp plus", "whatsapp gold", "fmwhatsapp", "yowhatsapp", "ogwhatsapp",
             "whatsapp aero", "whatsapp pink", "whatsapp prime", "gbwhats", "yo whatsapp", "fouad", "mb whatsapp",
             "whatsapp mod", "whatsapp business mod")
OFFICIAL_HOSTS = ("whatsapp.com", "www.whatsapp.com", "web.whatsapp.com", "faq.whatsapp.com", "blog.whatsapp.com",
                  "api.whatsapp.com", "chat.whatsapp.com", "wa.me", "business.whatsapp.com", "whatsapp.net")
LOOKALIKE_RE = re.compile(r"(whats-?ap+|watsapp|whatsap\b|wa-?me|whatsupp|whatsapp-?(gold|plus|update|verify|login|support|web|premium))",
                          re.I)
URL_RE = core.URL_RE
NOISE_RE = re.compile(r"^(\d+ (new )?messages?|checking for new messages|whatsapp web is currently active|"
                      r"backup in progress|calling\.\.\.|ongoing call|incoming (voice|video) call|missed (voice|video) call)",
                      re.I)
NUM_TITLE = re.compile(r"^[+\u202a-\u202e\u00a0\d][\d\s\-().\u00a0\u202a-\u202e]{5,22}$")
NUM_IN_TEXT = re.compile(r"^(\+?[\d][\d\s\-().\u00a0]{6,20}):\s")


# ------------------------------------------------------------------ numbers
def number_key(raw: str) -> str:
    """Digits-only key for a phone number. Egyptian local 01x numbers become 20..."""
    d = re.sub(r"\D", "", raw or "")
    if d.startswith("00"):
        d = d[2:]
    if d.startswith("01") and len(d) == 11:
        d = "20" + d[1:]
    return d


def show_number(key: str) -> str:
    return "+" + key if key else ""


def extract_number(entry: dict):
    """The sender's number when WhatsApp shows one (an unsaved contact), else ''. Never a lookup."""
    title = (entry.get("title") or "").strip()
    if NUM_TITLE.match(title):
        return number_key(title)
    m = NUM_IN_TEXT.match(entry.get("text") or "")
    if m:
        return number_key(m.group(1))
    return ""


# ------------------------------------------------------------------ links
def analyze_wa_link(url: str):
    """Offline checks of a link that touches WhatsApp. Returns (score, findings[(pts, text)], kind)."""
    u = (url or "").strip()
    if not u:
        raise ValueError("Paste a link first.")
    if "://" not in u:
        u = "https://" + u
    m = re.match(r"https?://([^/\s?#:]+)([^\s]*)", u, re.I)
    if not m:
        raise ValueError("That does not look like a link.")
    host, rest = m.group(1).lower(), m.group(2)
    low = u.lower()
    f: list[tuple[int, str]] = []
    kind = "Other link"
    official = host in OFFICIAL_HOSTS or host.endswith(".whatsapp.com")
    if host == "chat.whatsapp.com":
        kind = "Group invite"
        f.append((15, "A group invite. Joining a group shows your number to every member"))
    elif host == "wa.me" or (host == "api.whatsapp.com" and "/send" in rest):
        kind = "Chat link"
        if re.search(r"[?&]text=", low):
            f.append((15, "A chat link with a ready-made message. Read it before you send anything"))
        f.append((5, "Opens a chat with a number you did not choose"))
    elif host in ("whatsapp.com", "www.whatsapp.com") and "/channel" in rest:
        kind = "Channel link"
        f.append((8, "A channel. Anyone can create one, official-looking names are easy to copy"))
    elif official:
        kind = "Official WhatsApp page"
    if not official and LOOKALIKE_RE.search(host):
        f.append((50, "The address imitates WhatsApp but is not a WhatsApp domain"))
        kind = "Look-alike site"
    if re.search(r"\.apk(\?|$)", low):
        f.append((40, "Downloads an APK file. WhatsApp updates only come from the Play Store"))
    if any(n in low for n in MOD_NAMES):
        f.append((45, "Mentions a modified WhatsApp (GB, Plus, Gold...). Mods can steal your chats and get your number banned"))
    if re.search(r"(update|verify|confirm|activate|unlock|premium)", low) and not official:
        f.append((20, "Asks you to update, verify or activate something outside the official app"))
    if host.split(".")[-1] in ("top", "xyz", "icu", "click", "site", "online", "live", "cfd", "buzz", "shop", "work", "vip") \
            and not official:
        f.append((15, "A cheap domain ending often used for throw-away scam pages"))
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        f.append((25, "The address is a raw IP number"))
    if host.count("-") >= 3:
        f.append((10, "A long address stuffed with dashes"))
    if "xn--" in host:
        f.append((25, "The address uses disguised (punycode) characters"))
    if "@" in rest.split("?")[0] or "@" in m.group(0).split("/")[2]:
        f.append((20, "The address hides the real site behind an @ sign"))
    return min(100, sum(p for p, _ in f)), sorted(f, reverse=True), kind


# ------------------------------------------------------------------ classification
def _hits(rule_words_en, rule_words_ar, text: str, low: str):
    return [w for w in rule_words_en if w in low] + [w for w in rule_words_ar if w in text]


def wa_text_findings(text: str):
    low = (text or "").lower()
    out = []
    for pts, label, en, ar in WA_RULES:
        h = _hits(en, ar, text or "", low)
        if h:
            out.append((pts, f"{label}: " + ", ".join(sorted(set(h))[:3])))
    return out


def new_context() -> dict:
    """Memory used to spot floods and copy-paste waves. Lives in the service (or the app)."""
    return {"recent": [], "texts": {}, "seen": []}


def _norm_text(t: str) -> str:
    return re.sub(r"\W+", " ", (t or "").lower()).strip()[:160]


def classify_entry(entry: dict, ctx: dict, ledger: dict | None = None, now: float | None = None) -> dict:
    """Verdict for one notification. Returns {score, verdict, reasons, number, urls, unsaved, group}."""
    now = now or time.time()
    text = entry.get("text") or ""
    number = extract_number(entry)
    group = bool(entry.get("group"))
    unsaved = bool(number) and not group
    core_score, core_find, urls = core.analyze_message(text[:3000])
    wa_find = wa_text_findings(text)
    wa_score = min(100, sum(p for p, _ in wa_find))
    score = max(core_score, wa_score) + min(core_score, wa_score) // 3
    reasons = [t for _p, t in sorted(wa_find, reverse=True)[:3]]
    for _p, t in core_find:
        if t not in reasons and len(reasons) < 5:
            reasons.append(t)
    for u in urls[:4]:
        try:
            ls, lf, kind = analyze_wa_link(u)
        except ValueError:
            continue
        if ls >= 20:
            score += min(30, ls // 2)
            reasons.append(f"Link: {lf[0][1]}" if lf else "Risky link")
    hit = score >= 20
    if unsaved and hit:
        score += 10
        reasons.append("Sender is not in your contacts")
        try:
            ps, _pf, _info = core.analyze_phone(number)
            if ps >= 15:
                score += 10
                reasons.append("The number itself has red flags")
        except ValueError:
            pass
    # flood: many messages from one unsaved sender in 10 minutes
    key = number or (entry.get("title") or "")[:40]
    if unsaved:
        ctx["recent"] = [r for r in ctx["recent"] if now - r[0] < 600]
        ctx["recent"].append((now, key))
        n = sum(1 for r in ctx["recent"] if r[1] == key)
        if n >= 4:
            score += 25
            reasons.append(f"Flooding: {n} messages in 10 minutes")
    # same text from different senders = copy-paste wave
    nt = _norm_text(text)
    if len(nt) >= 25 and not group:
        seen = ctx["texts"].setdefault(nt, [])
        seen[:] = [s for s in seen if now - s[0] < 3600]
        if all(s[1] != key for s in seen):
            seen.append((now, key))
        if len(seen) >= 2:
            score += 30
            reasons.append(f"The same text came from {len(seen)} different senders")
        if len(ctx["texts"]) > 200:
            ctx["texts"].clear()
    if ledger and number and number in ledger.get("items", {}):
        score = max(score, 45) + 10
        reasons.insert(0, "This number is already in your Spam Ledger")
    score = min(100, score)
    verdict = "SCAM" if score >= 55 else "SPAM" if score >= 30 else "OK"
    return {"score": score, "verdict": verdict, "reasons": reasons[:5], "number": number, "urls": urls,
            "unsaved": unsaved, "group": group}


def parse_inbox_text(raw: str) -> list:
    rows = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("pkg") in PACKAGES and not NOISE_RE.match((e.get("text") or "").strip()):
            rows.append(e)
    return rows


def take_inbox() -> list:
    """Atomically grab the lines the Java listener collected and clear them. Safe for app and service together."""
    p = Path(core.DATA_DIR) / INBOX
    work = p.with_suffix(".work")
    try:
        os.replace(p, work)
    except OSError:
        return []
    try:
        raw = work.read_text(encoding="utf-8", errors="replace")
    finally:
        try:
            work.unlink()
        except OSError:
            pass
    return parse_inbox_text(raw)


def process_entries(rows: list, ctx: dict, notify=True) -> list:
    """Classify, log events, fill the ledger. Returns the flagged results."""
    ledger = load_ledger()
    stats = load_state()
    cfg = wa_settings()
    notify = notify and cfg["notify"]
    flagged = []
    for e in sorted(rows, key=lambda r: r.get("t", 0)):
        sig = f"{e.get('title')}|{e.get('text')}"
        if sig in ctx["seen"] and e.get("t", 0) - ctx.get("last_t", 0) < 3000:
            continue  # WhatsApp re-posts the same notification when it updates it
        ctx["seen"] = (ctx["seen"] + [sig])[-60:]
        ctx["last_t"] = e.get("t", 0)
        res = classify_entry(e, ctx, ledger, now=e.get("t", 0) / 1000.0 or None)
        stats["seen"] = stats.get("seen", 0) + 1
        if res["verdict"] == "OK":
            continue
        stats[res["verdict"].lower()] = stats.get(res["verdict"].lower(), 0) + 1
        who = show_number(res["number"]) or (e.get("title") or "?")[:24]
        why = res["reasons"][0] if res["reasons"] else res["verdict"]
        sc.add_event("wa", f"{res['verdict']} from {who}", why, res["score"])
        flagged.append({**res, "who": who, "text": e.get("text", "")})
        if res["number"] and cfg["auto_ledger"]:
            ledger_add(res["number"], guess_category(res), source="auto", evidence=(e.get("text") or "")[:90],
                       ledger=ledger)
        if notify:
            sc.notify(f"WhatsApp: {res['verdict'].lower()} message", f"{who}: {why}"[:120],
                      4000 + int(res["score"]) + len(flagged))
    save_ledger(ledger)
    save_state(stats)
    return flagged


def guess_category(res: dict) -> str:
    r = " ".join(res.get("reasons", [])).lower()
    for needle, cat in (("investment", "Investment or crypto"), ("job", "Fake job or task"), ("link", "Phishing link"),
                        ("threat", "Harassment or threats"), ("relative", "Impersonation"), ("promotional", "Marketing spam"),
                        ("code", "Scam or fraud"), ("whatsapp", "Scam or fraud")):
        if needle in r:
            return cat
    return "Scam or fraud" if res.get("score", 0) >= 55 else "Marketing spam"


# ------------------------------------------------------------------ ledger
def load_ledger() -> dict:
    d = core.load_json(Path(core.DATA_DIR) / LEDGER, {})
    if not isinstance(d, dict) or not isinstance(d.get("items"), dict):
        d = {"items": {}}
    return d


def save_ledger(d: dict) -> None:
    p = Path(core.DATA_DIR) / LEDGER
    Path(core.DATA_DIR).mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(d))
    os.replace(tmp, p)


def ledger_add(raw_number: str, cat="Other", note="", source="manual", evidence="", ledger=None) -> str:
    """Add or update a number. Returns its key. Raises ValueError for a bad number."""
    key = number_key(raw_number)
    if not 6 <= len(key) <= 15:
        raise ValueError("That does not look like a phone number.")
    d = ledger if ledger is not None else load_ledger()
    it = d["items"].get(key)
    now = int(time.time())
    if it is None:
        it = {"cat": cat if cat in SPAM_CATS else "Other", "note": note[:140], "count": 0, "first": now, "last": now,
              "source": source, "reported": False, "evidence": []}
        d["items"][key] = it
    it["count"] += 1
    it["last"] = now
    if source == "manual":
        it["source"] = "manual"
        if cat in SPAM_CATS:
            it["cat"] = cat
        if note:
            it["note"] = note[:140]
    if evidence and len(it["evidence"]) < 5:
        it["evidence"].append({"t": now, "snip": evidence[:90]})
    if len(d["items"]) > 500:
        oldest = sorted(d["items"], key=lambda k: d["items"][k]["last"])[:50]
        for k in oldest:
            d["items"].pop(k, None)
    if ledger is None:
        save_ledger(d)
    return key


def ledger_mark_reported(key: str, value=True) -> None:
    d = load_ledger()
    if key in d["items"]:
        d["items"][key]["reported"] = bool(value)
        save_ledger(d)


def ledger_remove(key: str) -> None:
    d = load_ledger()
    d["items"].pop(key, None)
    save_ledger(d)


def ledger_clear() -> None:
    save_ledger({"items": {}})


def ledger_rows(cat: str = "", only_open: bool = False) -> list:
    rows = [{"key": k, **v} for k, v in load_ledger()["items"].items()]
    if cat:
        rows = [r for r in rows if r["cat"] == cat]
    if only_open:
        rows = [r for r in rows if not r["reported"]]
    rows.sort(key=lambda r: (-r["count"], -r["last"]))
    return rows


def ledger_stats() -> dict:
    rows = ledger_rows()
    by = {}
    for r in rows:
        by[r["cat"]] = by.get(r["cat"], 0) + 1
    return {"total": len(rows), "reported": sum(1 for r in rows if r["reported"]),
            "open": sum(1 for r in rows if not r["reported"]), "messages": sum(r["count"] for r in rows), "by_cat": by}


def ledger_export() -> str:
    """Plain text, one number per line: number | category | times | reported | note."""
    out = ["# GUBA WhatsApp Guard ledger. number | category | times | reported | note"]
    for r in ledger_rows():
        out.append(f"{show_number(r['key'])} | {r['cat']} | {r['count']} | {'yes' if r['reported'] else 'no'} | {r['note']}")
    return "\n".join(out)


def ledger_import(text: str) -> int:
    """Read the export format back (or just one number per line). Returns how many numbers were added."""
    d = load_ledger()
    n = 0
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        try:
            key = ledger_add(parts[0], parts[1] if len(parts) > 1 else "Other", parts[4] if len(parts) > 4 else "",
                             ledger=d)
        except ValueError:
            continue
        if len(parts) > 3 and parts[3].lower() == "yes":
            d["items"][key]["reported"] = True
        n += 1
    save_ledger(d)
    return n


def report_text(key: str) -> str:
    """A short factual summary the user can keep or give to the police or a bank."""
    it = load_ledger()["items"].get(key)
    if not it:
        raise ValueError("Number not in the ledger.")
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
    lines = [f"Number: {show_number(key)}", f"Type: {it['cat']}", f"Messages seen by this app: {it['count']}",
             f"First seen: {fmt(it['first'])}", f"Last seen: {fmt(it['last'])}"]
    if it["note"]:
        lines.append(f"My note: {it['note']}")
    for ev in it["evidence"]:
        lines.append(f"- {fmt(ev['t'])}: {ev['snip']}")
    lines.append("These lines come from my own WhatsApp notifications. I did not contact the sender.")
    return "\n".join(lines)


# ------------------------------------------------------------------ state, stats, events
def load_state() -> dict:
    d = core.load_json(Path(core.DATA_DIR) / STATE, {})
    return d if isinstance(d, dict) else {}


def save_state(d: dict) -> None:
    p = Path(core.DATA_DIR) / STATE
    Path(core.DATA_DIR).mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(d))
    os.replace(tmp, p)


def wa_events(limit=40) -> list:
    return [e for e in reversed(sc.load_events()) if e.get("kind") in ("wa", "wainfo", "error")][:limit]


def week_counts(now: float | None = None) -> list:
    """Flagged messages per day for the last 7 days, oldest first. Returns [(label, count)]."""
    now = now or time.time()
    days = [0] * 7
    for e in sc.load_events():
        if e.get("kind") != "wa":
            continue
        age = int((now - e["t"]) // 86400)
        if 0 <= age < 7:
            days[6 - age] += 1
    names = []
    for i in range(7):
        t = time.localtime(now - (6 - i) * 86400)
        names.append(time.strftime("%a", t))
    return list(zip(names, days))


def listener_enabled() -> bool:
    """Is notification access granted to this app? False outside Android."""
    try:
        from jnius import autoclass
        ctx = sc.get_context()
        Secure = autoclass("android.provider.Settings$Secure")
        flat = Secure.getString(ctx.getContentResolver(), "enabled_notification_listeners") or ""
        return ctx.getPackageName() in flat
    except Exception:
        return False


def wa_installed() -> dict:
    out = {}
    try:
        from jnius import autoclass
        pm = sc.get_context().getPackageManager()
        for p in PACKAGES:
            try:
                pm.getPackageInfo(p, 0)
                out[p] = True
            except Exception:
                out[p] = False
    except Exception:
        pass
    return out


def wa_settings() -> dict:
    s = core.load_settings()
    return {"on": s.get("wa_on", False), "notify": s.get("wa_notify", True), "auto_ledger": s.get("wa_auto_ledger", True)}


def wipe_collected() -> None:
    for name in (INBOX, "wa_inbox.work", LEDGER, STATE):
        try:
            (Path(core.DATA_DIR) / name).unlink()
        except OSError:
            pass
    sc.clear_events()


# ------------------------------------------------------------------ static guidance
REPORT_FLOWS = {
    "A number (chat)": [
        "Open the chat with that number in WhatsApp.",
        "Tap the name or number at the top, scroll down and tap Report.",
        "Tick the option to block the contact and delete the chat if you want, then confirm.",
        "WhatsApp receives the latest messages of that chat to review. It does not see your other chats.",
        "Come back to GUBA and mark the number as reported in your Spam Ledger.",
    ],
    "One message": [
        "Press and hold the message in the chat.",
        "Tap the three dots menu at the top, then Report.",
        "Confirm. Choose also to block the contact if you do not know them.",
        "Do not forward the message to friends as a warning. Screenshots or this app's ledger are safer proof.",
    ],
    "A group": [
        "Open the group and tap its name at the top.",
        "Scroll to the bottom and tap Report group.",
        "Confirm, and choose to exit the group and delete its chat.",
        "In Settings, Privacy, Groups choose My contacts so strangers cannot add you again.",
    ],
    "A channel or status": [
        "For a channel: open it, tap its name and choose Report channel.",
        "For a status: open the status, tap the three dots and choose Report.",
        "Unfollow the channel or mute the contact's status updates.",
    ],
    "Someone phoning you": [
        "In the call log, tap the call, then the number and choose Block or Report.",
        "In Settings, Privacy, Advanced turn on Silence unknown callers.",
        "Never read a code to a caller, even one who claims to be WhatsApp or a bank.",
    ],
}

REPORT_TIPS = [
    "Report and block the same number from inside WhatsApp. GUBA cannot and will not report for you.",
    "Keep your own proof: use the Spam Ledger evidence or take screenshots before you delete a chat.",
    "For money loss, threats or blackmail also tell your bank and the cybercrime police unit with the evidence.",
    "Reporting does not tell the sender it was you. WhatsApp decides what action to take.",
]

HIJACK = {
    "Someone sent me a verification code I did not ask for": [
        "Do not read, forward or type that code anywhere.",
        "A stranger is trying to register your number on their phone. Without the code they cannot.",
        "Turn on Two-step verification: Settings, Account, Two-step verification.",
        "If a person asks you for the code by chat or call, block and report them.",
    ],
    "A friend asked me for a code by mistake": [
        "Stop. This is the common hijack trick: your friend's account was taken and the attacker is using it.",
        "Do not send the code. Call your friend on a normal phone call to confirm.",
        "Tell your friend to follow the recovery steps and warn your mutual contacts.",
    ],
    "My WhatsApp logged me out and I cannot get back in": [
        "Install or open WhatsApp and register with your own number again. Use the code sent by SMS to your own SIM.",
        "If it says the number is registered with two-step verification, you have 7 days to wait if you forgot the PIN.",
        "Once in, open Linked devices and log out of every device you do not know.",
        "Turn on Two-step verification with a PIN only you know and add a recovery email.",
        "Message your contacts from another account: ignore any money request sent in your name.",
        "If you cannot recover the account, contact WhatsApp support from the app's Help page.",
    ],
    "I think someone reads my chats (linked devices)": [
        "Open Settings, then Linked devices in WhatsApp.",
        "Log out of every device you do not recognise.",
        "Check Settings, Privacy, Security notifications is on.",
        "Change your phone lock and run a spyware scan on the phone.",
    ],
    "I opened a link or installed a fake WhatsApp": [
        "Uninstall the fake app now, then install WhatsApp from the Play Store only.",
        "Back up nothing from the fake app, it may contain the attacker's code.",
        "Check Linked devices and sign out of unknown ones.",
        "Change passwords of accounts you opened on this phone and turn on two-step verification.",
    ],
    "I sent money to a WhatsApp scammer": [
        "Call your bank or wallet now and ask to stop or reverse the transfer.",
        "Save proof: chat, number, account or wallet, transaction number.",
        "Report and block the number in WhatsApp, then report to the cybercrime police unit.",
        "Do not pay anyone who offers to recover your money. That is a second scam.",
    ],
}

WA_PRIVACY_FLAGS = [
    (15, "Two-step verification is OFF"),
    (10, "Anyone can add me to groups (Groups is set to Everyone)"),
    (10, "My profile photo is visible to Everyone"),
    (8, "My About and Last seen are visible to Everyone"),
    (8, "Silence unknown callers is OFF"),
    (10, "I never checked Linked devices"),
    (8, "Security notifications are OFF"),
    (6, "Link previews and unknown-link protection are not reviewed"),
    (8, "Chat backup is not end-to-end encrypted"),
    (10, "I use a modified WhatsApp (GB, Plus, Gold...)"),
    (6, "I auto-download media from everyone"),
    (8, "My phone has no screen lock or it is a simple one"),
]

PATTERNS = {
    "Verification code request": ("Someone messages you as a friend or as WhatsApp and asks for the 6-digit code you just got.",
                                  "The code lets them register your number on their phone and take the account.",
                                  "Never share it. Real staff never ask for it. Turn on two-step verification."),
    "Hi Mum / new number": ("A message says 'Hi Mum, I lost my phone, this is my new number' and soon asks for money.",
                            "It plays on parents' worry and urgency.",
                            "Call the old number or ask a question only the real person can answer before sending anything."),
    "Task and like scam": ("You are offered easy money for liking videos or rating products, paid small amounts first.",
                           "After a few real payments you are asked to deposit larger amounts that disappear.",
                           "Real jobs never charge you to work. Leave the chat and report it."),
    "Investment group": ("A stranger or a friend's hijacked account adds you to a VIP trading group full of happy members.",
                         "Most members are bots or scammers repeating fake profits.",
                         "Leave the group. Never move money to a platform sent by chat."),
    "Wrong number romance": ("A friendly 'sorry, wrong number' turns into weeks of chat and then an investment tip.",
                             "It is a slow scam built on trust.",
                             "Do not continue with strangers. Never invest because of someone you met by chat."),
    "Fake WhatsApp update or mod": ("A link says WhatsApp Gold, Plus or a new update and asks you to install an APK.",
                                    "It can read your chats and steal your account. Mods may also get your number banned.",
                                    "Update only from the Play Store. Check any APK with the APK Inspector."),
    "Fake support or ban warning": ("A message says your account will be suspended unless you verify through a link.",
                                    "WhatsApp does not send account warnings through chat messages.",
                                    "Ignore it. Check Settings inside the app if worried."),
    "Delivery or prize link": ("A message with a link says your parcel is held or you won a prize.",
                               "The link steals card details or installs malware.",
                               "Open the courier's official app yourself. Use the Link Check tool first."),
    "Blackmail": ("Someone says they have your photos or chats and demands money.",
                  "Paying almost never stops it and invites more demands.",
                  "Stop replying, keep the evidence, report and block, and tell someone you trust."),
    "Marketing spam": ("Shops and agents message you after getting your number from lists.",
                       "It is annoying and sometimes hides scams.",
                       "Report once, block, and set Groups privacy to My contacts."),
}


RESCUE = {
    "Screen broken, phone still on": [
        "Plug a USB mouse into the broken phone with an OTG adapter. Most Android phones show a pointer even when touch is dead.",
        "If the display shows nothing, connect the phone to a TV or monitor with a USB-C to HDMI cable (if the phone supports it).",
        "Unlock the phone with the mouse, then open WhatsApp, Settings, Linked devices, Link a device.",
        "Scan the QR code shown in GUBA WhatsApp Web with that phone's camera. WhatsApp must be logged in on that phone.",
        "No camera access? On the web page choose Link with phone number and type the 8-character code on the phone.",
    ],
    "Phone is dead or cannot be used": [
        "Take the SIM card out of the broken phone and put it in a working phone.",
        "Install WhatsApp, enter that number and wait for the SMS code (or ask for a voice call).",
        "If the same Google account had a Google Drive backup, restore it when WhatsApp offers.",
        "The broken phone is logged out automatically. That is expected.",
    ],
    "SIM lost or number does not receive SMS": [
        "Go to your carrier with your ID and ask for a replacement SIM for the same number.",
        "Put the new SIM in a working phone and register WhatsApp as in the step before.",
        "Do not give the code to anyone who offers to help you get in. That is how accounts are stolen.",
    ],
    "Before the next problem": [
        "Turn on Two-step verification with a PIN and a recovery email.",
        "Turn on chat backup to your own Google account.",
        "Keep one extra device in Linked devices so you can still read chats.",
        "Use this only for numbers and SIM cards that are yours.",
    ],
}
