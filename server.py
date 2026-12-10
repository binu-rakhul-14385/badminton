#!/usr/bin/env python3
"""Badminton — court cost splitter + "Who's in" + the 8:45 PM player list. Standard library only.
Moved out of Phoenix (Binu's Mac) on 2026-12-04 and hosted on mdmqa-w11-5 (service "Badminton", port 1001, HTTPS).

Pages
- /  and /play        the members' page: every name; tap yours to say you will play. No passcode. Names only, never money,
                      never the order, the priority or the list (Binu 2026-12-04: the list is shown only to him, in the
                      console's third section "Players list"; after 8:45 PM members see "Taps are closed").
- /admin              Binu's console (passcode): dues, court payments, members, the Who's in panel. Code 000000 (or 0000) = view only.

The 8:45 PM list (Binu, 2026-12-04)
- Every weekday (Mon-Fri) at 20:45 IST the scheduler makes the day's list of `play_slots` (6) players from the people who tapped.
- Priority: people who did NOT play on the last game day come first; people who played on the last game day come last.
  Inside each group, whoever tapped first comes first. If there are only 3 new people, the other 3 come from last day's players.
- "Last game day" = the latest earlier day with a recorded day (Dues -> Save day) or, if none was recorded, a made list.
- After the list is made, taps for that day stop. Binu can remake or clear it in the console.

Data: data/badminton.json (members, packs, sessions, payments, polls, picks, play_slots, play_closed).
API
- GET  /api/play?d=   POST /api/play {date, id, in}            (public, same-origin JSON, 20 a minute per address)
- GET  /api/badminton  POST /api/badminton {action: ...}         (session; POST owner only)
- GET  /api/play/admin?d=                                        (owner/guest: order, priority, the preview list)
- POST /auth/setup {pin, confirm, key}  /auth/login {pin}  /auth/logout
  The first passcode needs the one-time key in data/setup.key (printed in the service log); the file is deleted on use.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("BD_DATA", os.path.join(HERE, "data"))
STATIC = os.path.join(HERE, "static")
BADMINTON = os.path.join(DATA, "badminton.json")
AUTH = os.path.join(DATA, "auth.json")
SETUP_KEY = os.path.join(DATA, "setup.key")
PORT = int(os.environ.get("BD_PORT", "1001"))
HOST = os.environ.get("BD_HOST", "0.0.0.0")
CERT = os.environ.get("BD_CERT", r"C:\QA TOOL KIT\mdm-build-tool\certs\server.crt")
KEY = os.environ.get("BD_KEY", r"C:\QA TOOL KIT\mdm-build-tool\certs\server.key")
PUBLIC_URL = os.environ.get("BD_PUBLIC_URL", "https://mdmqa-w11-5.csez.zohocorpin.com:1001")
IST = timezone(timedelta(hours=5, minutes=30))
PICK_AT = (20, 45)                 # 8:45 PM, Monday-Friday
PLAY_DAYS = 7
GUEST_PINS = ("000000", "0000")    # open the console view-only; not a secret (six zeros fit the 6-dot screen)
LOCK = threading.RLock()
SESSIONS = {}                      # token -> [expiry, role]
SESSION_TTL = 12 * 3600
FAILS = {"n": 0, "until": 0.0}
PLAY_RATE = {}
TLS = False
IMAGES = {"/phoenix.gif": ("phoenix-160.gif", "image/gif"), "/phoenix-64.png": ("phoenix-64.png", "image/png"),
          "/favicon.ico": ("phoenix-64.png", "image/png")}


# ---------------------------------------------------------------- utilities
def now_ist():
    return datetime.now(IST)


def today():
    return now_ist().date()


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


def num(x, name="value"):
    try:
        v = float(x)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number")
    if v != v or v in (float("inf"), float("-inf")):
        raise ValueError(f"{name} invalid")
    return v


def valid_date(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d").date().isoformat()
    except Exception:
        raise ValueError("date must be YYYY-MM-DD")


def log(msg):
    sys.stderr.write(f"{now_ist():%Y-%m-%d %H:%M:%S} {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------- auth
def _hash(pin, salt):
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 300_000)


def pin_set():
    return os.path.exists(AUTH)


def ensure_setup_key():
    """No passcode yet: make a one-time key so only the person who can read the service log can set it."""
    if pin_set():
        return None
    k = load_json(SETUP_KEY, None)
    if not k:
        k = secrets.token_urlsafe(12)
        save_json(SETUP_KEY, k)
    return k


def set_pin(pin, key):
    k = load_json(SETUP_KEY, None)
    if not k or not hmac.compare_digest(str(key), str(k)):
        raise ValueError("this setup link is not valid; use the link from the service log")
    if not re.fullmatch(r"\d{6,8}", pin):
        raise ValueError("passcode must be 6 to 8 digits (this server is on the network)")
    if len(set(pin)) == 1 or pin in "0123456789" or pin in "9876543210":
        raise ValueError("choose a less obvious passcode")
    salt = secrets.token_bytes(16)
    save_json(AUTH, {"salt": base64.b64encode(salt).decode(), "hash": base64.b64encode(_hash(pin, salt)).decode()})
    try:
        os.remove(SETUP_KEY)
    except OSError:
        pass


def check_pin(pin):
    t = time.time()
    if t < FAILS["until"]:
        raise ValueError(f"too many attempts, wait {int(FAILS['until'] - t)} s")
    a = load_json(AUTH, None)
    if a and hmac.compare_digest(_hash(pin, base64.b64decode(a["salt"])), base64.b64decode(a["hash"])):
        FAILS["n"] = 0
        return "owner"
    if any(hmac.compare_digest(pin.encode(), g.encode()) for g in GUEST_PINS):
        return "guest"
    FAILS["n"] += 1
    if FAILS["n"] >= 5:
        FAILS["until"] = t + 60 * min(15, FAILS["n"] - 4)
    raise ValueError("wrong passcode")


def new_session(role):
    tok = secrets.token_urlsafe(32)
    if len(SESSIONS) > 500:
        for k in [k for k, v in SESSIONS.items() if v[0] < time.time()]:
            SESSIONS.pop(k, None)
    SESSIONS[tok] = [time.time() + SESSION_TTL, role]
    return tok


def session_role(handler):
    m = re.search(r"(?:^|;\s*)bd_session=([A-Za-z0-9_\-]+)", handler.headers.get("Cookie", ""))
    if not m:
        return None
    ent = SESSIONS.get(m.group(1))
    if not ent or ent[0] < time.time():
        SESSIONS.pop(m.group(1), None)
        return None
    ent[0] = time.time() + SESSION_TTL
    return ent[1]


# ---------------------------------------------------------------- dues (unchanged from Phoenix)
# Court is paid as a pack (amount for N days). Each played day costs amount / N, split equally among the
# members who played that day. A member's share = sum of their per-day splits; due = share - payments.
def _bd_load():
    b = load_json(BADMINTON, {})
    for k in ("members", "packs", "sessions", "payments"):
        b.setdefault(k, [])
    b.setdefault("polls", {})
    b.setdefault("picks", {})
    return b


def _bd_save(b):
    save_json(BADMINTON, b)


def _money(x, name="amount", hi=1_000_000):
    v = num(x, name)
    if v <= 0 or v > hi:
        raise ValueError(f"{name} must be more than 0 and at most {hi:,}")
    return round(v, 2)


def _bd_pack_usage(b):
    used = {p["id"]: 0 for p in b["packs"]}
    for s in b["sessions"]:
        used[s["pack_id"]] = used.get(s["pack_id"], 0) + 1
    return used


def _bd_active_pack(b):
    used = _bd_pack_usage(b)
    for p in sorted(b["packs"], key=lambda p: (p["start"], p["id"]), reverse=True):
        if used.get(p["id"], 0) < p["days"]:
            return p
    return None


def badminton_view():
    b = _bd_load()
    per_day = {p["id"]: p["amount"] / p["days"] for p in b["packs"]}
    used = _bd_pack_usage(b)
    share, days, paid = {}, {}, {}
    sessions = []
    for s in sorted(b["sessions"], key=lambda s: s["date"], reverse=True):
        cost = per_day.get(s["pack_id"], 0.0)
        each = cost / max(1, len(s["members"]))
        for m in s["members"]:
            share[m] = share.get(m, 0.0) + each
            days[m] = days.get(m, 0) + 1
        sessions.append({**s, "day_cost": round(cost, 2), "per_head": round(each, 2)})
    for p in b["payments"]:
        paid[p["member_id"]] = paid.get(p["member_id"], 0.0) + p["amount"]
    members = []
    for m in b["members"]:
        sh, pd = share.get(m["id"], 0.0), paid.get(m["id"], 0.0)
        members.append({**m, "active": m.get("active", True), "me": bool(m.get("me")), "days": days.get(m["id"], 0),
                        "share": round(sh, 2), "paid": round(pd, 2), "due": 0.0 if m.get("me") else round(sh - pd, 2)})
    packs = [{**p, "used": used.get(p["id"], 0), "per_day": round(per_day[p["id"]], 2)}
             for p in sorted(b["packs"], key=lambda p: (p["start"], p["id"]))]
    act = _bd_active_pack(b)
    me_ids = {m["id"] for m in members if m["me"]}
    play = {"slots": int(b.get("play_slots", 6)), "url": PUBLIC_URL, "closed": b.get("play_closed", []),
            "pick_at": "%02d:%02d" % PICK_AT}
    return {"members": members, "packs": packs, "active_pack": act["id"] if act else None, "sessions": sessions, "play": play,
            "payments": sorted(b["payments"], key=lambda p: (p["date"], p.get("ts", "")), reverse=True),
            "totals": {"collected": round(sum(p["amount"] for p in b["payments"] if p["member_id"] not in me_ids), 2),
                       "outstanding": round(sum(max(0.0, m["due"]) for m in members), 2)}}


# ---------------------------------------------------------------- who's in + the 8:45 PM list
def _is_game_day(d):
    return date.fromisoformat(d).weekday() < 5


def _play_window():
    t = today()
    out = [(t + timedelta(days=i)).isoformat() for i in range(PLAY_DAYS + 3)]
    return [d for d in out if _is_game_day(d)][:5]


def _play_state(b, d):
    if d < today().isoformat():
        return "past"
    if any(s["date"] == d for s in b["sessions"]):
        return "played"
    if d in b["picks"]:
        return "picked"
    if not _is_game_day(d):
        return "weekend"
    if d in b.get("play_closed", []):
        return "closed"
    if d not in _play_window():
        return "far"
    return "open"


PLAY_WHY = {"past": "This day is over.", "played": "Binu has recorded who played on this day.",
            "picked": "Taps are closed for this day. Binu will share the players.", "weekend": "No game on weekends.",
            "closed": "Binu has closed the list for this day.", "far": "You can answer for the next 5 game days only."}


def last_game_day(b, d):
    """(date, [member ids]) of the latest game day before d: a recorded day wins over a made list."""
    days = {s["date"]: s["members"] for s in b["sessions"] if s["date"] < d}
    for k, p in b["picks"].items():
        if k < d and k not in days:
            days[k] = p["players"]
    if not days:
        return None, []
    k = max(days)
    return k, list(days[k])


def make_list(b, d):
    """Priority list for day d: fresh people (did not play on the last game day) first, then last day's players;
    tap order inside each group. Returns (players, standby, last_day, fresh_ids)."""
    active = {m["id"] for m in b["members"] if m.get("active", True)}
    votes = [x["id"] for x in b["polls"].get(d, []) if x["id"] in active]
    last_day, last = last_game_day(b, d)
    fresh = [v for v in votes if v not in last]
    again = [v for v in votes if v in last]
    order = fresh + again
    slots = int(b.get("play_slots", 6))
    return order[:slots], order[slots:], last_day, fresh


def do_pick(d, auto):
    with LOCK:
        b = _bd_load()
        players, standby, last_day, fresh = make_list(b, d)
        b["picks"][d] = {"players": players, "standby": standby, "last_day": last_day, "fresh": fresh,
                         "at": now_ist().isoformat(timespec="seconds"), "auto": bool(auto)}
        keep = (today() - timedelta(days=90)).isoformat()
        b["picks"] = {k: v for k, v in b["picks"].items() if k >= keep}
        _bd_save(b)
    log(f"list made for {d} ({'8:45 PM scheduler' if auto else 'by Binu'}): {len(players)} players, {len(standby)} standby")


def scheduler():
    """Mon-Fri at 20:45 IST: make today's list once. Catches up if the server was down at 8:45 PM (same day only)."""
    while True:
        try:
            n = now_ist()
            d = n.date().isoformat()
            if n.weekday() < 5 and (n.hour, n.minute) >= PICK_AT:
                b = _bd_load()
                if d not in b["picks"] and not any(s["date"] == d for s in b["sessions"]):
                    do_pick(d, auto=True)
        except Exception as e:
            log(f"scheduler: {e}")
        time.sleep(20)


def _names(b):
    return {m["id"]: m["name"] for m in b["members"]}


def play_view(d=None):
    """Public view: names and who tapped (sorted by name). No order, no priority, no counts."""
    b = _bd_load()
    d = valid_date(d) if d else (_play_window() or [today().isoformat()])[0]
    active = [m for m in b["members"] if m.get("active", True)]
    nm = _names(b)
    tapped = sorted({x["id"] for x in b["polls"].get(d, []) if x["id"] in {m["id"] for m in active}}, key=lambda i: nm[i].lower())
    st = _play_state(b, d)
    sess = next((s for s in b["sessions"] if s["date"] == d), None)
    shown = {m["id"]: m["name"] for m in active}
    for i in (sess["members"] if sess else []):
        if i in nm:
            shown[i] = nm[i]
    return {"date": d, "today": today().isoformat(), "state": st, "why": PLAY_WHY.get(st, ""), "pick_at": "%d:%02d PM" % (PICK_AT[0] - 12, PICK_AT[1]),
            "members": sorted(({"id": k, "name": v} for k, v in shown.items()), key=lambda m: m["name"].lower()),
            "tapped": tapped, "played": sess["members"] if sess else None,
            "days": [{"date": x, "state": _play_state(b, x)} for x in _play_window()]}


def play_admin(d=None):
    """Owner view: tap order with times, who is fresh vs played last time, and the list as it would be made now."""
    v = play_view(d)
    b = _bd_load()
    d = v["date"]
    active = {m["id"] for m in b["members"] if m.get("active", True)}
    votes = [x for x in b["polls"].get(d, []) if x["id"] in active]
    players, standby, last_day, fresh = make_list(b, d)
    v.update({"slots": int(b.get("play_slots", 6)), "votes": votes, "last_day": last_day,
              "last_players": last_game_day(b, d)[1], "fresh": fresh,
              "preview": {"players": players, "standby": standby}, "pick": b["picks"].get(d),
              "days": [{"date": x, "state": _play_state(b, x), "n": sum(1 for y in b["polls"].get(x, []) if y["id"] in active)}
                       for x in _play_window()]})
    return v


def post_play(body, by_owner=False):
    d = valid_date(str(body.get("date", "")))
    mid, want = str(body.get("id", "")), bool(body.get("in"))
    with LOCK:
        b = _bd_load()
        if not any(m["id"] == mid and m.get("active", True) for m in b["members"]):
            raise ValueError("That name is not in the list any more")
        st = _play_state(b, d)
        if st != "open" and not (by_owner and st in ("closed", "far", "picked")):
            raise ValueError(PLAY_WHY.get(st, "This day is not open"))
        lst = b["polls"].setdefault(d, [])
        cur = next((x for x in lst if x["id"] == mid), None)
        if want and not cur:
            lst.append({"id": mid, "ts": now_ist().strftime("%Y-%m-%dT%H:%M:%S")})
        elif not want and cur:
            lst.remove(cur)
        keep = (today() - timedelta(days=90)).isoformat()
        b["polls"] = {k: v for k, v in b["polls"].items() if k >= keep and v}
        _bd_save(b)
    return play_view(d)


def play_rate_ok(ip):
    t = time.time()
    if len(PLAY_RATE) > 2000:
        PLAY_RATE.clear()
    q = [x for x in PLAY_RATE.get(ip, []) if t - x < 60]
    ok = len(q) < 20
    if ok:
        q.append(t)
    PLAY_RATE[ip] = q
    return ok


def post_badminton(body):
    act = body.get("action")
    if act == "play_set":
        post_play(body, by_owner=True)
        return {"ok": True, **badminton_view(), "pv": play_admin(str(body.get("date")))}
    if act in ("pick_now", "pick_clear"):
        d = valid_date(str(body.get("date", "")))
        if act == "pick_now":
            with LOCK:
                b = _bd_load()
                if any(s["date"] == d for s in b["sessions"]):
                    raise ValueError("this day is already recorded; edit it in Days played")
            do_pick(d, auto=False)
        else:
            with LOCK:
                b = _bd_load()
                b["picks"].pop(d, None)
                _bd_save(b)
        return {"ok": True, **badminton_view(), "pv": play_admin(d)}
    with LOCK:
        b = _bd_load()

        def member(i):
            m = next((x for x in b["members"] if x["id"] == str(i)), None)
            if m is None:
                raise ValueError("unknown member")
            return m

        if act == "member_add":
            name = " ".join(str(body.get("name", "")).split())
            if not 1 <= len(name) <= 40:
                raise ValueError("name must be 1 to 40 characters")
            if any(m["name"].lower() == name.lower() and m.get("active", True) for m in b["members"]):
                raise ValueError(f"{name} is already in the list")
            if len(b["members"]) >= 60:
                raise ValueError("too many members")
            b["members"].append({"id": secrets.token_hex(5), "name": name, "active": True, "me": False})
        elif act == "member_me":
            m = member(body.get("id"))
            turn_on = not m.get("me")
            for x in b["members"]:
                x["me"] = False
            m["me"] = turn_on
        elif act == "member_remove":
            m = member(body.get("id"))
            if any(m["id"] in s["members"] for s in b["sessions"]) or any(p["member_id"] == m["id"] for p in b["payments"]):
                m["active"] = False
            else:
                b["members"].remove(m)
        elif act == "member_restore":
            member(body.get("id"))["active"] = True
        elif act == "pack_add":
            amount = _money(body.get("amount"), "amount")
            days = num(body.get("days"), "days")
            if days != int(days) or not 1 <= days <= 366:
                raise ValueError("days must be a whole number from 1 to 366")
            start = valid_date(str(body.get("start") or today().isoformat()))
            b["packs"].append({"id": secrets.token_hex(5), "amount": amount, "days": int(days), "start": start})
        elif act == "pack_edit":
            pk = next((x for x in b["packs"] if x["id"] == str(body.get("id", ""))), None)
            if pk is None:
                raise ValueError("unknown court payment")
            amount = _money(body.get("amount"), "amount")
            days = num(body.get("days"), "days")
            if days != int(days) or not 1 <= days <= 366:
                raise ValueError("days must be a whole number from 1 to 366")
            used = _bd_pack_usage(b).get(pk["id"], 0)
            if int(days) < used:
                raise ValueError(f"{used} days are already recorded on this payment, so days cannot be fewer than {used}")
            pk.update({"amount": amount, "days": int(days), "start": valid_date(str(body.get("start") or pk["start"]))})
        elif act == "pack_remove":
            pid = str(body.get("id", ""))
            if any(s["pack_id"] == pid for s in b["sessions"]):
                raise ValueError("days are recorded on this court payment; delete those days first")
            b["packs"] = [p for p in b["packs"] if p["id"] != pid]
        elif act == "session_save":
            d = valid_date(str(body.get("date", "")))
            ms = list(dict.fromkeys(str(x) for x in (body.get("members") or [])))
            if not ms:
                raise ValueError("pick who played")
            if not set(ms) <= {m["id"] for m in b["members"]}:
                raise ValueError("unknown member in the list")
            ex = next((s for s in b["sessions"] if s["date"] == d), None)
            if ex:
                ex["members"] = ms
            else:
                if not {m["id"] for m in b["members"] if m.get("active", True)} >= set(ms):
                    raise ValueError("a removed member cannot be added to a new day")
                p = _bd_active_pack(b)
                if p is None:
                    raise ValueError("add the court payment first" if not b["packs"]
                                     else "all paid court days are used; add the next court payment")
                b["sessions"].append({"id": secrets.token_hex(5), "date": d, "pack_id": p["id"], "members": ms})
        elif act == "session_remove":
            sid = str(body.get("id", ""))
            b["sessions"] = [s for s in b["sessions"] if s["id"] != sid]
        elif act == "pay":
            m = member(body.get("member_id"))
            b["payments"].append({"id": secrets.token_hex(5), "member_id": m["id"], "amount": _money(body.get("amount")),
                                  "date": valid_date(str(body.get("date") or today().isoformat())),
                                  "note": str(body.get("note", ""))[:80], "ts": now_ist().strftime("%Y-%m-%dT%H:%M:%S")})
        elif act == "pay_remove":
            pid = str(body.get("id", ""))
            b["payments"] = [p for p in b["payments"] if p["id"] != pid]
        elif act == "play_slots":
            n = num(body.get("slots"), "spots")
            if n != int(n) or not 2 <= n <= 40:
                raise ValueError("court spots must be a whole number from 2 to 40")
            b["play_slots"] = int(n)
        elif act == "play_close":
            d = valid_date(str(body.get("date", "")))
            closed = [x for x in b.get("play_closed", []) if x >= today().isoformat() and x != d]
            if body.get("closed"):
                closed.append(d)
            b["play_closed"] = sorted(closed)
        else:
            raise ValueError("unknown action")
        _bd_save(b)
    out = {"ok": True, **badminton_view()}
    if str(act).startswith("play_") and body.get("date"):
        out["pv"] = play_admin(str(body["date"]))
    return out


# ---------------------------------------------------------------- http
def page(name, **subs):
    with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
        s = fh.read()
    for k, v in subs.items():
        s = s.replace(f"__{k}__", v)
    return s


class H(BaseHTTPRequestHandler):
    server_version = "Badminton"
    timeout = 20                     # seconds a connection may sit idle
    sys_version = ""

    def log_message(self, fmt, *args):
        log(f"{self.client_address[0]} {fmt % args}")

    def send(self, code, body, ctype="application/json", cookie=None, extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text") or ctype == "application/json" else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if TLS:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if cookie:
            self.send_header("Set-Cookie", cookie + ("; Secure" if TLS else ""))
        self.end_headers()
        self.wfile.write(body)

    def origin_ok(self):
        host = self.headers.get("Host", "")
        o = self.headers.get("Origin") or ""
        ref = self.headers.get("Referer") or ""
        base = ("https://" if TLS else "http://") + host
        return bool(host) and (o == base if o else ref.startswith(base + "/"))

    def read_body(self):
        try:
            n = max(0, int(self.headers.get("Content-Length", "0")))
        except ValueError:
            n = 0
        if n > 65536:
            self.close_connection = True
            return None
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/health":
                return self.send(200, "ok", "text/plain")
            if u.path in IMAGES:
                name, ctype = IMAGES[u.path]
                with open(os.path.join(STATIC, name), "rb") as fh:
                    return self.send(200, fh.read(), ctype, extra={"Cache-Control": "max-age=86400"})
            if u.path in ("/", "/play"):
                return self.send(200, page("play.html"), "text/html")
            if u.path == "/api/play":
                return self.send(200, json.dumps(play_view(q.get("d", [""])[0] or None)))
            role = session_role(self)
            if u.path in ("/admin", "/admin/"):
                if not role:
                    return self.send(200, lock_page(), "text/html")
                return self.send(200, page("admin.html", ROLE=role), "text/html")
            if not role:
                return self.send(401, json.dumps({"error": "locked"}))
            if u.path == "/api/badminton":
                return self.send(200, json.dumps(badminton_view()))
            if u.path == "/api/play/admin":
                return self.send(200, json.dumps(play_admin(q.get("d", [""])[0] or None)))
            return self.send(404, "not found", "text/plain")
        except ValueError as e:
            return self.send(400, json.dumps({"error": str(e)}))
        except Exception as e:
            log(f"GET {u.path}: {e!r}")
            return self.send(500, json.dumps({"error": "server error"}))

    def do_POST(self):
        u = urlparse(self.path)
        raw = self.read_body()
        if raw is None:
            return self.send(413, json.dumps({"error": "too large"}))
        if not self.origin_ok() or self.headers.get("X-Requested-With") != "fetch" \
                or not self.headers.get("Content-Type", "").startswith("application/json"):
            return self.send(403, json.dumps({"error": "forbidden"}))
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                raise ValueError("bad request")
            if u.path == "/api/play":
                if not play_rate_ok(self.client_address[0]):
                    return self.send(429, json.dumps({"error": "Too many taps. Wait a minute and try again."}))
                if len(raw) > 2048:
                    return self.send(413, json.dumps({"error": "too large"}))
                return self.send(200, json.dumps(post_play(body)))
            ck = "bd_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d"
            if u.path == "/auth/setup":
                if pin_set():
                    return self.send(403, json.dumps({"error": "passcode already set"}))
                if body.get("pin") != body.get("confirm"):
                    return self.send(400, json.dumps({"error": "passcodes do not match"}))
                set_pin(str(body.get("pin", "")), str(body.get("key", "")))
                log("owner passcode set")
                return self.send(200, json.dumps({"ok": True}), cookie=ck % (new_session("owner"), SESSION_TTL))
            if u.path == "/auth/login":
                role = check_pin(str(body.get("pin", "")))
                return self.send(200, json.dumps({"ok": True, "role": role}), cookie=ck % (new_session(role), SESSION_TTL))
            if u.path == "/auth/logout":
                m = re.search(r"(?:^|;\s*)bd_session=([A-Za-z0-9_\-]+)", self.headers.get("Cookie", ""))
                if m:
                    SESSIONS.pop(m.group(1), None)
                return self.send(200, json.dumps({"ok": True}), cookie="bd_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
            role = session_role(self)
            if not role:
                return self.send(401, json.dumps({"error": "locked"}))
            if role != "owner":
                return self.send(403, json.dumps({"error": "view only: the guest code cannot change anything"}))
            if u.path == "/api/badminton":
                return self.send(200, json.dumps(post_badminton(body)))
            return self.send(404, json.dumps({"error": "not found"}))
        except ValueError as e:
            return self.send(400, json.dumps({"error": str(e)}))
        except Exception as e:
            log(f"POST {u.path}: {e!r}")
            return self.send(500, json.dumps({"error": "server error"}))


def lock_page():
    if not pin_set():
        return page("lock.html", TITLE="Set a passcode", SUB="6 to 8 digits. Only you will know it.",
                    STEPS="<div class=steps><span></span><span></span></div>", BTN="Continue", AC="new-password", MODE="setup")
    return page("lock.html", TITLE="Welcome back", SUB="Enter your passcode to open Badminton.", STEPS="", BTN="Unlock",
                AC="current-password", MODE="login")


if __name__ == "__main__":
    os.makedirs(DATA, exist_ok=True)
    srv = ThreadingHTTPServer((HOST, PORT), H)
    srv.daemon_threads = True
    if CERT and KEY and os.path.exists(CERT) and os.path.exists(KEY) and os.environ.get("BD_TLS", "1") != "0":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(CERT, KEY)
        # handshake on first read, in the request thread: a stalled client cannot block accept()
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
        TLS = True
    threading.Thread(target=scheduler, daemon=True, name="scheduler").start()
    log(f"Badminton on {'https' if TLS else 'http'}://{HOST}:{PORT}  data={DATA}  public={PUBLIC_URL}")
    k = ensure_setup_key()
    if k:
        log(f"NO PASSCODE YET. Open {PUBLIC_URL}/admin?key={k} to set it (one-time link).")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
