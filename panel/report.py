"""Rapport hebdomadaire envoyé sur les canaux d'alerte (Discord / Telegram).

Chaque lundi (REPORT_DAY / REPORT_HOUR, heure de REPORT_TZ), le bilan des 7 jours
précédents : connexions, IP, logins, top 5 IP et pays, nouveaux fichiers, IP bannies,
signalements AbuseIPDB, avec la variation par rapport à la semaine d'avant.
La semaine déjà envoyée est notée dans SQLite (table meta) : pas de doublon au redémarrage.
"""
import os
import re
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import alerts
import store
from geoip import geo

try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo(os.environ.get("REPORT_TZ", "Europe/Paris"))
except Exception:  # noqa: BLE001
    TZ = timezone.utc


def _int(name, default, lo, hi):
    try:
        v = int(os.environ.get(name, default))
    except ValueError:
        return default
    return v if lo <= v <= hi else default


ENABLED = os.environ.get("REPORT_WEEKLY", "true").strip().lower() not in ("0", "false", "no", "off")
DAY = _int("REPORT_DAY", 0, 0, 6)     # 0 = lundi
HOUR = _int("REPORT_HOUR", 9, 0, 23)
JOURS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
ABUSEIPDB = bool(os.environ.get("ABUSEIPDB_API_KEY", "").strip())


def _utc(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def _nf(n):
    return f"{n:,}".replace(",", " ")


def _flag(cc):
    cc = (cc or "").upper()
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if re.fullmatch(r"[A-Z]{2}", cc) else "🏳️"


def _delta(now, before):
    if not before:
        return ""
    p = round((now - before) * 100 / before)
    return f" ({'▲' if p > 0 else '▼' if p < 0 else '='} {abs(p)} %)" if p else " (=)"


def _abuseipdb_reports(con, start, end):
    """Estimation des signalements AbuseIPDB : le plugin de Cowrie signale chaque IP qui tente
    un login, au plus une fois par 24 h. Il n'écrit ses envois que dans `docker logs`, que le panel
    ne peut pas lire : on compte donc les couples (IP, jour) avec une tentative de login
    (écart mesuré avec les vrais envois : environ 5 %)."""
    return con.execute(f"""SELECT COUNT(*) FROM (SELECT DISTINCT ip, substr(ts, 1, 10) FROM events
        WHERE sensor='cowrie' AND kind IN {store.LOGIN_KINDS} AND ts >= ? AND ts < ?)""", (start, end)).fetchone()[0]


def compute(con, start, end, bans_in_window):
    """Statistiques entre start et end (chaînes UTC « AAAA-MM-JJTHH:MM:SS »)."""
    w, a = "ts >= ? AND ts < ?", (start, end)
    row = con.execute(f"""SELECT SUM(kind='connect') c, COUNT(DISTINCT ip) ips,
        SUM(kind IN {store.LOGIN_KINDS}) tent, SUM(kind='login_ok') ok, SUM(kind='command') cmd
        FROM events WHERE ip IS NOT NULL AND {w}""", a).fetchone()
    s = {k: row[k] or 0 for k in ("c", "ips", "tent", "ok", "cmd")}

    s["top_ips"] = [dict(r) for r in con.execute(f"""SELECT ip, SUM(kind='connect') c,
        SUM(kind IN {store.LOGIN_KINDS}) tent FROM events WHERE ip IS NOT NULL AND {w}
        GROUP BY ip ORDER BY c DESC, tent DESC LIMIT 5""", a)]

    countries = Counter()
    names = {}
    for (ip,) in con.execute(f"SELECT DISTINCT ip FROM events WHERE ip IS NOT NULL AND {w}", a):
        g = geo(ip)
        if g["cc"]:
            countries[g["cc"]] += 1
            names[g["cc"]] = g["country"] or g["cc"].upper()
    s["top_countries"] = [(cc, names[cc], n) for cc, n in countries.most_common(5)]
    s["countries"] = len(countries)

    # Fichiers vus pour la première fois cette semaine
    s["files"] = [dict(r) for r in con.execute(f"""SELECT shasum, url, ip FROM events e
        WHERE kind='file' AND shasum IS NOT NULL AND {w}
          AND NOT EXISTS (SELECT 1 FROM events p WHERE p.kind='file' AND p.shasum=e.shasum AND p.ts < ?)
        GROUP BY shasum ORDER BY MIN(ts)""", (*a, start))]

    s["bans"] = bans_in_window(start, end)
    s["reported"] = _abuseipdb_reports(con, start, end) if ABUSEIPDB else None
    return s


def build(con, bans_in_window, now=None):
    now = (now or datetime.now(TZ)).astimezone(TZ)
    end = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start, prev = end - timedelta(days=7), end - timedelta(days=14)
    s = compute(con, _utc(start), _utc(end), bans_in_window)
    p = compute(con, _utc(prev), _utc(start), bans_in_window)

    last_day = end - timedelta(days=1)
    L = [f"📊 Bilan de la semaine : du {start:%d/%m} au {last_day:%d/%m}", ""]
    L.append(f"🔌 Connexions : {_nf(s['c'])}{_delta(s['c'], p['c'])}")
    L.append(f"🖥️ IP différentes : {_nf(s['ips'])}{_delta(s['ips'], p['ips'])} · {s['countries']} pays")
    L.append(f"🔑 Tentatives de login : {_nf(s['tent'])}{_delta(s['tent'], p['tent'])} · réussies : {_nf(s['ok'])}")
    L.append(f"⌨️ Commandes tapées : {_nf(s['cmd'])}{_delta(s['cmd'], p['cmd'])}")

    if s["top_ips"]:
        L += ["", "🎯 Top 5 IP"]
        for i, r in enumerate(s["top_ips"], 1):
            g = geo(r["ip"])
            org = f" · {alerts.clean(g['org'], 40)}" if g.get("org") else ""
            L.append(f"{i}. {r['ip']} {_flag(g['cc'])} {_nf(r['c'])} connexions, {_nf(r['tent'])} logins{org}")
    if s["top_countries"]:
        L += ["", "🌍 Top 5 pays (nombre d'IP)"]
        for i, (cc, name, n) in enumerate(s["top_countries"], 1):
            L.append(f"{i}. {_flag(cc)} {name} : {_nf(n)} IP")

    L += ["", f"📦 Nouveaux fichiers capturés : {len(s['files'])}"]
    for f in s["files"][:5]:
        L.append(f"• {alerts.clean(f['shasum'], 12)} depuis {alerts.clean(f['url'] or '?', 90)}")
    if len(s["files"]) > 5:
        L.append(f"• … et {len(s['files']) - 5} autres (voir le panel)")

    b = s["bans"]
    L.append(f"🚫 IP bannies : {_nf(b['total'])} (dont {_nf(b['auto'])} automatiquement)")
    if s["reported"] is not None:
        L.append(f"📣 Signalements AbuseIPDB : ≈ {_nf(s['reported'])}{_delta(s['reported'], p['reported'])}")
    return "\n".join(L)


# ---------- Envoi programmé ----------
def _meta(con, key, value=None):
    con.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
    if value is None:
        r = con.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return r[0] if r else None
    con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)", (key, value))
    con.commit()


def send_now(bans_in_window):
    con = store.connect(readonly=True)
    try:
        text = build(con, bans_in_window)
    finally:
        con.close()
    alerts.queue_text(text)
    return text


def _loop(ready, bans_in_window):
    ready.wait()
    while True:
        try:
            now = datetime.now(TZ)
            week = now.strftime("%G-W%V")
            if now.weekday() == DAY and now.hour >= HOUR:
                con = store.connect()
                try:
                    if _meta(con, "weekly_report") != week:
                        text = build(con, bans_in_window, now)
                        _meta(con, "weekly_report", week)
                        alerts.queue_text(text)
                        print("rapport hebdo envoyé :", week, flush=True)
                finally:
                    con.close()
        except Exception as exc:  # noqa: BLE001
            print("rapport hebdo :", exc, flush=True)
        time.sleep(60)


def describe():
    if not (ENABLED and alerts.CHANNELS):
        return ""
    return f"le {JOURS[DAY]} à {HOUR} h"


def start(ready, bans_in_window):
    if ENABLED and alerts.CHANNELS:
        threading.Thread(target=_loop, args=(ready, bans_in_window), daemon=True, name="report").start()
