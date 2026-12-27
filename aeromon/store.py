"""SQLite storage, change detection (join / leave / roam / AP up-down) and queries."""
import glob
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS aps(
  ip TEXT PRIMARY KEY, name TEXT, model TEXT, serial TEXT, firmware TEXT,
  mgt_mac TEXT, uptime TEXT, cpu INT, mem INT, up INT DEFAULT 0,
  last_ok REAL, last_try REAL, error TEXT, neighbors TEXT);
CREATE TABLE IF NOT EXISTS radios(
  ap_ip TEXT, ifname TEXT, channel INT, txpower INT, noise INT, clients INT,
  updated REAL, PRIMARY KEY(ap_ip, ifname));
CREATE TABLE IF NOT EXISTS radio_samples(
  ts REAL, ap_ip TEXT, ifname TEXT, channel INT, txpower INT, noise INT,
  clients INT, in_octets INT, out_octets INT, stats TEXT);
CREATE INDEX IF NOT EXISTS rs_idx ON radio_samples(ap_ip, ifname, ts);
CREATE TABLE IF NOT EXISTS clients(
  mac TEXT PRIMARY KEY, ap_ip TEXT, ifname TEXT, radio TEXT, ip TEXT,
  hostname TEXT, ssid TEXT, vlan INT, channel INT, snr INT, rssi INT,
  tx_rate INT, rx_rate INT, uptime INT, rx_bytes INT, tx_bytes INT,
  bssid TEXT, auth INT, encryption INT, user_profile TEXT,
  first_seen REAL, last_seen REAL, online INT, alias TEXT);
CREATE TABLE IF NOT EXISTS client_samples(
  ts REAL, mac TEXT, ap_ip TEXT, radio TEXT, snr INT, rssi INT,
  tx_rate INT, rx_rate INT, rx_bytes INT, tx_bytes INT);
CREATE INDEX IF NOT EXISTS cs_idx ON client_samples(mac, ts);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, type TEXT, mac TEXT,
  ap_ip TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_mac ON events(mac, ts);
CREATE TABLE IF NOT EXISTS syslog(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, src TEXT, severity INT,
  host TEXT, msg TEXT, mac TEXT);
CREATE INDEX IF NOT EXISTS sl_ts ON syslog(ts);
CREATE INDEX IF NOT EXISTS sl_mac ON syslog(mac, ts);
CREATE TABLE IF NOT EXISTS ports(
  ap_ip TEXT, ifname TEXT, up INT, in_errors INT, out_errors INT, updated REAL,
  PRIMARY KEY(ap_ip, ifname));
CREATE TABLE IF NOT EXISTS port_samples(
  ts REAL, ap_ip TEXT, ifname TEXT, up INT, in_octets INT, out_octets INT,
  in_errors INT, out_errors INT);
CREATE INDEX IF NOT EXISTS ps_idx ON port_samples(ap_ip, ifname, ts);
CREATE TABLE IF NOT EXISTS util_samples(
  ts REAL, ap_ip TEXT, ifname TEXT, total INT, tx INT, rx INT, intf INT, crc_pct REAL, tx_err_pct REAL);
CREATE INDEX IF NOT EXISTS us_idx ON util_samples(ap_ip, ifname, ts);
CREATE TABLE IF NOT EXISTS annotations(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, ap_ip TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS channel_cost(
  ts REAL, ap_ip TEXT, radio TEXT, channel INT, cost INT);
CREATE INDEX IF NOT EXISTS cc_idx ON channel_cost(ap_ip, radio, ts);
CREATE TABLE IF NOT EXISTS wifi_neighbors(
  ap_ip TEXT, radio TEXT, bssid TEXT, ssid TEXT, channel INT, rssi INT, width TEXT,
  aerohive INT, cu INT, sta INT, first_seen REAL, last_seen REAL,
  PRIMARY KEY(ap_ip, radio, bssid));
"""

# columns added after the first release (added to existing DBs on startup)
MIGRATIONS = {
    "clients": {"wifi_gen": "INT", "phymode": "TEXT", "tx_airtime": "INT", "rx_airtime": "INT",
                "assoc_time": "INT", "airtime_pct": "REAL"},
    "client_samples": {"airtime_pct": "REAL"},
    "radios": {"airtime_pct": "REAL", "retry_pct": "REAL", "total_util": "INT", "tx_util": "INT",
               "rx_util": "INT", "intf_util": "INT", "crc_pct": "REAL", "tx_err_pct": "REAL",
               "summary": "TEXT", "width": "INT", "cli_ts": "REAL"},
    "aps": {"cli_ok": "REAL", "cli_error": "TEXT"},
    "radio_samples": {"airtime_pct": "REAL", "retry_pct": "REAL"},
}

CLIENT_FIELDS = ["ap_ip", "ifname", "radio", "ip", "hostname", "ssid", "vlan",
                 "channel", "snr", "rssi", "tx_rate", "rx_rate", "uptime",
                 "rx_bytes", "tx_bytes", "bssid", "auth", "encryption", "user_profile",
                 "wifi_gen", "phymode", "tx_airtime", "rx_airtime", "assoc_time", "airtime_pct"]


class Store:
    def backup(self, folder, keep=7, pages=2000, pause=0.05):
        """One consistent copy a day, newest `keep` kept. Copied a few MB at a time, letting go of the
        lock in between, so polling and the page carry on. Writes made meanwhile (all through this
        connection) go into the copy too."""
        os.makedirs(folder, exist_ok=True)
        dest = os.path.join(folder, time.strftime("aeromon-%Y-%m-%d.db"))
        if not os.path.exists(dest):
            tmp = dest + ".tmp"
            if os.path.exists(tmp):
                os.remove(tmp)

            def breathe(status, remaining, total):
                if remaining:
                    self.lock.release()
                    time.sleep(pause)
                    self.lock.acquire()

            out = sqlite3.connect(tmp)
            try:
                with self.lock:
                    self.db.backup(out, pages=pages, progress=breathe)
            finally:
                out.close()
            os.replace(tmp, dest)
        for old in sorted(glob.glob(os.path.join(folder, "aeromon-*.db")))[:-keep]:
            os.remove(old)

    def __init__(self, path, journal_mode="WAL"):
        self.path = path
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        if journal_mode.upper() not in ("WAL", "DELETE", "TRUNCATE"):
            raise ValueError(f"unsupported journal mode {journal_mode}")
        self.db.execute(f"PRAGMA journal_mode={journal_mode}")
        self.db.executescript(SCHEMA)
        for table, cols in MIGRATIONS.items():
            have = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            for col, typ in cols.items():
                if col not in have:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
        self.db.commit()
        self._prev_radio = {}   # (ap_ip, ifname) -> stats dict from the previous poll

    # ---------- writes ----------
    def event(self, type_, mac=None, ap_ip=None, detail="", ts=None, commit=True):
        self.db.execute("INSERT INTO events(ts,type,mac,ap_ip,detail) VALUES(?,?,?,?,?)",
                        (ts or time.time(), type_, mac, ap_ip, detail))
        if commit:
            self.db.commit()

    def record_poll(self, results, ts=None):
        """results: {ap_ip: poll() dict, or Exception}"""
        ts = ts or time.time()
        with self.lock:
            db = self.db
            names = {r["ip"]: r["name"] for r in db.execute("SELECT ip,name FROM aps")}
            seen = {}    # mac -> (ap_ip, client)
            ok_aps = set()
            pending_radios = []
            for ip, res in results.items():
                prev = db.execute("SELECT up FROM aps WHERE ip=?", (ip,)).fetchone()
                was_up = bool(prev and prev["up"])
                if isinstance(res, Exception):
                    db.execute("INSERT INTO aps(ip,name,up,last_try,error) VALUES(?,?,0,?,?) "
                               "ON CONFLICT(ip) DO UPDATE SET up=0,last_try=excluded.last_try,error=excluded.error",
                               (ip, ip, ts, str(res)))
                    if was_up or prev is None:
                        self.event("ap_down", ap_ip=ip, detail=str(res), ts=ts, commit=False)
                    continue
                ok_aps.add(ip)
                a = res["ap"]
                names[ip] = a["name"]
                db.execute(
                    "INSERT INTO aps(ip,name,model,serial,firmware,mgt_mac,uptime,cpu,mem,up,last_ok,last_try,error,neighbors) "
                    "VALUES(?,?,?,?,?,?,?,?,?,1,?,?,NULL,?) ON CONFLICT(ip) DO UPDATE SET "
                    "name=excluded.name,model=excluded.model,serial=excluded.serial,firmware=excluded.firmware,"
                    "mgt_mac=excluded.mgt_mac,uptime=excluded.uptime,cpu=excluded.cpu,mem=excluded.mem,up=1,"
                    "last_ok=excluded.last_ok,last_try=excluded.last_try,error=NULL,neighbors=excluded.neighbors",
                    (ip, a["name"], a["model"], a["serial"], a["firmware"], a["mgt_mac"], a["uptime"],
                     a["cpu"], a["mem"], ts, ts, json.dumps(res["neighbors"])))
                if not was_up:
                    self.event("ap_up", ap_ip=ip, detail=f"{a['name']} {a['firmware']}", ts=ts, commit=False)
                for r in res["radios"]:
                    pending_radios.append((ip, r))
                for p in res.get("ports", []):
                    old = db.execute("SELECT up FROM ports WHERE ap_ip=? AND ifname=?", (ip, p["ifname"])).fetchone()
                    if old is not None and bool(old["up"]) != p["up"]:
                        self.event("port_up" if p["up"] else "port_down", ap_ip=ip,
                                   detail=f"{a['name']} {p['ifname']} link {'up' if p['up'] else 'down'}",
                                   ts=ts, commit=False)
                    db.execute("INSERT OR REPLACE INTO ports VALUES(?,?,?,?,?,?)",
                               (ip, p["ifname"], int(p["up"]), p["in_errors"], p["out_errors"], ts))
                    db.execute("INSERT INTO port_samples VALUES(?,?,?,?,?,?,?,?)",
                               (ts, ip, p["ifname"], int(p["up"]), p["in_octets"], p["out_octets"],
                                p["in_errors"], p["out_errors"]))
                for c in res["clients"]:
                    # if a client shows on two APs mid-roam, keep the one with the shorter uptime
                    old = seen.get(c["mac"])
                    if old is None or (c["uptime"] or 0) < (old[1]["uptime"] or 0):
                        seen[c["mac"]] = (ip, c)

            prev_online = {r["mac"]: dict(r) for r in db.execute("SELECT * FROM clients WHERE online=1")}
            radio_air = {}   # (ap_ip, radio) -> summed client airtime %
            for mac, (ip, c) in seen.items():
                p = prev_online.get(mac)
                # airtime counters are microseconds; % of wall time since the last sample
                c["airtime_pct"] = None
                if p and p["ap_ip"] == ip and p["radio"] == c["radio"] and p["last_seen"] \
                        and None not in (c["tx_airtime"], c["rx_airtime"], p["tx_airtime"], p["rx_airtime"]):
                    d = (c["tx_airtime"] + c["rx_airtime"]) - (p["tx_airtime"] + p["rx_airtime"])
                    dt = ts - p["last_seen"]
                    if d >= 0 and dt > 0:
                        c["airtime_pct"] = round(min(d / 1e6 / dt * 100, 100), 2)
                        k = (ip, c["radio"])
                        radio_air[k] = radio_air.get(k, 0) + c["airtime_pct"]
                label = c["hostname"] or c["ip"] or mac
                if p is None:
                    self.event("join", mac, ip, f"{label} joined {names.get(ip, ip)} {c['radio']} ch{c['channel']} "
                                                f"({c['ssid']}, SNR {c['snr']})", ts, commit=False)
                elif p["ap_ip"] != ip:
                    self.event("roam", mac, ip, f"{label} roamed {names.get(p['ap_ip'], p['ap_ip'])} → "
                                                f"{names.get(ip, ip)} {c['radio']} (SNR {p['snr']} → {c['snr']})",
                               ts, commit=False)
                elif p["radio"] != c["radio"]:
                    self.event("band", mac, ip, f"{label} moved {p['radio']} → {c['radio']} on {names.get(ip, ip)}",
                               ts, commit=False)
                vals = [ip if f == "ap_ip" else c.get(f) for f in CLIENT_FIELDS]
                db.execute(
                    f"INSERT INTO clients(mac,{','.join(CLIENT_FIELDS)},first_seen,last_seen,online) "
                    f"VALUES(?,{','.join('?' * len(CLIENT_FIELDS))},?,?,1) ON CONFLICT(mac) DO UPDATE SET "
                    + ",".join(f"{f}=excluded.{f}" for f in CLIENT_FIELDS) + ",last_seen=excluded.last_seen,online=1",
                    [mac] + vals + [ts, ts])
                db.execute("INSERT INTO client_samples(ts,mac,ap_ip,radio,snr,rssi,tx_rate,rx_rate,rx_bytes,"
                           "tx_bytes,airtime_pct) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (ts, mac, ip, c["radio"], c["snr"], c["rssi"], c["tx_rate"], c["rx_rate"],
                            c["rx_bytes"], c["tx_bytes"], c["airtime_pct"]))
            for ip, r in pending_radios:
                key = (ip, r["ifname"])
                st, prev = r["stats"], self._prev_radio.get(key)
                retry = None
                if prev and None not in (st["tx_frames"], st["tx_retries"], prev["tx_frames"], prev["tx_retries"]):
                    dtx, dre = st["tx_frames"] - prev["tx_frames"], st["tx_retries"] - prev["tx_retries"]
                    if dtx > 0 and dre >= 0:
                        retry = round(dre / dtx * 100, 1)
                self._prev_radio[key] = st
                # only meaningful once we have a previous sample for the radio's clients
                air = round(min(radio_air.get(key, 0), 100), 1) if prev else None
                db.execute("INSERT INTO radios(ap_ip,ifname,channel,txpower,noise,clients,updated,"
                           "airtime_pct,retry_pct) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(ap_ip,ifname) DO UPDATE SET "
                           "channel=excluded.channel,txpower=excluded.txpower,noise=excluded.noise,"
                           "clients=excluded.clients,updated=excluded.updated,airtime_pct=excluded.airtime_pct,"
                           "retry_pct=excluded.retry_pct",
                           (ip, r["ifname"], r["channel"], r["txpower"], r["noise"], r["clients"], ts, air, retry))
                db.execute("INSERT INTO radio_samples(ts,ap_ip,ifname,channel,txpower,noise,clients,in_octets,"
                           "out_octets,stats,airtime_pct,retry_pct) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                           (ts, ip, r["ifname"], r["channel"], r["txpower"], r["noise"], r["clients"],
                            r["in_octets"], r["out_octets"], json.dumps(st), air, retry))
            for mac, p in prev_online.items():
                # only declare "left" if the AP it was on answered this round
                if mac not in seen and p["ap_ip"] in ok_aps:
                    db.execute("UPDATE clients SET online=0 WHERE mac=?", (mac,))
                    dur = _fmt_dur(ts - p["last_seen"] + (p["uptime"] or 0))
                    self.event("leave", mac, p["ap_ip"],
                               f"{p['alias'] or p['hostname'] or p['ip'] or mac} left {names.get(p['ap_ip'], p['ap_ip'])} "
                               f"after {dur} (last SNR {p['snr']})", ts, commit=False)
            db.commit()

    def record_cli(self, ip, res, ts=None):
        """res: cli.poll_cli() dict or Exception"""
        ts = ts or time.time()
        with self.lock:
            db = self.db
            if isinstance(res, Exception):
                db.execute("UPDATE aps SET cli_error=? WHERE ip=?", (str(res) or type(res).__name__, ip))
                db.commit()
                return
            db.execute("UPDATE aps SET cli_ok=?, cli_error=NULL WHERE ip=?", (ts, ip))
            for ifname, r in res["radios"].items():
                txe = None
                if r.get("tx_packets"):
                    txe = round((r.get("tx_errors") or 0) / r["tx_packets"] * 100, 1)
                # radios row normally exists from SNMP; create it if not
                db.execute("INSERT OR IGNORE INTO radios(ap_ip, ifname) VALUES(?,?)", (ip, ifname))
                db.execute("UPDATE radios SET total_util=?, tx_util=?, rx_util=?, intf_util=?, crc_pct=?, "
                           "tx_err_pct=?, summary=?, width=?, cli_ts=? WHERE ap_ip=? AND ifname=?",
                           (r["total_util"], r["tx_util"], r["rx_util"], r["intf_util"], r["crc_airtime_pct"],
                            txe, r["summary"], r["width"], ts, ip, ifname))
                db.execute("INSERT INTO util_samples VALUES(?,?,?,?,?,?,?,?,?)",
                           (ts, ip, ifname, r["total_util"], r["tx_util"], r["rx_util"], r["intf_util"],
                            r["crc_airtime_pct"], txe))
            for radio, ci in (res.get("channels") or {}).items():
                for c in ci["channels"]:
                    if c["cost"] is not None:     # skip channels ACSP rules out (overlap / offset)
                        db.execute("INSERT INTO channel_cost VALUES(?,?,?,?,?)",
                                   (ts, ip, radio, c["channel"], c["cost"]))
            for n in res["neighbors"]:
                db.execute(
                    "INSERT INTO wifi_neighbors VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ap_ip,radio,bssid) DO UPDATE SET "
                    "ssid=excluded.ssid, channel=excluded.channel, rssi=excluded.rssi, width=excluded.width, "
                    "aerohive=excluded.aerohive, cu=excluded.cu, sta=excluded.sta, last_seen=excluded.last_seen",
                    (ip, n["radio"], n["bssid"], n["ssid"], n["channel"], n["rssi"], n["width"],
                     int(n["aerohive"]), n["cu"], n["sta"], ts, ts))
            db.commit()

    def neighbors(self, hours=1):
        from .cli import overlaps
        since = time.time() - hours * 3600
        aps = {a["ip"]: a for a in self.q("SELECT ip, name, mgt_mac FROM aps")}
        ours = self.q("SELECT r.ap_ip, r.ifname, r.channel, r.width, a.name FROM radios r "
                      "JOIN aps a ON a.ip=r.ap_ip WHERE r.channel IS NOT NULL")
        own_prefixes = {a["mgt_mac"][:14] for a in aps.values() if a.get("mgt_mac")}   # same AP, other BSSIDs
        rows = self.q("SELECT n.*, a.name AS heard_by FROM wifi_neighbors n LEFT JOIN aps a ON a.ip=n.ap_ip "
                      "WHERE n.last_seen>? ORDER BY n.rssi DESC", (since,))
        # collapse: one row per BSSID, strongest hearing
        best = {}
        for r in rows:
            r["ours"] = bool(r["aerohive"]) or r["bssid"][:14] in own_prefixes
            b = best.get(r["bssid"])
            if b is None:
                r["heard"] = [{"ap": r["heard_by"], "rssi": r["rssi"]}]
                best[r["bssid"]] = r
            else:
                b["heard"].append({"ap": r["heard_by"], "rssi": r["rssi"]})
        out = list(best.values())
        for n in out:
            n["overlaps"] = [] if n["ours"] else [
                f"{o['name']} {o['ifname']}" for o in ours
                if overlaps(o["channel"], (f"{o['width']}" if o["width"] else "20"), n["channel"], n["width"])]
        radios = []
        for o in ours:
            key = f"{o['name']} {o['ifname']}"
            hits = [n for n in out if key in n["overlaps"]]
            radios.append({"ap": o["name"], "ifname": o["ifname"], "channel": o["channel"], "width": o["width"],
                           "overlapping": len(hits), "strong": sum(1 for n in hits if n["rssi"] >= -75),
                           "strongest": max((n["rssi"] for n in hits), default=None)})
        return {"neighbors": out, "radios": radios}

    def channel_scores(self, hours=24):
        """Latest ACSP cost per channel for each AP radio, plus the average over `hours`."""
        since = time.time() - hours * 3600
        latest = self.q("SELECT ap_ip, radio, MAX(ts) AS ts FROM channel_cost GROUP BY ap_ip, radio")
        out = []
        for l in latest:
            now = self.q("SELECT channel, cost FROM channel_cost WHERE ap_ip=? AND radio=? AND ts=? ORDER BY channel",
                         (l["ap_ip"], l["radio"], l["ts"]))
            avg = {r["channel"]: r for r in self.q(
                "SELECT channel, AVG(cost) AS avg_cost, MAX(cost) AS max_cost, COUNT(*) AS n "
                "FROM channel_cost WHERE ap_ip=? AND radio=? AND ts>? GROUP BY channel",
                (l["ap_ip"], l["radio"], since))}
            ap = self.q("SELECT a.name, r.channel AS current FROM aps a LEFT JOIN radios r "
                        "ON r.ap_ip=a.ip AND r.ifname=? WHERE a.ip=?", (l["radio"], l["ap_ip"]))
            for c in now:
                a = avg.get(c["channel"], {})
                c["avg_cost"] = round(a["avg_cost"], 1) if a.get("avg_cost") is not None else None
                c["max_cost"], c["samples"] = a.get("max_cost"), a.get("n")
            out.append({"ap_ip": l["ap_ip"], "ap": ap[0]["name"] if ap else l["ap_ip"],
                        "radio": l["radio"], "current": ap[0]["current"] if ap else None,
                        "ts": l["ts"], "channels": now})
        return sorted(out, key=lambda x: (x["ap"], x["radio"]))

    # ---------- trends ----------
    # metric -> (table, value expression, aggregation across radios when no radio is chosen)
    HEAT = {
        "util":    ("util_samples",   "AVG(total)",       "max"),
        "intf":    ("util_samples",   "AVG(intf)",        "max"),
        "retry":   ("radio_samples",  "AVG(retry_pct)",   "max"),
        "airtime": ("radio_samples",  "AVG(airtime_pct)", "max"),
        "clients": ("radio_samples",  "AVG(clients)",     "sum"),
    }

    def heatmap(self, metric, ap_ip=None, ifname=None, days=7):
        """Return [{day, hour, value}] in local time for the last `days` days."""
        since = time.time() - days * 86400
        slot = "strftime('%Y-%m-%d', ts, 'unixepoch', 'localtime') AS day, " \
               "CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INT) AS hour"
        if metric in ("weak", "snr"):
            where, args = ["ts > ?"], [since]
            if ap_ip:
                where.append("ap_ip = ?"); args.append(ap_ip)
            if ifname:
                where.append("radio = ?"); args.append(ifname)
            if metric == "weak":
                # distinct weak clients seen in that hour
                expr = "COUNT(DISTINCT CASE WHEN snr < 25 THEN mac END)"
            else:
                expr = "AVG(snr)"
            return self.q(f"SELECT {slot}, {expr} AS value FROM client_samples WHERE {' AND '.join(where)} "
                          f"GROUP BY day, hour ORDER BY day, hour", args)
        table, expr, agg = self.HEAT[metric]
        where, args = ["ts > ?"], [since]
        if ap_ip:
            where.append("ap_ip = ?"); args.append(ap_ip)
        if ifname:
            where.append("ifname = ?"); args.append(ifname)
        per_radio = (f"SELECT {slot}, ap_ip, ifname, {expr} AS v FROM {table} WHERE {' AND '.join(where)} "
                     f"GROUP BY day, hour, ap_ip, ifname")
        outer = "MAX(v)" if agg == "max" else "SUM(v)"
        return self.q(f"SELECT day, hour, {outer} AS value FROM ({per_radio}) GROUP BY day, hour ORDER BY day, hour", args)

    # ---------- change log ----------
    def add_annotation(self, text, ap_ip=None, ts=None):
        with self.lock:
            cur = self.db.execute("INSERT INTO annotations(ts, ap_ip, text) VALUES(?,?,?)",
                                  (ts or time.time(), ap_ip or None, text))
            self.db.commit()
            return cur.lastrowid

    def delete_annotation(self, ann_id):
        with self.lock:
            self.db.execute("DELETE FROM annotations WHERE id=?", (ann_id,))
            self.db.commit()

    def annotations(self, hours=24 * 30):
        return self.q("SELECT n.*, a.name AS ap_name FROM annotations n LEFT JOIN aps a ON a.ip=n.ap_ip "
                      "WHERE n.ts > ? ORDER BY n.ts DESC", (time.time() - hours * 3600,))

    def _window(self, ap_ip, t0, t1):
        """Average conditions between t0 and t1, for one AP or the whole network."""
        f, a = ("AND ap_ip = ?", [ap_ip]) if ap_ip else ("", [])
        # per-radio averages, then the worst radio (a quiet 5 GHz radio would otherwise dilute a busy 2.4 GHz one)
        u = self.q(f"SELECT MAX(u) AS util, MAX(i) AS intf, SUM(n) AS n FROM ("
                   f"SELECT AVG(total) AS u, AVG(intf) AS i, COUNT(*) AS n FROM util_samples "
                   f"WHERE ts >= ? AND ts < ? {f} GROUP BY ap_ip, ifname)", [t0, t1] + a)[0]
        r = self.q(f"SELECT MAX(rt) AS retry, MAX(air) AS airtime FROM ("
                   f"SELECT AVG(retry_pct) AS rt, AVG(airtime_pct) AS air FROM radio_samples "
                   f"WHERE ts >= ? AND ts < ? {f} GROUP BY ap_ip, ifname)", [t0, t1] + a)[0]
        # clients per poll, then averaged
        c = self.q(f"SELECT AVG(n) AS clients, AVG(weak) AS weak, AVG(snr) AS snr FROM ("
                   f"SELECT ts, COUNT(*) AS n, SUM(snr < 25) AS weak, AVG(snr) AS snr FROM client_samples "
                   f"WHERE ts >= ? AND ts < ? {f} GROUP BY ts)", [t0, t1] + a)[0]
        out = {**u, **r, **c}
        return {k: (round(v, 1) if isinstance(v, float) else v) for k, v in out.items()}

    def compare(self, ann_id, hours=24):
        """Conditions in the `hours` before a change vs the same length after it (or as much as exists)."""
        n = self.q("SELECT n.*, a.name AS ap_name FROM annotations n LEFT JOIN aps a ON a.ip=n.ap_ip "
                   "WHERE n.id=?", (ann_id,))
        if not n:
            return None
        n = n[0]
        now, t = time.time(), n["ts"]
        span = min(hours * 3600, max(now - t, 0))
        if span < 600:
            return {"annotation": n, "hours_compared": 0, "baseline": None, "before": None, "after": None}
        if span < 86400:
            # less than a day of "after": compare with the same clock hours the day before, so
            # time-of-day traffic patterns don't masquerade as an effect of the change
            b0, b1, baseline = t - 86400, t - 86400 + span, "same hours the day before"
        else:
            b0, b1, baseline = t - span, t, f"{round(span / 3600)} h before"
        return {"annotation": n, "hours_compared": round(span / 3600, 1), "baseline": baseline,
                "before": self._window(n["ap_ip"], b0, b1),
                "after": self._window(n["ap_ip"], t, t + span)}

    def util_history(self, hours):
        return self._radio_series("util_samples", hours, means=("total", "tx", "rx", "intf", "crc_pct", "tx_err_pct"))

    def _radio_series(self, table, hours, **kw):
        """One list per radio for the charts, averaged down to what a chart can show."""
        rows = self._averaged(table, "ts>?", (time.time() - hours * 3600,), ("ap_ip", "ifname"), hours, **kw)
        series = {}
        for r in rows:
            series.setdefault(f"{r['ap_name']} {r['ifname']}", []).append(r)
        return series

    def _averaged(self, table, where, args, series, hours, means=(), counters=(), wrap=0):
        """Rows of `table`, one per time bucket for each series (and AP), oldest first within a series.

        Rates are worked out between neighbouring readings before averaging, because a 32-bit byte
        counter can wrap more than once inside a long bucket. Each counter gets <name>_bps, with wraps
        handled and resets left out. Other columns keep the bucket's last value. All of it happens in
        SQLite, so a month of readings never has to fit in memory."""
        bucket = _bucket(hours)
        rates = ""
        for c in counters:
            d = f"({c} - LAG({c}) OVER w)"
            # a fall is a wrap only if it is a small one; a 64-bit counter never wraps in practice
            wrapped = f"WHEN {d} + {wrap} <= {wrap // 2} THEN {d} + {wrap} " if wrap and wrap < 2 ** 63 else ""
            rates += (f", CASE WHEN ts > LAG(ts) OVER w AND ap_ip = LAG(ap_ip) OVER w THEN "
                      f"(CASE WHEN {d} >= 0 THEN {d} {wrapped}END) * 8.0 / (ts - LAG(ts) OVER w) END AS {c}_bps")
        averaged = [*means, *(c + "_bps" for c in counters)]
        group = list(dict.fromkeys([*series, "ap_ip"]))
        sql = (f"WITH x AS (SELECT t.*{rates} FROM {table} t WHERE {where} "
               f"WINDOW w AS (PARTITION BY {', '.join(series)} ORDER BY ts)), "
               f"y AS (SELECT x.*, MAX(ts) AS last_ts{''.join(f', AVG({m}) AS mean_{m}' for m in averaged)} "
               f"FROM x GROUP BY {', '.join(group)}, CAST(ts / {bucket!r} AS INT)) "
               f"SELECT y.*, a.name AS ap_name FROM y LEFT JOIN aps a ON a.ip=y.ap_ip "
               f"ORDER BY {', '.join('y.' + g for g in series)}, y.ts")
        out = self.q(sql, args)
        for r in out:
            del r["last_ts"]
            for m in averaged:
                v = r.pop("mean_" + m)
                r[m] = None if v is None else round(v, 1)
        return out

    def add_syslog(self, src, severity, host, msg, mac):
        with self.lock:
            self.db.execute("INSERT INTO syslog(ts,src,severity,host,msg,mac) VALUES(?,?,?,?,?,?)",
                            (time.time(), src, severity, host, msg, mac))
            self.db.commit()

    def set_alias(self, mac, alias):
        with self.lock:
            self.db.execute("UPDATE clients SET alias=? WHERE mac=?", (alias or None, mac))
            self.db.commit()

    def prune(self, days):
        cutoff = time.time() - days * 86400
        with self.lock:
            for t in ("client_samples", "radio_samples", "port_samples", "util_samples", "channel_cost",
                      "events", "syslog"):
                self.db.execute(f"DELETE FROM {t} WHERE ts < ?", (cutoff,))
            self.db.execute("DELETE FROM wifi_neighbors WHERE last_seen < ?", (cutoff,))
            self.db.commit()

    # ---------- reads ----------
    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def summary(self):
        aps = self.q("SELECT * FROM aps ORDER BY name")
        radios = self.q("SELECT * FROM radios ORDER BY ap_ip, ifname")
        ports = self.q("SELECT * FROM ports ORDER BY ap_ip, ifname")
        # error growth over the last 24 h per port
        since = time.time() - 86400
        err24 = {(r["ap_ip"], r["ifname"]): r for r in self.q(
            "SELECT ap_ip, ifname, MAX(in_errors)-MIN(in_errors) AS in_d, MAX(out_errors)-MIN(out_errors) AS out_d "
            "FROM port_samples WHERE ts>? GROUP BY ap_ip, ifname", (since,))}
        for p in ports:
            e = err24.get((p["ap_ip"], p["ifname"]), {})
            p["errors_24h"] = (e.get("in_d") or 0) + (e.get("out_d") or 0)
        for a in aps:
            a["neighbors"] = json.loads(a["neighbors"] or "[]")
            a["radios"] = [r for r in radios if r["ap_ip"] == a["ip"]]
            a["ports"] = [p for p in ports if p["ap_ip"] == a["ip"]]
        mac2ap = {a["mgt_mac"]: a["name"] for a in aps if a.get("mgt_mac")}
        for a in aps:
            for n in a["neighbors"]:
                n["name"] = mac2ap.get(n["mac"])
        return {"aps": aps, "now": time.time()}

    def clients(self, include_offline_hours=24):
        cutoff = time.time() - include_offline_hours * 3600
        return self.q("SELECT c.*, a.name AS ap_name FROM clients c LEFT JOIN aps a ON a.ip=c.ap_ip "
                      "WHERE c.online=1 OR c.last_seen>? ORDER BY c.online DESC, c.snr DESC", (cutoff,))

    def client_history(self, mac, hours):
        since = time.time() - hours * 3600
        samples = self._averaged("client_samples", "mac=? AND ts>?", (mac, since), ("mac",), hours,
                                 means=("snr", "rssi", "tx_rate", "rx_rate", "airtime_pct"),
                                 counters=("rx_bytes", "tx_bytes"), wrap=2 ** 32)
        events = self.q("SELECT * FROM events WHERE mac=? AND ts>? ORDER BY ts DESC LIMIT 200", (mac, since))
        logs = self.q("SELECT * FROM syslog WHERE mac=? AND ts>? ORDER BY ts DESC LIMIT 200", (mac, since))
        info = self.q("SELECT c.*, a.name AS ap_name FROM clients c LEFT JOIN aps a ON a.ip=c.ap_ip WHERE mac=?", (mac,))
        return {"client": info[0] if info else None, "samples": samples, "events": events, "syslog": logs}

    def ap_history(self, hours):
        return self._radio_series("radio_samples", hours, means=("noise", "clients", "airtime_pct", "retry_pct"),
                                  counters=("in_octets", "out_octets"), wrap=2 ** 64)

    def events(self, limit=300, types=None):
        if types:
            ph = ",".join("?" * len(types))
            return self.q(f"SELECT e.*, a.name AS ap_name FROM events e LEFT JOIN aps a ON a.ip=e.ap_ip "
                          f"WHERE type IN ({ph}) ORDER BY ts DESC LIMIT ?", (*types, limit))
        return self.q("SELECT e.*, a.name AS ap_name FROM events e LEFT JOIN aps a ON a.ip=e.ap_ip "
                      "ORDER BY ts DESC LIMIT ?", (limit,))

    def syslog(self, limit=300, search=""):
        if search:
            return self.q("SELECT * FROM syslog WHERE msg LIKE ? ORDER BY ts DESC LIMIT ?", (f"%{search}%", limit))
        return self.q("SELECT * FROM syslog ORDER BY ts DESC LIMIT ?", (limit,))


CHART_POINTS = 500


def _bucket(hours):
    """Seconds each chart point covers. Short ranges keep every 30-second reading."""
    return max(1.0, hours * 3600 / CHART_POINTS)


def _fmt_dur(sec):
    sec = int(max(sec, 0))
    d, sec = divmod(sec, 86400)
    h, sec = divmod(sec, 3600)
    m, _ = divmod(sec, 60)
    return f"{d}d {h}h" if d else (f"{h}h {m}m" if h else f"{m}m")
