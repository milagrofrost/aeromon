"""AeroMon - standalone monitoring for Aerohive / Extreme IQ Engine APs.

    python run.py              # uses config.json next to this file
    python run.py --once       # single poll, print a summary, exit
"""
import argparse
import json
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from aeromon import syslogd, web
from aeromon.poller import poll
from aeromon.store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
log = logging.getLogger("aeromon")

DEFAULTS = {
    "aps": ["10.10.101.44", "10.10.101.45", "10.10.101.46"],
    "community": "public",
    "poll_seconds": 30,
    "retention_days": 30,
    "db": "aeromon.db",
    "web_host": "0.0.0.0",
    "web_port": 8650,
    "syslog_port": 514,
    "cli_poll_seconds": 300,
    "ssh_login_file": "ssh_login.json",
    "known_hosts_file": "ssh_known_hosts",
    "db_journal_mode": "WAL",     # use DELETE when the database is on a network share
    "backup_dir": "",             # a folder for one copy of the database a day; empty is off
    "backup_keep": 7,
}


def load_ssh_login(cfg):
    """Read the read-only SSH login, from the environment or ssh_login.json (read once, at startup)."""
    user, password = os.environ.get("AEROMON_SSH_USERNAME"), os.environ.get("AEROMON_SSH_PASSWORD")
    if user and password:
        return user, password
    path = os.path.join(HERE, cfg["ssh_login_file"])
    if not os.path.exists(path):
        return None
    with open(path) as f:
        d = json.load(f)
    if not d.get("username") or not d.get("password"):
        log.warning("%s is missing username or password; CLI polling disabled", path)
        return None
    return d["username"], d["password"]


class CliCollector:
    def __init__(self, cfg, store, login):
        self.cfg, self.store = cfg, store
        self.username, self._password = login
        self.known_hosts = os.path.join(HERE, cfg["known_hosts_file"])

    def poll_once(self):
        from aeromon.cli import poll_cli
        aps = self.cfg["aps"]
        with ThreadPoolExecutor(len(aps)) as ex:
            futs = {ip: ex.submit(poll_cli, ip, self.username, self._password, self.known_hosts) for ip in aps}
        for ip, f in futs.items():
            try:
                res = f.result()
                log.info("CLI %s: %d neighbours, util %s", ip, len(res["neighbors"]),
                         {k: v["total_util"] for k, v in res["radios"].items()})
            except Exception as e:
                log.warning("CLI %s failed: %s", ip, e)
                res = e
            self.store.record_cli(ip, res)

    def loop(self):
        while True:
            t0 = time.time()
            try:
                self.poll_once()
            except Exception:
                log.exception("CLI cycle failed")
            time.sleep(max(5, self.cfg["cli_poll_seconds"] - (time.time() - t0)))


def load_config(path):
    cfg = dict(DEFAULTS)
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    if os.environ.get("AEROMON_COMMUNITY"):
        cfg["community"] = os.environ["AEROMON_COMMUNITY"]
    return cfg


class Collector:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self._lock = threading.Lock()
        self._backup = None

    def start_backup(self):
        """Copy the database on a thread of its own, so polling never waits for it."""
        if self._backup and self._backup.is_alive():
            return

        def run():
            try:
                self.store.backup(os.path.join(HERE, self.cfg["backup_dir"]), self.cfg["backup_keep"])
            except Exception:
                log.exception("backup failed")

        self._backup = threading.Thread(target=run, name="backup", daemon=True)
        self._backup.start()

    def poll_once(self):
        if not self._lock.acquire(blocking=False):
            return
        try:
            aps = self.cfg["aps"]
            with ThreadPoolExecutor(len(aps)) as ex:
                futs = {ip: ex.submit(poll, ip, self.cfg["community"]) for ip in aps}
            results = {}
            for ip, f in futs.items():
                try:
                    results[ip] = f.result()
                except Exception as e:
                    results[ip] = e
            self.store.record_poll(results)
            ok = [r for r in results.values() if not isinstance(r, Exception)]
            log.info("polled %d/%d APs, %d clients", len(ok), len(aps),
                     sum(len(r["clients"]) for r in ok))
            return results
        finally:
            self._lock.release()

    def loop(self):
        last_prune = 0
        while True:
            t0 = time.time()
            try:
                self.poll_once()
                if t0 - last_prune > 3600:
                    self.store.prune(self.cfg["retention_days"])
                    last_prune = t0
                    if self.cfg["backup_dir"]:
                        self.start_backup()
            except Exception:
                log.exception("poll cycle failed")
            time.sleep(max(1, self.cfg["poll_seconds"] - (time.time() - t0)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--once", action="store_true")
    ap.add_argument("-v", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.v else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    store = Store(os.path.join(HERE, cfg["db"]), cfg["db_journal_mode"])
    col = Collector(cfg, store)

    if args.once:
        for ip, r in col.poll_once().items():
            if isinstance(r, Exception):
                print(f"{ip}: ERROR {r}")
            else:
                print(f"{ip}: {r['ap']['name']} {r['ap']['firmware']} - {len(r['clients'])} clients, "
                      + ", ".join(f"{x['ifname']} ch{x['channel']} {x['txpower']}dBm nf{x['noise']}" for x in r["radios"]))
        return

    if cfg.get("syslog_port"):
        syslogd.serve(store, "0.0.0.0", cfg["syslog_port"])
    threading.Thread(target=col.loop, name="poller", daemon=True).start()
    login = load_ssh_login(cfg)
    if login:
        threading.Thread(target=CliCollector(cfg, store, login).loop, name="cli", daemon=True).start()
        log.info("CLI polling enabled as '%s' every %ss", login[0], cfg["cli_poll_seconds"])
    else:
        log.info("CLI polling off (no %s) - utilization and neighbour data unavailable", cfg["ssh_login_file"])
    web.serve(store, col.poll_once, cfg["web_host"], cfg["web_port"])


if __name__ == "__main__":
    main()
