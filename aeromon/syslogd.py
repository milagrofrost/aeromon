"""UDP syslog receiver. Stores every message and tags it with the client MAC it mentions."""
import logging
import re
import socket
import threading

log = logging.getLogger("aeromon.syslog")

PRI = re.compile(r"^<(\d{1,3})>")
HDR = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+")
# aa:bb:cc:dd:ee:ff / aa-bb-.. and Aerohive's aabb:ccdd:eeff
MAC6 = re.compile(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b")
MAC3 = re.compile(r"\b([0-9a-fA-F]{4}[:.][0-9a-fA-F]{4}[:.][0-9a-fA-F]{4})\b")


def _norm(m):
    h = re.sub(r"[^0-9a-fA-F]", "", m).lower()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def parse(data, ap_macs=()):
    text = data.decode("utf-8", "replace").strip()
    sev, host = None, None
    m = PRI.match(text)
    if m:
        sev = int(m.group(1)) & 7
        text = text[m.end():]
    m = HDR.match(text)
    if m:
        host = m.group(1)
        text = text[m.end():]
    macs = [_norm(x) for x in MAC6.findall(text) + MAC3.findall(text)]
    client = next((x for x in macs if x not in ap_macs and not x.startswith("34:85:84")), None)
    return sev, host, text, client


def serve(store, host="0.0.0.0", port=514):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((host, port))
    except OSError as e:
        log.error("syslog: cannot bind UDP %s:%s (%s) - syslog disabled", host, port, e)
        return None

    def loop():
        log.info("syslog listening on UDP %s:%s", host, port)
        while True:
            try:
                data, addr = sock.recvfrom(8192)
                ap_macs = {a["mgt_mac"] for a in store.q("SELECT mgt_mac FROM aps") if a["mgt_mac"]}
                sev, h, msg, mac = parse(data, ap_macs)
                store.add_syslog(addr[0], sev, h, msg, mac)
            except Exception:
                log.exception("syslog: bad packet")

    t = threading.Thread(target=loop, name="syslog", daemon=True)
    t.start()
    return t
