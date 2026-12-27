"""SSH polling of the HiveOS CLI for data SNMP doesn't expose:
channel utilization / interference (show interface wifiN) and neighbour networks (show acsp neighbor).

Login comes from ssh_login.json, which the user creates. Nothing here runs without it.
"""
import html
import logging
import os
import re
import threading
import time

log = logging.getLogger("aeromon.cli")

# ---------------------------------------------------------------- parsers
_NEIGH = re.compile(
    r"^([0-9a-f]{4}:[0-9a-f]{4}:[0-9a-f]{4})\s+(\S+)\s+(.*?)\s+(\d+)\s+(-?\d+)\s+(yes|no)\s+"
    r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$", re.I)
_NEIGH_HDR = re.compile(r"^(wifi\d)\(\d+\) ACSP neighbor list", re.I)


def _mac(s):
    h = s.replace(":", "").lower()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def _num(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


def parse_acsp_neighbor(text):
    out, radio = [], None
    for line in text.splitlines():
        m = _NEIGH_HDR.match(line.strip())
        if m:
            radio = m.group(1).lower()
            continue
        m = _NEIGH.match(line.strip())
        if m and radio:
            b, mode, ssid, ch, rssi, ah, cu, crc, sta, width = m.groups()[:10]
            out.append({"radio": radio, "bssid": _mac(b), "mode": mode, "ssid": html.unescape(ssid.strip()),
                        "channel": int(ch), "rssi": int(rssi), "aerohive": ah.lower() == "yes",
                        "cu": _num(cu), "crc": _num(crc), "sta": _num(sta), "width": width})
    return out


_CI_HDR = re.compile(r"^(wifi\d)\s*\(\d+\):", re.I)
_CI_ROW = re.compile(r"^Channel\s+(\d+)\s+Cost:\s*(-?\d+)(?:\s*\((\w+)\))?", re.I)
_CI_LOW = re.compile(r"Lowest cost channel:\s*(\d+),\s*lowest-cost:\s*(-?\d+)", re.I)
_CI_STATE = re.compile(r"^State:\s*(\S+)", re.I)


def parse_channel_info(text):
    """show acsp channel-info -> {radio: {state, lowest_channel, lowest_cost, channels: [{channel, cost, note}]}}
    32767 marks channels ACSP won't use (overlap / 40 MHz offset). Other costs are signed; lower is better."""
    out, cur = {}, None
    for line in text.splitlines():
        s = line.strip()
        m = _CI_HDR.match(s)
        if m:
            cur = out[m.group(1).lower()] = {"state": None, "lowest_channel": None, "lowest_cost": None, "channels": []}
            continue
        if cur is None:
            continue
        if (m := _CI_STATE.match(s)):
            cur["state"] = m.group(1)
        elif (m := _CI_LOW.search(s)):
            cur["lowest_channel"], cur["lowest_cost"] = int(m.group(1)), int(m.group(2))
        elif (m := _CI_ROW.match(s)):
            cost = int(m.group(2))
            cur["channels"].append({"channel": int(m.group(1)),
                                    "cost": None if cost >= 32767 else cost,
                                    "note": (m.group(3) or "").lower() or None})
    return out


_KV = {
    "summary": r"Summary state=([^;]*);",
    "channel": r"Freq\(Chan\)=\d+Mhz\((\d+)\)",
    "noise": r"Noise floor=(-?\d+)dBm",
    "phymode": r"Phymode=([^;]+);",
    "width": r"Channel width=(\d+)Mhz",
    "profile": r"Radio profile=([^;]+);",
    "tx_util": r"Tx utilization=(\d+)%",
    "rx_util": r"Rx utilization=(\d+)%",
    "intf_util": r"Interference utilization=(\d+)%",
    "total_util": r"Total utilization=(\d+)%",
    "crc_airtime_pct": r"CRC error airtime percent=([\d.]+)%",
    "tx_packets": r"Tx packets=\s*(\d+);",
    "tx_errors": r"Tx packets=\s*\d+; errors=\s*(\d+);",
    "rx_packets": r"Rx packets=\s*(\d+);",
    "rx_errors": r"Rx packets=\s*\d+; errors=\s*(\d+);",
    "radar": r"Number of detected radar signals=(\d+)",
}


def parse_interface(text):
    d = {}
    for k, pat in _KV.items():
        m = re.search(pat, text)
        if not m:
            d[k] = None
            continue
        v = m.group(1).strip()
        d[k] = v if k in ("summary", "phymode", "profile") else (float(v) if "." in v else int(v))
    return d


# ---------------------------------------------------------------- channel overlap
_5G_80 = [(36, 48), (52, 64), (100, 112), (116, 128), (132, 144), (149, 161)]
_5G_160 = [(36, 64), (100, 128)]


def span(channel, width):
    """Return (lo, hi) channel-number span a transmitter occupies."""
    w = str(width or "20")
    c = channel
    if c <= 14:
        if w.startswith("40"):
            return (c, c + 4) if w.endswith("+") else (c - 4, c)
        return (c, c)
    if w.startswith("40"):
        if w.endswith("+"):
            return (c, c + 4)
        if w.endswith("-"):
            return (c - 4, c)
        lo = c if ((c - 36) // 4) % 2 == 0 else c - 4     # 36/40, 44/48 ...
        return (lo, lo + 4)
    for blocks, ww in ((_5G_80, "80"), (_5G_160, "160")):
        if w.startswith(ww):
            for lo, hi in blocks:
                if lo <= c <= hi:
                    return (lo, hi)
    return (c, c)


def overlaps(ch_a, w_a, ch_b, w_b):
    if (ch_a <= 14) != (ch_b <= 14):
        return False
    a, b = span(ch_a, w_a), span(ch_b, w_b)
    if ch_a <= 14:
        # 2.4 GHz channels are 5 MHz apart but 20 MHz wide: each occupies centre ±2 channel steps
        return a[0] - 2 < b[1] + 2 and b[0] - 2 < a[1] + 2
    return a[0] <= b[1] and b[0] <= a[1]


# ---------------------------------------------------------------- SSH
class _TofuPolicy:
    """Accept and record an unknown host key (under the lock). Paramiko itself rejects a
    key that differs from the recorded one before this is ever called."""

    def missing_host_key(self, client, hostname, key):
        with _KNOWN_HOSTS_LOCK:
            client.get_host_keys().add(hostname, key.get_name(), key)
            client.save_host_keys(client._host_keys_filename)
        log.info("saved SSH host key for %s (%s)", hostname, key.get_name())


_PROMPT = re.compile(r"[\w.\-]+[#>]\s*$")
_MORE = re.compile(r"--\s*More\s*--", re.I)
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x08]")


_KNOWN_HOSTS_LOCK = threading.Lock()


class CliSession:
    def __init__(self, host, username, password, known_hosts, timeout=15):
        import paramiko
        self.client = paramiko.SSHClient()
        # paramiko re-reads the file before saving, so it must exist; APs are polled in
        # parallel, so serialise access to the shared file
        with _KNOWN_HOSTS_LOCK:
            if not os.path.exists(known_hosts):
                open(known_hosts, "a").close()
            self.client.load_host_keys(known_hosts)
        # trust on first use: a new AP's key is saved; a changed key later is refused
        self.client.set_missing_host_key_policy(_TofuPolicy())
        self.client.connect(host, username=username, password=password, timeout=timeout,
                            look_for_keys=False, allow_agent=False, banner_timeout=timeout)
        self.chan = self.client.invoke_shell(width=250, height=1000)
        self.chan.settimeout(timeout)
        self._read_until_prompt()

    def _read_until_prompt(self, timeout=20):
        buf, end = "", time.time() + timeout
        while time.time() < end:
            if self.chan.recv_ready():
                buf += self.chan.recv(65535).decode("utf-8", "replace")
                if _MORE.search(buf[-200:]):
                    buf = _MORE.sub("", buf)
                    self.chan.send(" ")
                    continue
                if _PROMPT.search(_ANSI.sub("", buf).rstrip("\r\n ")[-80:]):
                    return _ANSI.sub("", buf)
            else:
                time.sleep(0.05)
        raise TimeoutError("no CLI prompt")

    def run(self, cmd):
        self.chan.send(cmd + "\n")
        out = self._read_until_prompt()
        lines = out.replace("\r", "").split("\n")
        return "\n".join(lines[1:-1])     # drop echoed command and trailing prompt

    def close(self):
        self.client.close()


def poll_cli(host, username, password, known_hosts):
    s = CliSession(host, username, password, known_hosts)
    try:
        radios = {}
        for r in ("wifi0", "wifi1"):
            radios[r] = parse_interface(s.run(f"show interface {r}"))
        neighbors = parse_acsp_neighbor(s.run("show acsp neighbor"))
        channels = parse_channel_info(s.run("show acsp channel-info"))
        return {"radios": radios, "neighbors": neighbors, "channels": channels}
    finally:
        s.close()
