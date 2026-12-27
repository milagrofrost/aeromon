"""Poll one Aerohive / Extreme IQ Engine AP over SNMP and return structured data.

OID layout (enterprise 26928) was mapped from live walks of AP650s on
IQ Engine 10.7r2 / 10.8r5. Columns marked (?) are best guesses.
"""
from .snmp import Session

AH = "1.3.6.1.4.1.26928"
SYS = AH + ".1.2"
IFNAME = AH + ".1.1.1.2.1.1.1.1"       # ifIndex -> wifi0, wifi1.1, eth0 ...
CLIENTS = AH + ".1.1.1.2.1.2.1"        # association table, index ifIndex.6.mac
RADIO_STATS = AH + ".1.1.1.2.1.3.1"    # per radio (wifi0/wifi1) counters
VAP_STATS = AH + ".1.1.1.2.1.4.1"      # per VAP (wifi0.1 ...) counters
RADIO_ATTR = AH + ".1.1.1.2.1.5.1"     # channel / tx power / noise floor
NEIGHBORS = AH + ".1.1.1.3.1.1.1"      # wired/AMRP neighbours, index ifIndex.6.mac
MGT_MAC = AH + ".1.3.2.0"
IF_HC_IN = "1.3.6.1.2.1.31.1.1.1.6"
IF_HC_OUT = "1.3.6.1.2.1.31.1.1.1.10"

IF_OPER = "1.3.6.1.2.1.2.2.1.8"
IF_IN_ERR = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_ERR = "1.3.6.1.2.1.2.2.1.20"

# Column numbers per AH-INTERFACE-MIB ahAssociationEntry
CLIENT_COLS = {
    1: "mac", 2: "ip", 3: "hostname", 4: "snr", 5: "uptime", 6: "cwp",
    7: "auth", 8: "encryption", 9: "mac_proto", 10: "ssid", 11: "vlan",
    12: "user_profile", 13: "channel", 14: "tx_rate", 15: "username",
    16: "rx_frames", 17: "rx_bytes", 22: "rx_mic_fail", 23: "tx_frames",
    25: "tx_bytes", 29: "rx_rate", 34: "tx_airtime", 35: "rx_airtime",
    36: "assoc_time", 37: "bssid",
}

# ahClientMACProtocol: 0-4 from the MIB; 5-7 inferred (newer firmware, not in published MIB)
MAC_PROTO = {0: ("11a", 2), 1: ("11b", 1), 2: ("11g", 3), 3: ("11na", 4), 4: ("11ng", 4),
             5: ("11ac", 5), 6: ("11ax-2g", 6), 7: ("11ax-5g", 6)}

# ahRadioStatsEntry columns we use
RADIO_STAT_COLS = {1: "tx_frames", 7: "tx_retries", 8: "tx_dropped", 9: "tx_errors",
                   10: "tx_excess_retry", 11: "rx_frames", 16: "rx_dropped"}


def _str(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace").strip("\x00 ")
    return "" if v is None else str(v)


def _mac(v):
    if isinstance(v, bytes) and len(v) == 6:
        return ":".join(f"{b:02x}" for b in v)
    s = _str(v).replace(":", "").replace("-", "").replace(".", "").lower()
    return ":".join(s[i:i + 2] for i in range(0, 12, 2)) if len(s) == 12 else s


def _table(rows, root):
    """{oid: val} -> {index_str: {col: val}}"""
    out, plen = {}, len(root) + 1
    for oid, val in rows.items():
        col, _, idx = oid[plen:].partition(".")
        out.setdefault(idx, {})[int(col)] = val
    return out


def _signed8(v):
    return v - 256 if isinstance(v, int) and v > 127 else v


def poll(ip, community, timeout=2.0):
    s = Session(ip, community, timeout=timeout)
    sysvals = s.walk(SYS)
    g = lambda n: sysvals.get(f"{SYS}.{n}.0")
    ap = {
        "ip": ip,
        "name": _str(g(1)) or ip,
        "model": _str(g(6)),
        "serial": _str(g(5)),
        "firmware": _str(g(12)),
        "uptime": _str(g(7)),
        "cpu": g(9),
        "mem": g(10),
    }
    ap["mgt_mac"] = _mac(s.get(MGT_MAC).get(MGT_MAC))

    ifnames = {oid.rsplit(".", 1)[1]: _str(v) for oid, v in s.walk(IFNAME).items()}

    try:
        hc_in = {o.rsplit(".", 1)[1]: v for o, v in s.walk(IF_HC_IN).items()}
        hc_out = {o.rsplit(".", 1)[1]: v for o, v in s.walk(IF_HC_OUT).items()}
    except Exception:
        hc_in, hc_out = {}, {}

    radios = []
    attrs = _table(s.walk(RADIO_ATTR), RADIO_ATTR)
    stats = _table(s.walk(RADIO_STATS), RADIO_STATS)
    for idx in sorted(set(attrs) | set(stats), key=int):
        a = attrs.get(idx, {})
        st = stats.get(idx, {})
        radios.append({
            "ifname": ifnames.get(idx, f"if{idx}"),
            "channel": a.get(1),
            "txpower": a.get(2),
            "noise": _signed8(a.get(3)),
            "in_octets": hc_in.get(idx),
            "out_octets": hc_out.get(idx),
            "stats": {name: st.get(col) for col, name in RADIO_STAT_COLS.items()},
        })

    ports = []
    try:
        oper = {o.rsplit(".", 1)[1]: v for o, v in s.walk(IF_OPER).items()}
        ierr = {o.rsplit(".", 1)[1]: v for o, v in s.walk(IF_IN_ERR).items()}
        oerr = {o.rsplit(".", 1)[1]: v for o, v in s.walk(IF_OUT_ERR).items()}
        for idx, name in ifnames.items():
            if name.startswith("eth"):
                ports.append({"ifname": name, "up": oper.get(idx) == 1,
                              "in_octets": hc_in.get(idx), "out_octets": hc_out.get(idx),
                              "in_errors": ierr.get(idx), "out_errors": oerr.get(idx)})
    except Exception:
        pass

    clients = []
    for idx, row in _table(s.walk(CLIENTS), CLIENTS).items():
        if_idx = idx.split(".", 1)[0]
        c = {name: row.get(col) for col, name in CLIENT_COLS.items()}
        c["mac"] = _mac(c["mac"])
        c["bssid"] = _mac(c["bssid"]) if c["bssid"] else ""
        for k in ("hostname", "ssid", "username", "user_profile"):
            c[k] = _str(c[k])
        c["ifname"] = ifnames.get(if_idx, f"if{if_idx}")
        c["radio"] = c["ifname"].split(".")[0]
        proto = MAC_PROTO.get(c["mac_proto"])
        c["phymode"] = proto[0] if proto else (f"mode{c['mac_proto']}" if c["mac_proto"] is not None else "")
        c["wifi_gen"] = proto[1] if proto else None
        clients.append(c)

    noise_by_radio = {r["ifname"]: r["noise"] for r in radios}
    for c in clients:
        n = noise_by_radio.get(c["radio"])
        c["rssi"] = (n + c["snr"]) if isinstance(n, int) and isinstance(c["snr"], int) else None
    for r in radios:
        r["clients"] = sum(1 for c in clients if c["radio"] == r["ifname"])

    neighbors = []
    for idx, row in _table(s.walk(NEIGHBORS), NEIGHBORS).items():
        neighbors.append({"mac": _mac(row.get(1)),
                          "ifname": ifnames.get(idx.split(".", 1)[0], "")})

    return {"ap": ap, "radios": radios, "clients": clients, "neighbors": neighbors, "ports": ports}
