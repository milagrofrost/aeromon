# AeroMon

Standalone monitoring for Aerohive / Extreme IQ Engine APs (AP250 on HiveOS 10.6r1, AP650 on IQ Engine 10.7r2
and 10.8r5), without HiveManager / ExtremeCloud IQ.

**Running at https://aeromon.frostbit.in** (Cloudflare Access sign-in), on the
[homelab cluster](https://github.com/milagrofrost/proxmox-packer-cilium-bgp-cloudflare-zero-trust-openwrt-adguard-dns-lets-encrypt-k8s-homelab-of-doom).
A push to `main` deploys it.

```
python run.py            # or run it locally: http://localhost:8650
python run.py --once     # one poll, print summary, exit
```

## On the cluster

- `aeromon.yaml` and `config.k8s.json` (the AP list) are the deployment.
- The SSH login and SNMP community come from Google Secret Manager, `aeromon-ssh-login`.
- History is in `/nfsshare/apps/aeromon` on the NFS server, with a daily copy in `backup/` (7 kept).
- APs send syslog to `10.10.100.68`: `logging server 10.10.100.68 level info`.

Local settings live in `config.json` (not in git; defaults are in `run.py`).
Data goes to `aeromon.db` (SQLite). History is pruned after `retention_days`.

## What it collects

| Source | Data |
|---|---|
| SNMP (enterprise 26928) every 30 s | Per client: AP, band, channel, SNR (and RSSI estimated as noise floor + SNR), Tx/Rx PHY rate, bytes, connected time, SSID, VLAN, BSSID, hostname. Per radio: channel, Tx power, noise floor, client count, throughput. Per AP: CPU, memory, uptime, firmware, wired neighbours. |
| SNMP, added later | Per-client Wi-Fi generation and airtime % (from µs airtime counters), per-radio client airtime % and Tx retry %, eth0/eth1 link state and error counters |
| SSH CLI every 5 min (optional) | Channel utilization (total / Tx / Rx / interference), CRC airtime, Tx error %, radio summary state (`show interface wifiN`); neighbour networks with channel, width, RSSI and overlap with your channels (`show acsp neighbor`) |
| Derived from polls | Join, leave, roam (AP to AP), band change (2.4 to 5 GHz), AP up and down events |
| Syslog (UDP 514) | Every message stored and searchable. Messages mentioning a client MAC show up in that client's detail view. |

## AP-side setup (run on each AP over SSH, then `save config`)

SNMP:
```
interface eth0 manage snmp
snmp reader version v2c community <community>
```

Syslog (check the exact options with `logging server ?`):
```
logging server 10.10.100.68 level info
```

## Enabling CLI polling

1. On each AP: `admin read-only aeromon password <password>` then `save config`.
2. Copy `ssh_login.example.json` to `ssh_login.json` and fill in the password.
3. Restart: `python run.py`. The login is read once at startup. AP host keys are saved to `ssh_known_hosts` on first connect.

Requires `pip install paramiko`.

## Notes
- SNMP OIDs were mapped from live walks. `aeromon/poller.py` lists them. Client columns not yet
  identified are kept in `extra` but not stored.
- `snmpwalk.py` is a dependency-free walker for exploring more of the MIB.
- Running SNMP from WSL2 timed out (NAT networking). Run from Windows, or use WSL mirrored networking.
