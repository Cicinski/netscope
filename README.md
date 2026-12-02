# netscope

**Task Manager, but for the network:** which process is talking to which IP, on which port, and how much. A desktop app for Windows and Linux, plus a CLI.

> Everything stays on your machine. No cloud, no account, no telemetry. netscope reads packet *headers* to count bytes. Payloads are never stored. The only exceptions are three small pieces of metadata it reads to label connections: the TLS server name, the HTTP `Host` header, and DNS answers.

## What it shows

| Tab | |
|---|---|
| **Processes** | One row per process: live download / upload rate, totals since start, connection and listening-port counts. Expand a row to see its connections, optionally grouped by site, host, remote IP, port or app (a browser's 80 connections become a dozen sites). Sortable columns. |
| **Connections** | Flat, or grouped by site, process, host, remote IP, port, app, country or network (group rows show combined rates). Protocol, local and remote address:port, state (`ESTABLISHED`, `LISTEN`, …), owning process and PID, bytes and rates in each direction, detected protocol (TLS, HTTP, SSH, DNS, or a port-based guess), host name, country and network owner. |
| **Listening ports** | What this machine exposes and which process owns it. Each port is labelled *all interfaces* (reachable from the network unless a firewall blocks it), *loopback only*, or *this address*. |
| **Performance** | Rolling 5-minute graphs: total throughput, the current selection, and graphs you keep. Select several rows (Ctrl/Shift+click) to compare them in one graph, one line per item, or add them up into one total. Right-click rows to graph them together, one graph each, or add them to an existing graph. Groups can be graphed too. |
| **History** | Local SQLite history (7 days by default): throughput over time, top processes and top remote hosts for a time range, export to CSV / JSON. |
| **Alerts** | Alerts when a process contacts a site it has never contacted before, when a new port starts listening, or when traffic stays above a threshold. Each rule chooses whether it also raises a desktop notification (new sites don't, by default: browsers open them constantly). Notifications are batched, at most one every 30 s, and processes can be muted. |

Plus a filter box (process, IP, port, host, protocol), a loopback toggle, *Export view* (CSV / JSON) on every tab, and *End process* (with confirmation) from any row's context menu.

**Where host names come from**, most reliable first: the TLS ClientHello server name (SNI), the HTTP `Host` header, a DNS answer seen on the wire, then reverse DNS. The *Source* column says which one was used. Traffic over DNS-over-HTTPS, or QUIC without a visible DNS answer, falls back to reverse DNS.

**Country and network owner** come from offline databases. Download [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) Country + ASN (free account) or [DB-IP Lite](https://db-ip.com/db/lite.php) (no account), and put the `.mmdb` files in the data directory:

| OS | Data directory (history, GeoIP files) |
|---|---|
| Linux | `~/.local/share/netscope/` |
| Windows | `%LOCALAPPDATA%\netscope\` |

Accepted file names: `GeoLite2-Country.mmdb`, `GeoLite2-City.mmdb`, `GeoLite2-ASN.mmdb`, `dbip-country-lite.mmdb`, `dbip-city-lite.mmdb`, `dbip-asn-lite.mmdb`. Set `NETSCOPE_DATA_DIR` to use another directory.

## Permissions

Counting bytes needs packet capture, which the OS restricts. Without it, netscope still runs in **sockets-only** mode: it shows connections, listening ports and owning processes, but no bytes or rates. A banner explains what is missing.

**Linux.** Install libpcap (`apt install libpcap0.8`, `dnf install libpcap`, `pacman -S libpcap`). Then either run netscope as root, or give the executable capabilities instead of full root:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip /opt/netscope/netscope
# optional: also see which process owns *other users'* sockets (e.g. system services)
sudo setcap cap_net_raw,cap_net_admin,cap_sys_ptrace,cap_dac_read_search+eip /opt/netscope/netscope
```

Only set capabilities on a copy that ordinary users cannot modify (owned by root, e.g. in `/opt`). The release is a one-folder build for this reason: a one-file build would unpack its libraries to a temporary directory first.

**Windows.** Install [Npcap](https://npcap.com/#download) (free for personal use; netscope does not bundle it because the Npcap licence does not allow redistribution without an OEM licence). Then either run netscope as Administrator, or install Npcap *without* "Restrict Npcap driver's access to Administrators only". Tick "Support loopback traffic" to see local connections too.

## Install and run

**Linux, one command** (from a clone of this repository):

```bash
./install.sh              # libpcap if missing, build, install to /opt/netscope, capture rights, menu entry
./install.sh --dry-run    # see every step first, change nothing
./install.sh --clean      # clean install: remove the old install and build, rebuild from scratch (keeps history)
./install.sh --clean --purge   # same, and start with no history or settings
./uninstall.sh            # remove the app, commands, menu entry and group; keeps your history
./uninstall.sh --purge    # also remove history, settings, GeoIP files, build output, Docker image
```

The script builds the app in Docker (or with a local Python 3.10–3.13), installs it owned by root, and gives it the `cap_net_raw,cap_net_admin` capabilities, so it runs **without sudo**. Only members of a new `netscope` group can run it, and the script adds you to that group. It adds two menu entries, **netscope** (the desktop app) and **netscope (terminal)** (a live command-line view), and two commands, `netscope-gui` and `netscope`. Both work straight away, without logging out: until your next login they start netscope with the group through `sg`, or `newgrp` on distributions without `sg`, such as Arch. Add `--all-processes` to also see which process owns other users' sockets.

**Or manually:** download `netscope-linux-x86_64` or `netscope-windows-x86_64` from the CI artifacts or releases, unpack it, and run `netscope` / `netscope.exe`. No Python needed.

From source:
```bash
pip install ".[gui,geoip]"
netscope-gui                     # desktop app
netscope-gui --no-history        # don't write history to disk
netscope-gui --retention-days 30
```

## CLI

```bash
netscope                          # measure 5 s, print processes, connections, listening ports
netscope --duration 30 --json     # machine-readable
netscope --watch                  # live view refreshed every 2 s until Ctrl+C, like top
netscope --no-capture             # sockets only
netscope --interfaces             # capture devices and libpcap / Npcap version
netscope --read capture.pcap      # analyse a pcap / pcapng file (e.g. from tcpdump or Wireshark)
netscope --read capture.pcap --local 10.0.0.5
```

## How it works

```
 libpcap / Npcap ──► capture thread(s) ──► header parser ──► Engine ◄── socket table (psutil, every 0.5 s)
                     ('any' on Linux,      Ethernet / SLL /   per-flow bytes,  local addr:port → PID
                      every adapter on     IPv4 / IPv6 /      SNI / DNS /
                      Windows)             TCP / UDP          HTTP labels
                                                                │ tick (1 s)
                                                                ▼
                                           Snapshot ──► GUI tabs, alerts, SQLite history
```

- Packets are matched to processes by looking up the local address and port in the OS socket table. Short-lived connections that close before the next table refresh may stay *(unattributed)*.
- On Linux, the `any` device reports each packet's direction, so loopback traffic is credited to both ends correctly. Loopback is excluded from machine totals, and hidden by default.
- The capture library is called directly through `ctypes`, with no scapy. This keeps the per-packet cost low and the licensing simple.
- History stores machine totals per second and per-process / per-remote-endpoint traffic per minute. Local ephemeral ports are not stored, which keeps a week of history small.

Design decisions and their reasons are in [docs/decisions.md](docs/decisions.md).

## Roadmap

- **Block** an IP or port through the OS firewall (nftables on Linux, Windows Firewall on Windows), with confirmation and an undo list.
- QUIC server name from the Initial packet, so HTTP/3 connections get a host name too.
- Per-process history graphs; selecting a past time range in the live tabs.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[test]"
QT_QPA_PLATFORM=offscreen .venv/bin/pytest -q
```

The tests build synthetic frames (Ethernet, VLAN, Linux cooked v1/v2, IPv4/IPv6 with extension headers, TCP/UDP), DNS responses with CNAME chains, and TLS ClientHellos split across segments. They also write real pcap files and read them through the libpcap binding. They cover engine accounting (direction, loopback, attribution, expiry, graphs), history, alerts and the desktop UI. No captured traffic from real networks is used.

Build the desktop app:

| Platform | How |
|---|---|
| Linux | `docker build -f packaging/Dockerfile.linux .` builds on Debian bookworm (glibc 2.36), then runs a smoke test |
| Windows | CI on a Windows runner (`.github/workflows/test.yml`), using `packaging/netscope.spec` |

## Licence

Copyright (c) 2026 Grecu Cosmin.

netscope is free software under the [GNU General Public License v3.0 or later](LICENSE). Qt for Python (PySide6) is used under the LGPL v3; libpcap is BSD-licensed; Npcap is installed separately by the user under its own licence.
