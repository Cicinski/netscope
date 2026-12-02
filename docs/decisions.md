# Design decisions

## 1. Call libpcap / Npcap directly through ctypes, not scapy

**Decision.** A ~250-line `ctypes` binding (`src/netscope/pcap.py`) plus our own header parsers (`packets.py`).

**Why.** scapy is GPL-2.0-only, which cannot be combined with this GPL-3.0-or-later project. It is also slow per packet, because it builds a full Python object tree for every layer. netscope only needs ports, lengths and three metadata fields. libpcap is BSD-licensed. On Windows, Npcap ships the same API in `wpcap.dll`, so one binding covers both OSes. The binding also opens pcap files, which lets the tests exercise the real C library without root.

## 2. Ask users to install Npcap; don't bundle it

**Decision.** The Windows build does not include the Npcap installer. When `wpcap.dll` is missing, netscope runs in sockets-only mode and links to npcap.com.

**Why.** The free Npcap licence does not allow redistribution, and bundling it needs a paid OEM licence. Users who already run Wireshark have Npcap installed anyway.

## 3. Default history retention: 7 days, minute buckets

**Decision.** Machine totals per second; per-process / per-remote-endpoint traffic per minute; local ephemeral ports are dropped; `--retention-days` changes the period.

**Why.** Per-packet or per-flow-per-second rows grow to millions of rows a day on a busy machine. Minute buckets keyed by (process, remote IP, remote port) answer the questions people actually ask ("what did this app talk to yesterday?", "who used the bandwidth at 14:00?") at a few MB per week.

## 4. Privacy: headers and three metadata fields only

Payload bytes are used only to detect the protocol and read the TLS server name, the HTTP Host and DNS answers. They are then dropped; the TLS reassembly buffer is capped at 16 KB and freed as soon as the ClientHello has been read. Nothing is sent anywhere. Reverse DNS goes through the system resolver, and `--no-dns` turns it off. CSV exports neutralise cells that spreadsheets would run as formulas, because host names and process names come from outside.

## 5. Process attribution through the socket table

Packets are matched to processes by (protocol, local address, local port), with an exact 5-tuple match first. The table is refreshed every 0.5 s. Unattributed flows are retried on every refresh, so a connection is attributed as soon as its socket appears. This is the same approach as Resource Monitor and `nethogs`. Its limit: a connection that opens and closes between two refreshes stays *(unattributed)*. Kernel-level hooks (eBPF, ETW) would remove that limit, at the cost of a much larger privileged component.

## 6. Linux: capture on `any`; Windows: every connected adapter

The Linux `any` device covers all interfaces, including Docker bridges and VPN tunnels, and tells us each packet's direction. That is what makes loopback accounting correct. Windows has no `any` device, so netscope opens one capture per connected adapter plus the Npcap loopback adapter, and infers direction from the machine's own addresses.

## 7. Alerts persist what is "known"

Known (process, peer) pairs and (process, port) listeners are stored in the history database, so "new" means new since netscope started recording on this machine, not new since the app was started. On a fresh database, the first 5 minutes are a silent learning period.
