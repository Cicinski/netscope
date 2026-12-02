# Security

netscope runs with packet-capture privileges and parses untrusted network traffic by design. Please report vulnerabilities privately through the repository's security advisory feature, not in public issues.

In scope:
- Parser bugs on hostile packets: crashes, hangs, excessive memory use in the Ethernet / IP / TCP / UDP, DNS, TLS ClientHello or HTTP readers.
- Anything that keeps or writes packet payloads beyond the documented metadata (TLS server name, HTTP Host, DNS answers).
- Privilege problems: a way for an unprivileged user to abuse a netscope executable that has capabilities (Linux) or runs as Administrator (Windows).
- Network access by netscope itself, other than reverse DNS through the system resolver.
- Untrusted strings (host names, process names) rendered as rich text in the UI, or exported to CSV in a form that spreadsheets execute.

Never attach captures from real networks to a report. Reproduce with a generated pcap instead (see `tests/builders.py`).
