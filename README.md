# recon-automator

**A modular Python framework for the reconnaissance phase of an authorised security assessment.**

recon-automator automates the routine first steps of an external assessment —
registration lookup, subdomain discovery, port and service discovery, and HTTP
fingerprinting — and writes every result to text files plus a single HTML report.
It is scoped to **reconnaissance only**; see [Scope & ethics](#scope--ethics).

---

## Modules

| Module | File | What it does |
|--------|------|--------------|
| **WHOIS** | `modules/whois_lookup.py` | Registration lookup with the `python-whois` library; if the library is missing or fails, falls back to a raw WHOIS query (TCP port 43) to `whois.iana.org` |
| **Subdomains** | `modules/subdomain_enum.py` | DNS brute-force of a wordlist, run in parallel threads |
| **Ports** | `modules/port_scanner.py` | Multi-threaded TCP connect scan with per-connection timeouts and banner grabbing |
| **HTTP** | `modules/http_probe.py` | Probes `http://` and `https://` on each host, recording status, title and technology hints from headers and body |
| **Report** | `modules/report_gen.py` | Consolidated HTML report of all modules |

### Design notes
- **Threads for I/O-bound work.** DNS lookups and TCP connects spend their time
  waiting on the network, so `ThreadPoolExecutor` gives large speed-ups without the
  overhead of separate processes.
- **Connect scans, not raw packets.** The port scanner completes full TCP handshakes
  with Python sockets, so it needs no root privileges; the trade-off is that connect
  scans are easy for the target to log.
- **Fail soft.** Each module catches its own network errors and still writes an output
  file, so one failed step does not abort the run.

---

## Install & run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Everything
python3 recon.py -d example.com --all

# Pick modules
python3 recon.py -d example.com --whois --subdomains
python3 recon.py -d scanme.nmap.org --ports --ports-range 20-100 --http --report
```

Results are written to `output/<domain>_<timestamp>/`.

---

## Repository layout

```
recon-automator/
├── recon.py                 # CLI orchestrator
├── wordlists/subdomains.txt # default brute-force wordlist
└── modules/
    ├── whois_lookup.py      # python-whois with raw port-43 fallback
    ├── subdomain_enum.py    # threaded DNS enumeration
    ├── port_scanner.py      # threaded TCP connect scan + banners
    ├── http_probe.py        # HTTP/HTTPS fingerprinting
    └── report_gen.py        # HTML report
```

---

## Scope & ethics

This is a **reconnaissance** framework. It does not include any exploitation,
payload-generation or shell-delivery capability.

Use it only against assets you own or are explicitly authorised to test.
`scanme.nmap.org` is provided by the Nmap project for light test scanning.
Unauthorised scanning may be illegal in your jurisdiction.

### Known limitations
- The WHOIS fallback queries IANA only, which returns the registry referral rather
  than the registrar's record; there is no RDAP (HTTPS) support yet, so networks
  that block port 43 limit the fallback.
- Subdomain discovery is brute-force only; no passive or certificate-transparency
  sources.
- The HTTP probe checks the default ports 80 and 443, not other open ports found by
  the port scan.
- Banner grabbing is best-effort: services that wait for the client to speak first
  (such as HTTP) return no banner.

---

## License
MIT — see `LICENSE`.
