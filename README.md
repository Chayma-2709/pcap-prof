# PCAP Behaviour Profiler

A forensic network analysis tool that detects **C2 beacons, DNS tunnels,
data exfiltration, and encrypted channels** using statistical behavioural
analysis — no signatures required.

Built for: **HTB forensics/network challenges** and **real-world IR/SOC work**.

---

## How it works

Four independent detectors analyse every flow in a packet capture:

| Detector | What it finds | Method |
|---|---|---|
| **Beacon regularity** | C2 callbacks on a schedule | CV of inter-arrival times + periodogram |
| **Payload entropy** | Encrypted bulk transfer / exfil | Sliding-window Shannon entropy |
| **DNS cadence** | DNS tunnels (iodine, dnscat2) | Query rate + label length + label entropy |
| **Flow asymmetry** | Data exfiltration | Upload/download byte ratio |

Scores are fused with weights (0.35 / 0.20 / 0.15 / 0.30) into a single
**fused threat score** (0.0–1.0) and a MITRE ATT&CK-mapped label.

---

## Installation

```bash
git clone https://github.com/yourname/pcap-profiler
cd pcap-profiler
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic analysis — outputs HTML report
python cli.py --pcap capture.pcap

# Higher threshold, top 50 flows, both HTML + PDF
python cli.py --pcap capture.pcap --threshold 0.6 --top 50 --output both

# JSON-friendly: terminal only, no report file
python cli.py --pcap capture.pcap --output none

# Verbose logging
python cli.py --pcap capture.pcap --verbose
```

### Options

| Flag | Default | Description |
|---|---|---|
| `--pcap` / `-p` | required | Path to .pcap or .pcapng |
| `--threshold` / `-t` | `0.5` | Minimum score to flag a flow |
| `--top` / `-n` | `30` | Flows shown in terminal |
| `--output` / `-o` | `html` | `html` / `pdf` / `both` / `none` |
| `--out-dir` / `-d` | `reports/` | Report output directory |
| `--verbose` / `-v` | off | Debug logging |

---

## Project structure

```
pcap_profiler/
├── cli.py               ← Entry point (run this)
├── ingestor.py          ← PCAP parsing + flow reconstruction
├── flows.py             ← Flow / Packet / DNSQuery data structures
├── fusion.py            ← Score fusion + threat labelling
├── report.py            ← HTML + PDF report generation
├── detectors/
│   ├── beacon.py        ← Beacon regularity detector
│   ├── entropy.py       ← Payload entropy analyser
│   ├── dns_tunnel.py    ← DNS tunnel detector
│   └── asymmetry.py     ← Flow asymmetry detector
├── tests/
│   ├── test_beacon.py
│   ├── test_entropy.py
│   ├── test_dns.py
│   ├── test_asymmetry.py
│   └── test_fusion.py
├── reports/             ← Generated reports land here
├── samples/             ← Put test PCAPs here
└── requirements.txt
```

---

## Running tests

```bash
cd pcap_profiler
pytest tests/ -v                        # all tests
pytest tests/test_beacon.py -v          # one module
pytest tests/ --cov=. --cov-report=term # with coverage
```

---

## Interpreting results

| Score | Colour | Meaning |
|---|---|---|
| 0.70 – 1.00 | 🔴 Red | High confidence threat — investigate immediately |
| 0.50 – 0.69 | 🟡 Amber | Likely malicious — corroborate with other evidence |
| 0.30 – 0.49 | 🔵 Blue | Suspicious — worth reviewing |
| 0.00 – 0.29 | 🟢 Green | Clean — no behavioural anomalies detected |

### Threat labels → MITRE ATT&CK

| Label | Technique |
|---|---|
| `C2_BEACON` | T1071 Application Layer Protocol / T1132 Data Encoding |
| `DNS_TUNNEL` | T1071.004 DNS / T1048.003 Exfiltration Over DNS |
| `DATA_EXFIL` | T1048 Exfiltration Over Alternative Protocol |
| `ENCRYPTED_CHANNEL` | T1573 Encrypted Channel |

---

## Limitations

- **TLS 1.3 + ESNI**: payload content is inaccessible. The tool works from
  timing and size metadata only for modern HTTPS — beacon and asymmetry
  detectors still apply.
- **Legitimate tools that look malicious**: backup software beacons, sends
  large encrypted files, and uploads heavily. Use the whitelist or cross-
  reference with host-based evidence.
- **Minimum data requirements**: beacon detector needs 10+ packets; entropy
  needs 256+ payload bytes; DNS needs 15+ queries.
- **All findings are probabilistic**. A fused score of 0.85 is strong
  statistical evidence, not proof. Corroborate with endpoint forensics,
  log analysis, and threat intelligence.

---

## Sample PCAPs to test against

| Source | What to find |
|---|---|
| [malware-traffic-analysis.net](https://malware-traffic-analysis.net) | Real C2 beacons, Cobalt Strike, IcedID |
| [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures) | Legitimate traffic baselines |
| HTB retired: Reminiscent, Cyber Apocalypse | DNS tunnel, beacon challenges |

---

## Ethical use

This tool is for **defensive forensics, incident response, and authorised
penetration testing only**. Use it on traffic you own or have explicit
written permission to analyse. Using it to analyse traffic without
authorisation may be illegal in your jurisdiction.
