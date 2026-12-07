<p align="center">
  <img src="assets/nox_animated_gif.gif" alt="NOX WiFi Auditor Banner" width="800">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/NOX-WiFi--Auditor-blue?style=for-the-badge&logo=wi-fi&logoColor=white" alt="NOX Badge">
  <img src="https://img.shields.io/github/license/abodjmal2004/NOX-WiFi-Auditor?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/github/stars/abodjmal2004/NOX-WiFi-Auditor?style=for-the-badge" alt="Stars">
  <a href="https://github.com/abodjmal2004/NOX-WiFi-Auditor/actions/workflows/ci.yml"><img src="https://github.com/abodjmal2004/NOX-WiFi-Auditor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/nox-wifi-auditor/"><img src="https://img.shields.io/pypi/v/nox-wifi-auditor?style=for-the-badge" alt="PyPI"></a>
  <a href="https://pypi.org/project/nox-wifi-auditor/"><img src="https://img.shields.io/pypi/pyversions/nox-wifi-auditor?style=for-the-badge" alt="Python"></a>
</p>

<p align="center">
  <strong>Advanced Modular Wireless Auditing Framework</strong><br>
  <i>Empowering Security Researchers with Automated Intelligence</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue.svg?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Linux-lightgrey.svg?style=flat-square&logo=linux&logoColor=white" alt="Platform">
</p>

---

## 📖 Overview

<p align="center">
  <img src="assets/logo.png" alt="NOX Owl Logo" width="200">
</p>

**NOX WiFi Auditor** is a professional-grade, modular wireless security framework designed for automated penetration testing. It bridges the gap between classic tools and modern automation, providing a stable, extensible, and high-performance environment for auditing WPA/WPA2/WPA3 networks.

---

## 🚀 Key Features

### 🛠 Core Capabilities
- 📡 **Smart Interface Management**: Automatic monitor mode activation, conflict resolution, and multi-interface support.
- 🔍 **Advanced Live Scanning**: Real-time discovery of APs and clients with signal strength tracking.
- 💾 **Persistent Database**: Full SQLite integration to store discovered targets, captured handshakes, and cracked credentials.
- 🕵️ **Hidden SSID Reveal**: Intelligent de-cloaking of hidden networks via active probe request capturing.

### ⚡ Attack Vectors
- 🤝 **WPA/WPA2 Handshake**: Automated capture with smart deauthentication loops.
- 🏗 **Evil Twin (Rogue AP)**: Advanced captive portal with automated DNS hijacking and IPTables routing.
- 🎯 **PMKID Attack**: Silent, clientless hash capturing for modern WPA auditing.
- 🔐 **WPA3 (SAE) Support**: Experimental support for the latest wireless security standards.
- ⌨️ **Instant Cracking**: Prioritized custom wordlists for rapid validation during assessments.

---

## 📂 Project Structure

```text
NOX-WiFi-Auditor/
├── nox/
│   ├── core/       # Configuration, Database, and UI logic
│   ├── interface/  # Wireless hardware management
│   ├── scanner/    # Network discovery and analysis
│   ├── attacks/    # Attack vector implementations
│   ├── models/     # Data objects and models
│   └── tools/      # External tool wrappers
├── assets/         # Project visual assets (GIFs, Logos)
├── nox-auditor.py  # Main entry point (Launcher)
├── test_wordlist.txt # Fast-track testing dictionary
└── README.md       # Professional Documentation
```

---

## 📥 Installation

### From PyPI (recommended)

```bash
pipx install nox-wifi-auditor
nox-auditor doctor
```

`pipx` keeps the tool isolated; plain `pip install nox-wifi-auditor` works too, and the repository is still the place for the latest code.

### Requirements
- **OS**: Kali Linux, Parrot Security, or any Linux with monitor mode and packet injection.
- **Hardware**: a wireless adapter that supports **monitor mode** and **packet injection**.
- **Tools**: `aircrack-ng`, `iw`; optional `hcxdumptool`, `hcxtools`, `hashcat`, `hostapd`, `dnsmasq`.

```bash
sudo apt update && sudo apt install aircrack-ng iw hcxdumptool hcxtools hashcat hostapd dnsmasq -y
nox-auditor doctor      # tells you exactly what is missing
```

### From source

```bash
git clone https://github.com/abodjmal2004/NOX-WiFi-Auditor.git
cd NOX-WiFi-Auditor
pip install -e ".[dev]"
pytest
```

---

## 🎮 Usage

### Scriptable CLI

Every command is non-interactive and safe to run from a script, a cron job or a CI pipeline. Scanning needs root, a monitor-mode interface and an explicit confirmation that you are allowed to audit the area:

```bash
sudo nox-auditor scan -i wlan0mon -d 60 -f json -o scan.json --authorized
nox-auditor report -i scan.json -f md -o report.md
nox-auditor report -i scan.json -f html -o report.html
nox-auditor report -i scan.json -f md -o nearby.md --min-signal -70 --encryption wpa2,wpa3 --hide-hidden
nox-auditor doctor
```

`--min-signal` keeps networks at or above the given dBm value. `--encryption` accepts comma-separated categories (`wep`, `wpa`, `wpa2`, `wpa3`, `open`, `unknown`), and `--hide-hidden` removes networks without a visible SSID. The same filters are available on `scan` and `report`.

`report` also accepts a raw `airodump-ng` CSV, so you can audit a capture made earlier:

```bash
nox-auditor report -i capture-01.csv -f html -o audit.html
```

| Command | What it does |
| --- | --- |
| `nox-auditor doctor` | Checks every external tool, prints the exact `apt install` line |
| `nox-auditor scan` | Fixed-duration capture, parsed and rendered in `json`, `md` or `html` |
| `nox-auditor report` | Converts a scan JSON or a raw airodump CSV into a report |
| `--min-signal -70` | Keep only networks at least this strong |
| `--encryption wpa2,wpa3` | Keep only the given encryption classes |
| `--hide-hidden` | Drop networks without a visible SSID |
| `nox-auditor interactive` | The classic menu (same as `sudo python3 nox-auditor.py`) |

Reports include a table of every network (SSID, BSSID, channel, signal, encryption, clients) and plain-language recommendations: WEP is flagged as broken, WPA/TKIP as deprecated, open networks as unencrypted, WPA3 as current. The JSON report is versioned (`"schema": 1`) so other tools can consume it.

### Interactive mode

```bash
sudo nox-auditor interactive
```

### Library use

The parsers and reports are importable and hardware-free, which is what the test suite runs against:

```python
from nox.parser import parse_airodump_csv
from nox.report import ScanReport

targets = parse_airodump_csv(open("capture-01.csv").read())
print(ScanReport.create("wlan0mon", targets).to_markdown())
```

---

## 🗺 Roadmap

- [x] Installable package on PyPI with a scriptable CLI.
- [x] JSON / Markdown / HTML audit reports.
- [x] Environment doctor and CI test suite.
- [ ] Multi-interface simultaneous scanning and attacking.
- [ ] PDF export for client-facing audit reports.
- [ ] Direct Hashcat integration for GPU-accelerated cracking.
- [ ] WPS and rogue-AP detection in the report.

---

## ⚖️ Legal Disclaimer

> **WARNING**: This software is intended for **educational purposes** and **authorized security auditing** only. Unauthorized access to wireless networks is illegal. The developer is not responsible for any misuse of this tool. Use it ethically and legally.

---

## 🤝 Contributing

New modules, hardware fixes, and documentation are all welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request — the short version is: keep modules self-contained under `nox/`, never hard-code an interface name, and test against your own lab network. Good starting points are the issues labelled [`good first issue`](https://github.com/abodjmal2004/NOX-WiFi-Auditor/labels/good%20first%20issue).

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

---

## 📜 License

Released under the [MIT License](LICENSE) — Copyright (c) 2026 Abd Alrahman Shohada. Use it legally, and keep the license notice in forks and redistributions.

---

## 👤 Developer & Support

<div align="center">
  <p><strong>Developed by Abd Alrahman Shohada</strong></p>
  <a href="https://t.me/G0C_C">
    <img src="https://img.shields.io/badge/Telegram-Join%20Channel-blue?style=for-the-badge&logo=telegram" alt="Telegram">
  </a>
</div>

<p align="center">
  <i>"Automating the art of wireless auditing."</i>
</p>
