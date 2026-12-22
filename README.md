<h1 align="center">🦉 OCertMonitor</h1>

<p align="center"><b>Certificate Transparency Log Monitor</b><br/>
crt.sh / Cert Spotter / Facebook CT · typosquatting &amp; IDN homograph detection · threat scoring · live TLS checks</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ORecon"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-cryptography-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps cryptography"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCertMonitor/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Monitor only domains you own or are authorised to watch. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCertMonitor is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCertMonitor watches Certificate Transparency logs for freshly-issued
certificates that impersonate your domains. It queries crt.sh (with Cert Spotter
and Facebook CT as fallbacks), flags typosquatting and IDN / punycode homograph
look-alikes with a Damerau-Levenshtein similarity engine, scores each hit for
threat, raises alerts, and can do a live TLS endpoint check.

---

## 💭 Why I built this

Phishing domains show up in Certificate Transparency logs the moment they get a
cert — often days before anyone clicks. The hard part is separating `paypa1.com`
and `xn--pypal-4ve.com` from the thousand legitimate `*.paypal.com` certs issued
daily. I wanted a monitor that pulls CT for my brands, runs a real edit-distance
and homograph check (not a naive substring match), scores the suspicious ones
and alerts me — with crt.sh fallbacks so it keeps working when one source is
down, and a live TLS check to confirm a hit is actually serving. That is
OCertMonitor.

---

## ✨ Features

- **CT sources** — crt.sh (primary), Cert Spotter + Facebook CT fallbacks
- **Typosquatting** detection via Damerau-Levenshtein distance
- **IDN / punycode homograph** alerts
- **Threat scoring** (0–100) and a suspicion classifier with allow-list
- **Alerts / notifications**, persistent config and a local database
- **Live TLS endpoint check**; ASCII statistics dashboard
- Export reports (HTML and more); interactive TUI + non-interactive CLI
  (`--scan`, `--monitor`, `--check`)
- Process lock to prevent concurrent instances

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (requires cryptography)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCertMonitor` from the
[v1.0 release](https://github.com/owlsecx/OCertMonitor/releases/tag/v1.0):

```bash
chmod +x OCertMonitor
./OCertMonitor
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCertMonitor.git
cd OCertMonitor
python3 -m ocertmonitor --help
```

---

## 🚀 Usage

```bash
OCertMonitor                                   # interactive menu
OCertMonitor --scan example.com evil.org
OCertMonitor --scan example.com --export html
OCertMonitor --monitor --interval 1800
OCertMonitor --check example.com mail.example.com:465
```

Run `python3 -m ocertmonitor` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
ocertmonitor/
ocertmonitor/__init__.py
ocertmonitor/__main__.py
ocertmonitor/app.py
ocertmonitor/banner.py
ocertmonitor/classify.py
ocertmonitor/cli.py
ocertmonitor/core.py
ocertmonitor/ct_sources.py
ocertmonitor/dashboard.py
ocertmonitor/database.py
ocertmonitor/dates.py
ocertmonitor/entry.py
ocertmonitor/export.py
ocertmonitor/http.py
ocertmonitor/levenshtein.py
ocertmonitor/main_menu.py
ocertmonitor/notifications.py
ocertmonitor/scan_engine.py
ocertmonitor/scoring.py
ocertmonitor/screens.py
ocertmonitor/tls_check.py
```

---

## 🔍 Transparency

OCertMonitor is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCertMonitor/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

## Local storage privacy

Newly saved settings use an authenticated encrypted JSON envelope (Fernet).
Install `cryptography` when running directly from source. Existing plaintext
files remain readable and convert on their next save. Older releases cannot
read the encrypted files. Keep a separate secure backup of
`~/.local/share/owlsec-private/ocertmonitor.key` before moving data or reinstalling.
Losing this key prevents recovery. The key is local to your Linux account.
Anyone with access to both the key and the file can read the contents.
Filenames, older copies and separate exports are outside this protection.
