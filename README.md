
<div align="center">
  <img src="logo.png" alt="TànPhá Logo" width="200"/>
</div>

<h1 align="center">TànPhá V5.1 Beta</h1>

<p align="center">
  <strong>All-in-One Security Framework</strong>
</p>

<p align="center">
  An independently developed modular security framework, built from an Android phone.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-V5.1%20Beta-blue" alt="Version"/>
  <img src="https://img.shields.io/badge/Platform-Android%20%7C%20Linux-green" alt="Platform"/>
  <img src="https://img.shields.io/badge/Language-Python-yellow" alt="Language"/>
  <img src="https://img.shields.io/badge/Status-Beta-orange" alt="Status"/>
</p>

<p align="center">
  <a href="#about">About</a> •
  <a href="#features">Features</a> •
  <a href="#modules">Modules</a> •
  <a href="#installation">Installation</a> •
  <a href="#testing">Testing</a> •
  <a href="#support">Support</a>
</p>

---

## About

**TànPhá** is an independently developed, modular, all-in-one security framework designed to bring multiple security assessment capabilities into one environment.

The project aims to make security tooling more accessible, from beginners learning security concepts to experienced security researchers.

Developed primarily using an Android phone, TànPhá currently supports:

- Android through Termux
- Linux environments

**Current Version:** V5.1 Beta

TànPhá is actively evolving. Features and modules may change as development and testing continue.

## Features

- **Modular Architecture:** Separate components for different security assessment tasks.
- **WAF Evasion Integration:** `curl_cffi`-based browser impersonation integration, tested with Cloudflare and DataDome.
- **Multi-Vector Assessment:** Assessment capabilities across different web request components.
- **Interactive Terminal Interface:** A custom terminal-based interface.
- **Automated Reporting:** Structured security assessment output.
- **Activity Logging:** Records activity during framework operations.
- **Independent Development:** Built and maintained as an independent project.

## Modules

TànPhá uses a modular structure to keep individual capabilities separate.

### SQLi Dumper

- Database testing involving Oracle, PostgreSQL, and MySQL.
- Dedicated SQL injection assessment module.
- Continues to receive development and compatibility improvements.

### CMD Injection Scanner

- Command injection assessment module.
- Successfully tested in PortSwigger Web Security Academy labs.

### CMD Shell

- Experimental module.
- Tested in DVWA Low and Medium environments.
- DVWA High testing is still pending.

### Reverse Shell

- Experimental component.
- Payload generation functionality is present.
- Listener checking functionality is present.
- External tunneling is not currently integrated and requires separate infrastructure.

Module availability does not imply that every feature has reached production-ready stability.

## Architecture

TànPhá follows a staged execution workflow:

```text
START
  |
SCOPE_CHECK
  |
DISCOVERY
  |
SEQUENCE
  |
BASELINE
  |
FINGERPRINT
  |
MODULE_SELECTION
  |
ASSESSMENT
  |
VALIDATION
  |
CLASSIFICATION
  |
EXPLOIT
  |
REPORT
  |
END
```

The architecture separates discovery, assessment, validation, classification, and reporting into distinct stages.

## Testing and Evaluation

Development and testing have involved controlled environments, including:

- PortSwigger Web Security Academy
- DVWA
- OWASP Benchmark

### Current Testing Notes

| Component | Testing Status |
|---|---|
| SQLi Dumper | Oracle, PostgreSQL, MySQL tested |
| CMD Injection Scanner | PortSwigger labs tested |
| CMD Shell | DVWA Low and Medium tested |
| CMD Shell DVWA High | Pending |
| WAF Integration | Cloudflare and DataDome testing verified |
| OWASP Benchmark | Previous results are outdated and are not presented as V5.1 performance metrics |

Testing results are specific to the tested environments and should not be interpreted as guarantees of detection accuracy or compatibility across all applications.

## Installation

### Android / Termux

```bash
git clone https://github.com/exelumare/T-nPh--framework.git

cd T-nPh--framework

pkg install python clang make openssl libffi libxml2 libxslt pkg-config -y

pip install -r requirements.txt
```

### Linux

```bash
git clone https://github.com/exelumare/T-nPh--framework.git

cd T-nPh--framework

python -m pip install -r requirements.txt
```

## Usage

Start the interactive interface:

```bash
python main.py
```

Follow the available menu options to explore the framework.

## Platform Support

| Platform | Support |
|---|---|
| Android / Termux | Supported |
| Linux | Supported |
| Windows | Not currently documented as supported |

## Responsible Security Research

TànPhá is intended for security education, research, and authorized security assessment.

Users are responsible for complying with applicable laws, platform policies, and the permissions governing the systems they test.

Do not access, modify, or disrupt systems or data without appropriate authorization.

## Support

TànPhá is independently developed and made available without a paid feature requirement.

If you find the project useful and want to support its continued development, voluntary contributions are appreciated.

<p align="center">
  <a href="https://ko-fi.com/exelumare">
    <img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support TànPhá on Ko-fi"/>
  </a>
</p>

International support: **[Ko-fi](https://ko-fi.com/exelumare)**

## License

TànPhá currently does not have a confirmed software license.

Until a recognized license is added, the repository's public availability does not grant permission to reuse, modify, or redistribute its code.

## Development Status

TànPhá V5.1 is currently in **Beta**.

Development priorities include:

- Improving module reliability.
- Expanding compatibility.
- Refining validation and classification.
- Improving framework stability.
- Continuing controlled security testing.

---

<p align="center">
  Built with chaos, coffee, and pure Python.
</p>

<p align="center">
  <strong>Exelumare</strong>
</p>
