# Zack-Vulscan v2

Language: **English** | [中文](README.zh-CN.md)

**A fingerprint-driven web vulnerability scanner for authorized security testing.**

Zack-Vulscan probes targets, identifies their technology stack, selects the relevant [Nuclei](https://github.com/projectdiscovery/nuclei) templates, and generates vulnerability and asset reports. Instead of running every template against every host, it builds a target-specific template set — fewer requests, faster scans, and less noise.

[![Go](https://img.shields.io/badge/Go-1.25.9%2B-00ADD8?logo=go&logoColor=white)](#build-from-source) [![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE) [![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey.svg)](#requirements-and-downloads) [![Nuclei](https://img.shields.io/badge/Nuclei-3.11.1-orange.svg)](https://github.com/projectdiscovery/nuclei)

## At a glance

| Area | Details |
|------|---------|
| Scan model | Liveness and fingerprinting → template matching → Nuclei → reports |
| Fingerprints | About 15,500 fingerprints / 20,900 rules covering body, headers, title, server, favicon hash, TLS certificate, and status |
| Templates | About 11,500 runnable HTTP, SSL, and JavaScript templates; Nuclei 3.11.1 bundled |
| Targets | URL, domain, IP, host:port, and optional paths; HTTP and HTTPS are probed |
| OOB | Interactsh enabled by default; `-ni` disables it |
| Reports | HTML vulnerability report, XLSX asset report, and `log.txt` |
| Runtime | Static executable; no external runtime dependencies |
| UI language | English CLI, logs, and reports |

## Key capabilities

- **Fingerprint-first selection** — every asset gets only templates relevant to its detected technology stack.
- **OOB and resilient execution** — Interactsh for blind issues; one Nuclei process per asset with partial results retained.
- **Practical reports** — self-contained HTML with raw traffic, XLSX asset inventory, and timestamped logs.
- **Works where needed** — self-signed HTTPS and HTTP/SOCKS5 proxies are supported.

## Requirements and downloads

Prebuilt archives are published on the GitHub Releases page:

| Platform | Architecture | Archive |
|----------|--------------|---------|
| Linux | amd64 | `zack-vulscan-v2-linux-amd64.zip` |
| Windows | amd64 | `zack-vulscan-v2-windows-amd64.zip` |
| macOS | Apple Silicon (arm64) | `zack-vulscan-v2-macos-arm64.zip` |

No runtime dependencies are required. Building from source requires Go 1.25.9 or newer.

Each archive contains only the runtime files needed to scan. License texts and third-party notices are kept in this repository.

## Quick start

The package layout is the same on every platform:

```text
zack-vulscan-v2-linux-amd64/
├── zack-vulscan
├── config/
├── nuclei-templates/
└── bin/
    └── nuclei_3.11.1_linux_amd64
```

Run the scanner from the extracted directory. Configuration files are resolved relative to the current working directory; Nuclei and the template set are resolved relative to the executable.

### Linux

```bash
unzip zack-vulscan-v2-linux-amd64.zip
cd zack-vulscan-v2-linux-amd64
chmod +x zack-vulscan bin/nuclei_3.11.1_linux_amd64
./zack-vulscan -u http://example.com
```

### Windows

```powershell
Expand-Archive .\zack-vulscan-v2-windows-amd64.zip -DestinationPath .
cd .\zack-vulscan-v2-windows-amd64
.\zack-vulscan.exe -u http://example.com
```

### macOS

```bash
unzip zack-vulscan-v2-macos-arm64.zip
cd zack-vulscan-v2-macos-arm64
./zack-vulscan -u http://example.com
```

The macOS binaries are unsigned. If Gatekeeper blocks them, allow them in **System Settings → Privacy & Security**, or run `xattr -dr com.apple.quarantine .` after verifying the archive checksum.

## Usage

```text
zack-vulscan [options]
```

| Option | Description | Default |
|--------|-------------|---------|
| `-u <target>` | Scan a single URL, IP address, or domain | — |
| `-f <file>` | Read targets from a file, one per line (`#` comments and blank lines are ignored) | — |
| `-t <int>` | Concurrency for liveness probing and fingerprinting (Phase 3 uses a fixed 5 assets) | `20` |
| `-timeout <int>` | Timeout in seconds for HTTP probes and Nuclei requests | `5` |
| `-o <dir>` | Output directory for reports and logs | `./output` |
| `-proxy <url>` | Proxy for all scan stages; supports HTTP and SOCKS5 | — |
| `-rate <int>` | Nuclei request rate limit in requests per second; `0` means unlimited | `100` |
| `-severity <list>` | Comma-separated severity filter: `critical,high,medium,low,info` | all |
| `-ni` | Disable out-of-band (Interactsh) detection | enabled |
| `-h`, `-help` | Show help and exit | — |

### Examples

```bash
# Single target
./zack-vulscan -u https://example.com

# Batch scan with higher concurrency and a custom output directory
./zack-vulscan -f targets.txt -t 50 -o ./results

# Report only critical and high severity findings
./zack-vulscan -f targets.txt -severity critical,high

# Disable OOB detection for isolated environments
./zack-vulscan -u https://example.com -ni
```

### Accepted target formats

```text
example.com
example.com:8443
https://example.com/app/
203.0.113.10
203.0.113.10:8080
```

A scheme is optional. When it is omitted, both HTTP and HTTPS are probed, and live results are deduplicated by their normalized URL.

![image-20261213160150887](./assets/image-20261213160150887.png)

## How it works

1. **Probe and fingerprint** — probe HTTP and HTTPS, collect favicon/TLS/title/header data, and evaluate precompiled fingerprint rules.
2. **Select templates** — score fingerprint/template metadata by field weight, IDF, and product anchors; apply severity filters and caps; use fallback lists when nothing matches.
3. **Run Nuclei** — one process per asset, five assets concurrently; merge duplicate template/asset findings.
4. **Generate reports** — write the HTML report, XLSX asset report, and `log.txt`.

## Output

```text
output/
├── Zack-Vulscan-<timestamp>-Vulnerability-Report.html
├── Zack-Vulscan-<timestamp>-Asset-Report.xlsx
└── log.txt
```

The HTML report is self-contained and includes raw request/response data for each finding. The XLSX report lists live assets, detected fingerprints, and TLS details. `log.txt` records scan diagnostics.

![image-20261213161027430](./assets/image-20261213161027430.png)

## Configuration

| Path | Purpose |
|------|---------|
| `config/finger.yaml` | Fingerprint database (name → rule list) |
| `config/blackfinger.txt` | Broad keywords suppressed during template matching |
| `config/generic-pocs.txt` | Fallback template IDs for assets with no fingerprint match |
| `config/generic-ssl-pocs.txt` | Additional fallback IDs for `https://` assets |
| `nuclei-templates/` | Pruned Nuclei template set (`http/`, `ssl/`, `javascript/`, `helpers/`) |
| `bin/nuclei_*` | Bundled Nuclei executable |

`config/` is loaded from the current working directory. `nuclei-templates/` and `bin/` are resolved from the executable directory. Keep the package layout intact and run the scanner from the extracted folder.

## Build from source

Requirements: Go 1.25.9 or newer.

The repository stores the Nuclei binaries as per-platform ZIP archives in `bin/`. Extract the archive that matches your platform before running from a source checkout:

```bash
unzip bin/nuclei_3.11.1_linux_amd64.zip -d bin/
# macOS:  unzip bin/nuclei_3.11.1_macOS_arm64.zip -d bin/
# Windows: Expand-Archive .\bin\nuclei_3.11.1_windows_amd64.zip -DestinationPath .\bin
```

```bash
go build -trimpath -ldflags="-s -w" -o zack-vulscan .
./zack-vulscan -h
```

For release builds, set `CGO_ENABLED=0` and the target `GOOS`/`GOARCH`. The built executable must sit next to `bin/` and `nuclei-templates/`; run it from the project directory so that `config/` is found.

## License

Copyright (C) 2026 ZackSecurity.

Zack-Vulscan is free software licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full text.

Third-party components retain their own licenses: ProjectDiscovery Nuclei and nuclei-templates (MIT), the Go standard library (BSD-3-Clause), and excelize and its Go dependencies (BSD-3-Clause, Apache-2.0, MIT). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [THIRD_PARTY_LICENSES/](THIRD_PARTY_LICENSES/) for details.

Release archives contain runtime files only; license and notice files are provided in this repository.

## Disclaimer

Use Zack-Vulscan only against systems you own or have explicit written permission to test. Unauthorized scanning can violate laws and contracts. Some templates are intrusive and may trigger outbound callbacks; disable OOB detection with `-ni` where external interaction is not permitted. You are responsible for how you use this tool.
