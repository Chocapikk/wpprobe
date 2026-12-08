<p align="center">
  <img src="./images/logo.jpg" width="400" alt="WPProbe" />
</p>

<p align="center"><b>"Because why scan blind when WordPress exposes itself?"</b></p>

---

<p align="center">
  <img src="./images/wpprobe.png" width="700" alt="WPProbe" />
</p>

[![Go CI](https://github.com/Chocapikk/wpprobe/actions/workflows/go.yml/badge.svg?branch=main)](https://github.com/Chocapikk/wpprobe/actions/workflows/go.yml)
[![Latest Release](https://img.shields.io/github/v/release/Chocapikk/wpprobe)](https://github.com/Chocapikk/wpprobe/releases/latest)
[![Kali Linux](https://img.shields.io/badge/Kali%20Linux-included-557C94?logo=kalilinux)](https://pkg.kali.org/pkg/wpprobe)
[![BlackArch](https://img.shields.io/badge/BlackArch-included-black?logo=archlinux&logoColor=white)](https://blackarch.org/webapp.html)
[![Arch Linux](https://img.shields.io/aur/version/wpprobe-bin?logo=archlinux&logoColor=white&label=AUR)](https://aur.archlinux.org/packages/wpprobe-bin)
[![Exegol](https://img.shields.io/badge/Exegol-included-ED1C24)](https://github.com/ThePorgs/Exegol)
[![NixOS](https://img.shields.io/badge/NixOS-included-5277C3?logo=nixos&logoColor=white)](https://search.nixos.org/packages?query=wpprobe)
[![Secator](https://img.shields.io/badge/Secator-supported-4B8BBE)](https://github.com/freelabz/secator)

# WPProbe

A fast WordPress plugin and theme scanner that detects installed plugins via REST API enumeration and themes from HTML discovery, then maps them to known vulnerabilities. Over 5000 plugins detectable without brute-force, thousands more with it.

## Important: Wordfence API Change

Since March 9, 2026, Wordfence deprecated their v2 API. All WPProbe versions prior to v0.10.16 have broken `update-db` functionality. You need to update WPProbe.

By default, `wpprobe update-db` fetches a pre-built database from this repo (updated every 2h via CI), so no API key is needed. If you want to fetch directly from Wordfence yourself, you can optionally set up a free API key:

1. Create an account at [wordfence.com](https://www.wordfence.com)
2. Go to [Account > Integrations](https://www.wordfence.com/account/integrations) and generate an API key
3. Set it via environment variable or `--api-key` flag

## Quick Start

```sh
go install github.com/Chocapikk/wpprobe@latest
wpprobe update-db
wpprobe scan -u https://example.com
```

## Scanning Modes

| Mode | Method | Stealth | Coverage |
|------|--------|---------|----------|
| `stealthy` (default) | REST API endpoint matching + HTML theme discovery | High | 5000+ plugins + themes |
| `bruteforce` | Direct directory checks | Low | 10k+ plugins |
| `hybrid` | REST/HTML candidates plus plugin list, verified by file checks | Medium | Maximum |

```sh
wpprobe scan -u https://example.com --mode stealthy
wpprobe scan -u https://example.com --mode bruteforce
wpprobe scan -u https://example.com --mode hybrid
```

## Installation

```sh
# Kali Linux (included in kali-rolling)
sudo apt install wpprobe

# Arch Linux (AUR, with a helper such as yay or paru)
yay -S wpprobe-bin

# Go (requires 1.22+)
go install github.com/Chocapikk/wpprobe@latest

# Nix
nix-shell -p wpprobe

# Docker
docker run -it --rm wpprobe scan -u https://example.com

# From source
git clone https://github.com/Chocapikk/wpprobe && cd wpprobe && go build -o wpprobe
```

<details>
<summary>Docker with file mounting</summary>

```sh
# Mount current directory for input/output files
docker run -it --rm -v $(pwd):/data wpprobe scan -f /data/targets.txt -o /data/results.csv

# Persist vulnerability databases
docker run -it --rm \
  -v $(pwd):/data \
  -v wpprobe-config:/config \
  wpprobe scan -f /data/targets.txt -o /data/results.json

# Update databases
docker run -it --rm \
  -v wpprobe-config:/config \
  -e WORDFENCE_API_KEY=your_key \
  -e WPSCAN_API_TOKEN=your_token \
  wpprobe update-db
```

</details>

## Usage

### Scanning

```sh
# Single target
wpprobe scan -u https://example.com

# Multiple targets with threading
wpprobe scan -f targets.txt -t 20

# Custom options
wpprobe scan -u https://example.com \
  --header "User-Agent: CustomAgent" \
  --proxy http://proxy:8080 \
  --rate-limit 10 \
  --no-check-version

# Output formats
wpprobe scan -u https://example.com -o results.csv
wpprobe scan -u https://example.com -o results.json
```

### Vulnerability Database

```sh
# Update databases (Wordfence requires free API key, WPScan requires Enterprise API token)
wpprobe update-db --api-key your_wordfence_key
# Or use env var
export WORDFENCE_API_KEY=your_key_here
wpprobe update-db

# Search vulnerabilities
wpprobe search --cve CVE-2024-1234
wpprobe search --plugin woocommerce
wpprobe search --severity critical
wpprobe search --auth Unauth
wpprobe search --title "SQL Injection" --details

# Database statistics
wpprobe list
```

Set `WORDFENCE_API_KEY` for Wordfence database updates (free). Set `WPSCAN_API_TOKEN` for WPScan database updates (Enterprise plan only).

### Self-Update

```sh
wpprobe update
```

Only binaries installed from a release update themselves. A build from source is
usually ahead of the last release, so replacing it would be a downgrade: rebuild
it from the repository instead, or pass `--force` to install the release binary
anyway.

On startup WPProbe checks the newest published release to label the banner. The
answer is cached for 24 hours, and the check can be turned off entirely:

```sh
export WPPROBE_NO_UPDATE_CHECK=1
```

## How It Works

**Stealthy mode** queries exposed REST API routes (`?rest_route=/`) and matches discovered endpoints against a precompiled database of known plugin signatures. It also discovers active themes by parsing `wp-content/themes/` references from the page HTML and fetches their version from `style.css`. This generates minimal requests and avoids detection by WAFs.

**Brute-force mode** checks plugin directories directly via GET requests. A 403 response confirms the plugin exists (directory listing forbidden). A 200 response is validated by checking for `readme.txt` in the directory listing to avoid false positives from WordPress instances that return 200 for all paths.

**Hybrid mode** collects candidates from REST routes and HTML, adds the configured plugin list, then verifies every candidate with a direct plugin file check. REST routes alone can be shared by several plugins and do not confirm an installation. Themes are always discovered via HTML regardless of mode.

Detected plugins and themes are correlated with known CVEs from Wordfence and WPScan databases, with version range matching to identify vulnerable installations.

<details>
<summary>Output format examples</summary>

**CSV:**
```csv
URL,Plugin,Version,Severity,AuthType,CVEs,CVE Links,CVSS Score,CVSS Vector,Title
http://example.com,give,2.20.1,critical,Unauth,CVE-2025-22777,https://www.cve.org/CVERecord?id=CVE-2025-22777,9.8,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,GiveWP <= 3.19.3 - Unauthenticated PHP Object Injection
```

The JSON output is always an array, with one object per scanned target, so a single file remains valid whether you scan one URL or many with `-f`.

**JSON:**
```json
[
  {
    "url": "http://example.com",
    "plugins": {
      "give": [
        {
          "version": "2.20.1",
          "severities": [
            {
              "critical": [
                {
                  "auth_type": "Unauth",
                  "vulnerabilities": [
                    {
                      "cve": "CVE-2025-22777",
                      "cve_link": "https://www.cve.org/CVERecord?id=CVE-2025-22777",
                      "title": "GiveWP <= 3.19.3 - Unauthenticated PHP Object Injection",
                      "cvss_score": 9.8,
                      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                    }
                  ]
                }
              ]
            }
          ]
        }
      ],
      "wordpress-seo": [
        {
          "version": "27.1.1"
        }
      ]
    }
  }
]
```

</details>

## Limitations

- **Stealthy**: REST route matches are candidates and can include false positives when plugins share routes. Some plugins don't expose REST API endpoints. Disabled or hidden plugins may not be detected. Theme detection relies on HTML references, so themes loaded dynamically or via child themes may be missed.
- **Brute-force**: Generates many requests, may trigger WAFs or rate limits. Limited by wordlist coverage. Does not brute-force themes.
- **Hybrid**: Slower than pure stealthy due to the brute-force phase.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `WORDFENCE_API_KEY` | Wordfence API key for database updates (free, [get one here](https://www.wordfence.com/account/integrations)) |
| `WPSCAN_API_TOKEN` | WPScan Enterprise API token for database updates |
| `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` | Proxy configuration |
| `NO_PROXY` | Proxy bypass rules |

## Contributing

Contributions are welcome. Please open an issue or submit a pull request.

## License

MIT License - see LICENSE file for details.

## Third Party Data

Vulnerability data comes from Wordfence Intelligence, provided by Defiant, Inc. Copyright (c) Defiant, Inc. All rights reserved. The pre-built database published in the `db` release of this repository is a processed copy of that data, redistributed under the license granted in the [Wordfence Intelligence Terms and Conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/). Any copy you make must reproduce Defiant, Inc.'s copyright designation and that license, both of which are in [NOTICE](NOTICE) and are written next to the database on disk when you run `update-db`.

WPProbe is not affiliated with, endorsed by, or sponsored by Defiant, Inc.

## Credits

Developed by [@Chocapikk](https://github.com/Chocapikk).

## Stats

<a href="https://star-history.com/#Chocapikk/wpprobe&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Chocapikk/wpprobe&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=Chocapikk/wpprobe&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=Chocapikk/wpprobe&type=Date" />
  </picture>
</a>
