# 🧭 Connecso Outbound Audit

[فارسی](README.fa.md) · **English**

A self-hosted web panel for checking proxy routes from subscription links or pasted configs, reviewing saved audits, and exporting working outbounds as JSON.

## Screenshots

| Route results | Audit history | New audit |
|---|---|---|
| [![Route results](docs/screenshots/routes.png)](docs/screenshots/routes.png) | [![Audit history](docs/screenshots/audit-history.png)](docs/screenshots/audit-history.png) | [![New audit](docs/screenshots/new-audit.png)](docs/screenshots/new-audit.png) |

## 📚 Contents
- [✨ Features](#-features)
- [🧪 How checks work](#-how-checks-work)
- [🧰 Requirements](#-requirements)
- [🚀 Install or resume](#-install-or-resume)
- [⚙️ Manage the panel](#-manage-the-panel)
- [🔐 Data and security](#-data-and-security)
- [🗑️ Uninstall](#-uninstall)

## ✨ Features
- Read an HTTPS subscription URL or paste plain-text/Base64 configs.
- Select which protocols to scan: VLESS, VMess, Trojan, Shadowsocks, and Hysteria2. Xray WireGuard and MASQUE outbounds can be supplied as Xray JSON. AmneziaWG is not a native Xray outbound and is not scanned as one.
- The initial scan measures HTTPS route RTT and direct TCP connection time from the audit host to each TCP endpoint. UDP endpoint connection timing is shown as unavailable rather than guessed.
- Expand any working route to check all 61 social, public/AI, gaming, and driver/support destinations through a separate interactive Xray process. Click a service to monitor it every five seconds; stop that monitor with the same button.
- Choose up to 20 Xray workers automatically from available server memory or set a manual ceiling. Concurrent route checks remain capped at 100 total, so adding workers does not increase the maximum probe load sent to endpoints.
- Filter by country and protocol, search, sort, identify duplicates, and copy/download country-grouped JSON.
- Reopen or rescan saved audits. A rescan fetches the saved subscription again from the beginning and lets you choose protocols such as Shadowsocks; update the subscription URL in the rescan options when needed. Give saved audits a custom name and tags or mark them as a favorite.
- Recheck a route or all routes in a country and optionally run a five-second multi-connection download check on the interactive worker.
- Use the Persian/English interface, light/dark themes, and password-protected administrator login.

This tool checks and exports configurations. It does not change another panel, its clients, routing rules, or an existing Xray service. Temporary Xray processes are launched only while checks are running.

Country data comes from [DB-IP Lite](https://db-ip.com), is refreshed monthly, and is stored under the panel data directory. It does not add Xray workers. The page footer includes the attribution required by the database license.

## 🧪 How checks work
The bulk scanner checks route RTT only. It runs temporary Xray workers with separate, non-overlapping sections of the subscription. The planner reserves 200 MiB, budgets at least 64 MiB per worker after calibration (128 MiB before calibration), and selects up to 20 workers from available memory and systemd task capacity. Users can choose automatic allocation or set a worker ceiling from 1 to 20; resource guards can lower the effective ceiling to keep the host stable. Across the worker pool, no more than 100 route checks run at once; each worker's concurrency is reduced as the worker count rises to keep endpoint load bounded. If a worker fails during startup, the scan records Xray's startup diagnostic and retries with a temporary lower worker limit without changing the saved user setting. Completed indexes are saved so retries continue only unfinished routes. The displayed RTT is the time for an HTTPS request to receive a response through that route; it is not ICMP ping. Direct endpoint timing is a TCP connection measurement from the audit host to the configuration endpoint and is not a user ping. Interactive service checks, individual five-second monitoring, route rechecks, and download tests use a separate temporary Xray process so they can run while a bulk scan continues. Service indicators measure HTTPS reachability only, not game-server latency or account login. Download tests run only when requested.

## 🧰 Requirements
- Ubuntu or Debian and root access.
- A DNS A record that resolves directly to the server's public IPv4 while Let's Encrypt issues the certificate.
- Port 80 available briefly for the HTTP-01 certificate challenge.
- The chosen HTTPS panel port allowed by the server firewall and provider.
- Xray. The installer reuses a local binary when available, otherwise it installs a separate copy and does not manage an existing Xray service.

## 🚀 Install or resume
Run as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/SocalledTaha/connecso-vless-audit/main/quick-install.sh)
```

The installer asks for the panel domain, HTTPS port, optional certificate email, and administrator password. If installation is interrupted, run the same command again to resume from its saved stage.

## ⚙️ Manage the panel
After installation, enter `ConnecsoTools` (any letter case) or `CTS`/`cts` to open maintenance. The menu can renew/reissue TLS, change the domain or HTTPS port, diagnose the panel and show recent logs, update from GitHub, restart the service, and change the administrator password.

The panel also has an **Update** button for installing the latest GitHub version. It runs in the background, keeps saved audits and credentials, restarts only this panel, and reloads the page when ready. Each audit can process up to 2,500 configurations; results are saved in batches, so you can close the browser and return to History later.

If an older installation shows `Update failed: Installer state is missing`, refresh its root-owned update helper once, then press **Update** again:

```bash
sudo curl -fsSL https://raw.githubusercontent.com/SocalledTaha/connecso-vless-audit/main/self-update.sh -o /usr/local/lib/connecso-tools/self-update.sh
sudo chmod 0755 /usr/local/lib/connecso-tools/self-update.sh
```

The refreshed helper also supports legacy installer state locations and can recover the source checkout and Node.js runtime from their standard install paths.

## 🔐 Data and security
- Subscription URLs must use HTTPS and resolve to public addresses; local/private destinations are rejected.
- Saved audits, labels, favorite flags, tags, and installer state are kept under `/var/lib/vless-audit/`. Audit records also contain the submitted subscription URL when one was used; protect server access and backups accordingly.
- The service runs as an unprivileged account with systemd filesystem restrictions.
- The optional download check runs for five seconds using four parallel streams.
- Successful routes show HTTP RTT through the tunnel and a separate TCP connection time from the audit server to the endpoint IP. Direct timing may be unavailable for UDP routes or endpoints that block TCP.
- Logs are managed by systemd-journald; the maintenance menu shows the latest 40 log entries.

## 🗑️ Uninstall
The repository is cloned to `/opt/vless-audit/project-source`. Run the uninstaller by its full path (this works from any current directory):

```bash
sudo bash /opt/vless-audit/project-source/uninstall.sh
```

This stops and disables only the `vless-audit` service, removes this application's files and settings, its maintenance command, and its certificate-renewal hooks. By default, saved audits, installer state, and the service account/group remain under `/var/lib/vless-audit/`. To delete that data and remove the service account/group too, run:

```bash
sudo bash /opt/vless-audit/project-source/uninstall.sh --purge-data
```

The uninstaller does not uninstall system packages or Xray, and leaves other panels, web servers, and the original Let's Encrypt certificates untouched. Because the project directory is removed during uninstall, download/clone the repository again before running the purge command later.
