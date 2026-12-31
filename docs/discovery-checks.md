# ServiceNow Discovery & MID Server Port Pre-Flight Checks

When troubleshooting `MID Server Discovery timeout`, `WinRM 5985 blocked`, or `TCP connection refused vs timeout`, separate the symptom before escalating to Network/Security teams.

## Quick Classification Guide

| Symptom / Socket Result | Likely Cause | Next Team / Action |
| :--- | :--- | :--- |
| `OPEN` | TCP 3-way handshake succeeded on this network path | Check credentials, WinRM/SSH permissions, or Discovery pattern logs |
| `REFUSED` (`ECONNREFUSED`) | Host replied with RST — nothing is listening (rarely an explicit firewall reject) | Target server owner: verify daemon/service status and bind interface |
| `TIMEOUT` (`ETIMEDOUT`) | No reply before timeout — typically a silent firewall drop, ACL, or routing gap | Network/Firewall team: verify rule from **MID Server IP** to target subnet |
| `DNS_ERR` (`gaierror`) | Hostname failed to resolve from the caller | DNS / IPAM team: fix forward record or pass static IP |

## Frequently Checked Ports (TCP)
* **443** — HTTPS / MID Server to ServiceNow instance & REST APIs
* **5985 / 5986** — WinRM (HTTP / HTTPS) for Windows Discovery
* **22** — SSH for Linux / Unix / Network devices
* **135** — WMI / RPC Endpoint Mapper (Windows legacy)
* **1433 / 1521 / 3306 / 5432** — SQL Server, Oracle, MySQL, PostgreSQL listeners
