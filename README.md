# MID Server & Discovery TCP Port Pre-Flight Check

A lightweight utility for performing preliminary TCP connectivity checks from a ServiceNow MID Server or jump host before troubleshooting Discovery failures. It helps distinguish successful connections, actively refused connections, and connection timeouts, providing useful diagnostic information before further investigation.
 

**100% Free & Open Source (MIT License):** Everything in this repo—including the script, port guide, and sample files—is completely free to use and modify.

---

## Quick Start: Single-Host Check

* **Requirement:** Python 3 must be installed on the machine running the check (no `pip install` or credentials needed).
* **Protocol scope:** Checks **TCP only**. UDP-based Discovery protocols (such as **SNMP** on UDP 161) are not covered by this script.

Run the included script from your MID Server or jump host:

```bash
python3 check_port.py 10.0.10.11 5985
```
![Sample HTML Pre-Flight Report](/sample-report.png)

**Windows MID Server Without Python? (PowerShell Option)**
Many Windows MID Servers don't have Python installed. You can run the same single-port TCP check directly in PowerShell:
```bash
###Powershell
Test-NetConnection 10.0.10.11 -Port 5985
```
**What the Output Means**
>**OPEN** — TCP handshake succeeded. If Discovery still fails, check credentials/permissions.

>**REFUSED** — Target host is reachable, but the service isn't listening on that port (or explicitly rejected it).

>**TIMEOUT** — No reply before timeout; the connection was not established within the configured timeout; possible causes include packet filtering, routing issues, or an unresponsive endpoint.

>**DNS_ERR** — Hostname could not be resolved (applies when passing a hostname instead of an IP).


**Scope & Caveat**: Because these checks run unauthenticated from the caller's network path without firewall-management access, they report observed TCP reachability and likely block reasons—not an authoritative security-policy proof. All samples in this repo are synthetic.

License
Released under the MIT License.


