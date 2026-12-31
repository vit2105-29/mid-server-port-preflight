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


### Windows MID Server Without Python? (PowerShell Option)

Many Windows MID Servers don't have Python installed. You can run the same single-port TCP check directly in PowerShell:

```powershell
Test-NetConnection 10.0.10.11 -Port 5985
```
**What the Output Means**
>**OPEN** — TCP handshake succeeded. If Discovery still fails, check credentials/permissions.

>**REFUSED** — The connection was actively refused by the target or an intervening network device. This may indicate that no service is listening on the specified port or that the connection was explicitly rejected.

>**TIMEOUT** — The connection was not established within the configured timeout. Possible causes include packet filtering, routing issues, an unresponsive endpoint, or other network conditions.

>**DNS_ERR** — Hostname could not be resolved (applies when passing a hostname instead of an IP).


**Scope & Caveats:** These checks perform unauthenticated TCP connection attempts from the caller's network location. They report observed connectivity outcomes but cannot conclusively identify firewall rules, security policies, or the root cause of a connection failure. All sample data in this repository is synthetic.

License
Released under the MIT License.


