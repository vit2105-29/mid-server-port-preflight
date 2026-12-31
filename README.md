# MID Server & Discovery TCP Port Pre-Flight Check

Stop burning 40-minute ServiceNow ITOM Discovery windows on silent firewall drops. When Discovery fails with a generic timeout, this repo helps you separate a **firewall drop (`TIMEOUT`)** from a **closed listener (`REFUSED`)** before raising tickets.

> **Free vs. Paid (At a Glance):**
> * **Free (in this repo):** `check_port.py` checks **one host and one TCP port**, printing a single result line.
> * **Paid (₹599 on Topmate):** The full bulk CLI toolkit (`infra_preflight_audit.py`) scans CSV/JSON inventories of hundreds of hosts and generates **HTML, CSV, and JSON reports**.

---

## Quick Start: Free Single-Host Check

* **Requirement:** Python 3 must be installed on the machine running the check (no `pip install` or credentials needed).
* **Protocol scope:** Checks **TCP only**. UDP-based Discovery protocols (such as **SNMP** on UDP 161) are not covered by this script.

Run the included script from your MID Server or jump host:

```bash
python3 check_port.py 10.0.10.11 5985
```
![Sample HTML Pre-Flight Report](docs/sample-report.png)

**Windows MID Server Without Python? (PowerShell Option)**
Many Windows MID Servers don't have Python installed. You can run the same single-port TCP check directly in PowerShell:
```bash
Test-NetConnection 10.0.10.11 -Port 5985
```
**What the Output Means**
>**OPEN** — TCP handshake succeeded. If Discovery still fails, check credentials/permissions.

>**REFUSED** — Target host is reachable, but the service isn't listening on that port (or explicitly rejected it).

>**TIMEOUT** — No reply before timeout; likely a silent firewall drop, ACL, or routing gap.

>**DNS_ERR** — Hostname could not be resolved (applies when passing a hostname instead of an IP).

**Paid Bulk Version — Check 500+ Hosts & Export Reports (₹599)**
If you need to check an entire subnet or inventory list at once, the paid zero-dependency CLI toolkit (infra_preflight_audit.py) reads CSV/JSON host lists, classifies every IP:port failure, and generates static HTML, CSV, and JSON reports—with no ServiceNow API calls, no MID Server changes, and no pip install.

Price: ₹599 (one-time)

Buy on Topmate: Get the Bulk Toolkit (₹599)

Outside India / International buyers: If UPI isn't available in your region, Topmate supports international cards depending on your country—or drop a note via the Topmate page for an alternative payment link.

**Scope & Cavea**t: Because these checks run unauthenticated from the caller's network path without firewall-management access, they report observed TCP reachability and likely block reasons—not an authoritative security-policy proof. All samples in this repo are synthetic.
