# mid-server-port-preflight
# MID Server & Discovery TCP Port Pre-Flight Notes

Stop burning 40-minute ServiceNow ITOM Discovery windows on silent firewall drops.

When a Discovery run fails with a generic timeout, you're left guessing whether a firewall dropped the SYN packet, DNS pointed to a stale IP, or the target service simply wasn't listening.

**Star this repo before your next change window** so you have the port cheat sheet and single-host snippet handy.

---

## Free 15-Line Single-Host Check (No `pip` Required)
Run this from your MID Server or jump host to separate a **firewall drop (`TIMEOUT`)** from a **closed listener (`REFUSED`)** in seconds:

```python
import socket, sys

host, port = sys.argv[1], int(sys.argv[2])
try:
    with socket.create_connection((host, port), timeout=3):
        print(f"OPEN     {host}:{port} -> Handshake succeeded")
except ConnectionRefusedError:
    print(f"REFUSED  {host}:{port} -> Host reachable, service down or explicit reject")
except socket.timeout:
    print(f"TIMEOUT  {host}:{port} -> Likely silent firewall drop / ACL / routing gap")
except socket.gaierror:
    print(f"DNS_ERR  {host}:{port} -> Hostname did not resolve")
except OSError as e:
    print(f"UNREACH  {host}:{port} -> {e}")
```

Usage: python3 check_port.py 10.0.10.11 5985

Docs & Synthetic Samples
Common Discovery Port Block Reasons

Sample HTML Pre-Flight Report

Sample Input CSV | Sample Output JSON

Need to Check 500+ Hosts at Once?
The full zero-dependency, credential-free bulk CLI toolkit (infra_preflight_audit.py) reads CSV/JSON inventories, classifies every host/port failure reason, and outputs JSON, CSV, and a static HTML report—no ServiceNow API calls, no MID Server changes, no pip install.

India (UPI / INR — ₹1,299): Get the Toolkit on Topmate

Scope & Caveat: Because this tool runs unauthenticated from the caller's network path without firewall-management access, it reports observed reachability and likely block reasons—not an authoritative security-policy proof. All samples in this repo are synthetic.
