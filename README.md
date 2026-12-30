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
