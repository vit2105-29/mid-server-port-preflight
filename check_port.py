#!/usr/bin/env python3
"""
check_port.py - Zero-dependency single-host TCP port reachability check.
Checks TCP only (UDP protocols like SNMP are not covered).
Usage: python3 check_port.py <host_or_ip> <port>
"""
import socket
import sys


def main() -> None:
    if len(sys.argv) != 3:
        print("Usage: python3 check_port.py <host_or_ip> <port>")
        sys.exit(1)

    host = sys.argv[1]
    try:
        port = int(sys.argv[2])
    except ValueError:
        print(f"ERROR    Invalid port: {sys.argv[2]}")
        sys.exit(1)

    try:
        with socket.create_connection((host, port), timeout=3):
            print(f"OPEN     {host}:{port} -> TCP handshake succeeded")
    except ConnectionRefusedError:
        print(f"REFUSED  {host}:{port} -> Host reachable, service down or explicit reject")
    except socket.timeout:
        print(f"TIMEOUT  {host}:{port} -> Likely silent firewall drop / ACL / routing gap")
    except socket.gaierror:
        print(f"DNS_ERR  {host}:{port} -> Hostname did not resolve")
    except OSError as exc:
        print(f"UNREACH  {host}:{port} -> {exc}")


if __name__ == "__main__":
    main()
