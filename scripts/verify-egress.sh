#!/usr/bin/env bash
# Verifies the sensor containers cannot reach the outside (uses only the Python stdlib)
set -u
for svc in sensor winsensor; do echo "== $svc"; docker compose exec -T $svc python -B -c '
import socket
for host, port in [("1.1.1.1", 443), ("8.8.8.8", 53)]:
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect((host, port)); print(f"FAIL: connected to {host}:{port}"); 
    except OSError as e:
        print(f"OK: {host}:{port} unreachable ({e.__class__.__name__})")
    finally:
        s.close()
try:
    socket.getaddrinfo("example.com", 80); print("FAIL: DNS resolution works")
except OSError:
    print("OK: DNS resolution blocked")
'
done
# enricher: only HTTPS to public addresses and DNS to ENRICH_DNS are allowed
echo "== enricher"; docker compose exec -T enricher python -B -c '
import os, socket
dns = [s.strip() for s in os.environ.get("ENRICH_DNS", "1.1.1.1,9.9.9.9").split(",") if s.strip()]
other_dns = next(x for x in ("8.8.8.8", "8.8.4.4", "208.67.222.222") if x not in dns)
def tcp(host, port):
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect((host, port)); return True
    except OSError:
        return False
    finally:
        s.close()
for host, port in [("1.1.1.1", 80), (other_dns, 53), ("192.168.1.1", 443), ("10.0.0.1", 443), ("1.1.1.1", 22)]:
    print(("FAIL: connected to" if tcp(host, port) else "OK: blocked"), f"{host}:{port}")
print(("OK: allowed" if tcp("1.1.1.1", 443) else "WARN: no outbound HTTPS (lookups will fail)"), "1.1.1.1:443")
try:
    socket.getaddrinfo("example.com", 443); print("FAIL: system DNS resolution works")
except OSError:
    print("OK: system DNS resolution blocked (lookups use ENRICH_DNS only)")
from hpadmin.dnsclient import Resolver, A
try:
    print("OK: ENRICH_DNS answers:", Resolver().query("rdap.arin.net", A)[:1])
except Exception as e:
    print("WARN: ENRICH_DNS lookup failed:", e)
'
