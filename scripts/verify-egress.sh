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
