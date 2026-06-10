# Candle — Certificate Expiry Watcher

Watches things burn down. Expired certificates are the most common
self-inflicted PKI outage, and a lab running ADCS, smart-card logon, and TLS
everywhere has a lot of wicks lit. Candle checks every cert you list and
warns at 30 days (WARN) and 7 days (CRIT) before expiry.

**RMF hooks:** SC-12 / SC-17 (cryptographic key & PKI certificate management),
plus the operational discipline side of CA-7.

## Usage
```bash
cp candle-targets.example.txt candle-targets.txt   # edit targets
python3 candle.py                  # exit 0 ok / 1 warns / 2 crit-expired
python3 candle.py --warn 45 --crit 14
```
Cron daily; alert on nonzero exit. Targets are PEM files (`pem:/path`) or
live endpoints (`tls:host:443`). Needs only the openssl binary — no pip deps.

## Lab targets worth listing once built
- The Root CA and issuing CA certs (long-lived — but the ones you least want to miss)
- The DC's KDC/Kerberos Authentication cert (smart-card logon dies with it)
- The smart-card user cert on the PIV token (export the public half)
- GitLab / Wazuh / Proxmox web TLS certs

## Honest scope
Candle reads expiry only — it doesn't validate chains or revocation
(`certutil -verify -urlfetch` and FireWatch territory). The included test
certs are generated locally and really do expire; regenerate with openssl if stale.
