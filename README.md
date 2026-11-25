# Secure Email Authentication Gateway (SPF, DKIM, DMARC)

A self-contained, RFC-compliant email authentication gateway, raw header security analyzer, and interactive web dashboard built in pure Python (zero third-party dependencies required).

## Architecture

| Module | Responsibility | Standard |
|---|---|---|
| `email_auth_gateway/crypto_rsa.py` | Pure-Python RSA-2048 keygen, PKCS#1/PKCS#8 PEM, X.509 SPKI, RSASSA-PKCS1-v1_5 SHA-256 signing & verification | RFC 8017 |
| `email_auth_gateway/dns_resolver.py` | Authoritative local DNS zone store, BIND zone exporter, and optional live DNS-over-HTTPS (DoH) resolver | RFC 1035 |
| `email_auth_gateway/spf.py` | SPF TXT builder, syntax validator, and evaluator (`ip4`, `ip6`, `a`, `mx`, `include`, `redirect`, 10-lookup limit) | RFC 7208 |
| `email_auth_gateway/dkim.py` | DKIM RSA-2048 keygen/DNS publisher, `simple`/`relaxed` header & body canonicalization, email signer & verifier | RFC 6376 |
| `email_auth_gateway/dmarc.py` | DMARC record builder/parser, organizational domain matching, strict/relaxed alignment, `pct` sampling, rollout readiness | RFC 7489 |
| `email_auth_gateway/header_analyzer.py` | Raw email/header parser (`Authentication-Results`, `Received-SPF`, `Received` hops), spoofing detector, risk scorer | RFC 8601 |
| `email_auth_gateway/gateway.py` | Unified `EmailAuthGateway` orchestrator, outbound signer, inbound inspector, and RUA XML generator | RFC 7489 / 8601 |
| `email_auth_gateway/web_app.py` | Thread-safe HTTP server & JSON API serving the 3-tab web security console | — |
| `email_auth_gateway/cli.py` | Command-line interface (`init-domain`, `sign`, `verify`, `serve`, `demo`) | — |

## Quick Start

### 1. Run the End-to-End Controlled Demo
```powershell
python -m email_auth_gateway demo
```

### 2. Launch the Web-Based Header Analyzer & Gateway Console
```powershell
python -m email_auth_gateway serve --host 127.0.0.1 --port 8080
```
Open `http://127.0.0.1:8080` in your browser to:
- **Header Analyzer**: Paste raw headers or full `.eml` messages (or load built-in presets) to inspect parsed `Authentication-Results`, SPF/DKIM/DMARC verdicts, identifier alignment, `Received` hops, and phishing indicators.
- **Gateway Simulator**: Compose and DKIM-sign outgoing test emails, simulate body tampering or IP/From spoofing, and inspect stamped gateway headers.
- **DNS & Policy Manager**: Edit authorized SPF IPs, rotate RSA-2048 DKIM keys, transition DMARC from `p=none` (monitoring) to `p=quarantine` and `p=reject`, and export BIND zones / RUA XML reports.

### 3. CLI Workflow (Provision Domain -> Sign -> Verify)
```powershell
# 1) Configure SPF, generate RSA-2048 DKIM keys, and initialize DMARC in monitoring mode (p=none)
python -m email_auth_gateway init-domain --domain example-corp.org --ip4 203.0.113.10/32 198.51.100.0/24 --selector s2026 --dmarc-policy none --out-dir configs

# 2) Sign an outgoing .eml email with DKIM
python -m email_auth_gateway sign --input raw.eml --output signed.eml --domain example-corp.org --selector s2026 --key configs/keys/s2026.example-corp.org.private.pem

# 3) Verify an inbound email or raw header file
python -m email_auth_gateway verify --input samples/spoofed_phish.eml --client-ip 192.0.2.200
```

## Running Tests
```powershell
python -m unittest discover -s tests -v
```
