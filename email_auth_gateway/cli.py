"""Command-line interface for the Secure Email Authentication Gateway."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .crypto_rsa import RSAPrivateKey
from .dkim import generate_dkim_keys, sign_email
from .dmarc import build_dmarc_record
from .dns_resolver import DNSZoneStore, HybridDNSResolver
from .gateway import create_demo_gateway
from .header_analyzer import analyze_raw_email
from .spf import build_spf_record
from .web_app import run_web_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="email-auth-gateway",
        description="Secure Email Authentication Gateway CLI (SPF, DKIM, DMARC)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init-domain
    p_init = sub.add_parser("init-domain", help="Generate DKIM keys and SPF/DMARC DNS zone records")
    p_init.add_argument("--domain", required=True, help="Target domain (e.g. example-corp.org)")
    p_init.add_argument("--ip4", nargs="+", default=["203.0.113.10/32"], help="Authorized IPv4 CIDRs")
    p_init.add_argument("--include", nargs="*", default=[], help="SPF include domains")
    p_init.add_argument("--selector", default="s2026", help="DKIM selector")
    p_init.add_argument("--dmarc-policy", choices=["none", "quarantine", "reject"], default="none")
    p_init.add_argument("--out-dir", default="configs", help="Output directory for keys and zone files")

    # sign
    p_sign = sub.add_parser("sign", help="DKIM-sign an outgoing .eml email file")
    p_sign.add_argument("--input", required=True, help="Path to raw .eml file")
    p_sign.add_argument("--output", required=True, help="Path to write signed .eml file")
    p_sign.add_argument("--domain", required=True, help="Signing domain (d=)")
    p_sign.add_argument("--selector", default="s2026", help="DKIM selector (s=)")
    p_sign.add_argument("--key", required=True, help="Path to RSA private key PEM")

    # verify
    p_ver = sub.add_parser("verify", help="Parse and verify SPF, DKIM, and DMARC on a raw email or header file")
    p_ver.add_argument("--input", required=True, help="Path to raw .eml or header file (use '-' for stdin)")
    p_ver.add_argument("--zone", help="Path to JSON DNS zone file (uses built-in demo zone if omitted)")
    p_ver.add_argument("--client-ip", help="SMTP client IP address")
    p_ver.add_argument("--mail-from", help="SMTP envelope MAIL FROM address")
    p_ver.add_argument("--live-dns", action="store_true", help="Enable live DoH DNS fallback")
    p_ver.add_argument("--json", action="store_true", help="Output full JSON report")

    # serve
    p_srv = sub.add_parser("serve", help="Launch the web-based header analyzer and gateway dashboard")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)

    # demo
    sub.add_parser("demo", help="Run an end-to-end demonstration of SPF, DKIM, and DMARC monitoring->reject")

    args = parser.parse_args(argv)

    if args.command == "init-domain":
        return _cmd_init_domain(args)
    if args.command == "sign":
        return _cmd_sign(args)
    if args.command == "verify":
        return _cmd_verify(args)
    if args.command == "serve":
        run_web_server(host=args.host, port=args.port)
        return 0
    if args.command == "demo":
        return _cmd_demo()
    return 1


def _cmd_init_domain(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    keys_dir = out_dir / "keys"

    zone = DNSZoneStore()
    spf = build_spf_record(ip4=args.ip4, includes=args.include, allow_mx=True, all_qualifier="-")
    zone.set_txt(args.domain, spf)
    zone.set_mx(args.domain, [(10, f"mail.{args.domain}")])
    zone.set_a(f"mail.{args.domain}", [args.ip4[0].split("/")[0]])

    _, dkim_rec = generate_dkim_keys(
        domain=args.domain, selector=args.selector, bits=2048, output_dir=keys_dir
    )
    zone.set_txt(dkim_rec.dns_name, dkim_rec.dns_txt_value)

    dmarc = build_dmarc_record(
        policy=args.dmarc_policy,
        adkim="r",
        aspf="r",
        rua=[f"dmarc-reports@{args.domain}"],
        ruf=[f"dmarc-forensics@{args.domain}"],
    )
    zone.set_txt(f"_dmarc.{args.domain}", dmarc)

    zone_json = out_dir / f"{args.domain}.zone.json"
    zone_bind = out_dir / f"{args.domain}.zone"
    zone.save_json(zone_json)
    zone_bind.write_text(zone.export_bind_zone(args.domain), encoding="utf-8")

    print(f"Configured domain: {args.domain}")
    print(f"  SPF   TXT ({args.domain}): {spf}")
    print(f"  DKIM  TXT ({dkim_rec.dns_name}): fingerprint {dkim_rec.fingerprint_sha256[:35]}...")
    print(f"  DMARC TXT (_dmarc.{args.domain}): {dmarc}")
    print(f"  Saved zone JSON -> {zone_json}")
    print(f"  Saved BIND zone -> {zone_bind}")
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_bytes()
    priv = RSAPrivateKey.from_pem(Path(args.key).read_text(encoding="utf-8"))
    signed = sign_email(raw, domain=args.domain, selector=args.selector, private_key=priv)
    Path(args.output).write_bytes(signed)
    print(f"Signed email written to {args.output}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
    if args.zone:
        zone = DNSZoneStore.load_json(args.zone)
        resolver = HybridDNSResolver(zone, allow_live_fallback=args.live_dns)
    else:
        gw = create_demo_gateway()
        resolver = HybridDNSResolver(gw.zone, allow_live_fallback=args.live_dns)

    report = analyze_raw_email(
        raw_input=raw,
        resolver=resolver,
        client_ip=args.client_ip,
        mail_from=args.mail_from,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    print("=== Secure Email Authentication Summary ===")
    print(f"Verdict       : {report.verdict} (Risk: {report.risk_score}/100 {report.risk_level})")
    print(f"From          : {report.from_address or '(none)'}")
    print(f"MAIL FROM     : {report.return_path or '(none)'}")
    print(f"Client IP     : {report.client_ip or '(unknown)'}")
    print(f"SPF           : {report.spf['result']} — {report.spf['explanation']}")
    for idx, d in enumerate(report.dkim, start=1):
        print(f"DKIM #{idx}       : {d['result']} (d={d['domain']}, s={d['selector']}) — {d['detail']}")
    print(
        f"DMARC         : {report.dmarc['result']} | disposition={report.dmarc['disposition']} | "
        f"SPF aligned={report.dmarc['spf_aligned']} | DKIM aligned={report.dmarc['dkim_aligned']}"
    )
    print(f"Auth Header   : {report.authentication_results_header}")
    print(f"Action        : {report.recommended_action}")
    if report.findings:
        print("Findings:")
        for f in report.findings:
            print(f"  - [{f.severity.upper()}] {f.title}: {f.detail}")
    return 0


def _cmd_demo() -> int:
    gw = create_demo_gateway()
    print("[1] Initialized example-corp.org in DMARC monitoring mode (p=none):")
    print("    SPF  :", gw.zone.query_txt("example-corp.org")[0])
    print("    DKIM :", gw.zone.query_txt("s2026._domainkey.example-corp.org")[0][:72] + "...")
    print("    DMARC:", gw.zone.query_txt("_dmarc.example-corp.org")[0])

    # Sign legitimate email and verify
    signed_eml = gw.build_and_sign_email(
        from_addr="security@example-corp.org",
        to_addr="user@trusted-partner.net",
        subject="Legitimate Signed Notice",
        body="Authorized corporate message.",
    )
    res_ok = gw.inspect_inbound(signed_eml, client_ip="203.0.113.10", mail_from="security@example-corp.org")
    print(f"\n[2] Legitimate Email -> Verdict={res_ok['report']['verdict']} (SPF={res_ok['report']['spf']['result']}, DKIM={res_ok['report']['dkim'][0]['result']}, DMARC={res_ok['report']['dmarc']['result']})")

    # Spoofing attempt under p=none monitoring
    spoof_eml = (
        b"From: ceo@example-corp.org\r\n"
        b"To: finance@trusted-partner.net\r\n"
        b"Subject: Urgent Wire\r\n\r\nSend funds.\r\n"
    )
    res_mon = gw.inspect_inbound(spoof_eml, client_ip="192.0.2.200", mail_from="ceo@example-corp.org", record_telemetry=False)
    print(f"[3] Spoofed Email (p=none monitoring) -> Verdict={res_mon['report']['verdict']} | disposition={res_mon['report']['dmarc']['disposition']}")

    # Promote DMARC to p=reject after validating alignment
    new_dmarc = gw.update_dmarc_policy("example-corp.org", policy="reject", adkim="s", aspf="s", pct=100)
    print(f"\n[4] Promoted DMARC to Enforcement: {new_dmarc}")
    res_enf = gw.inspect_inbound(spoof_eml, client_ip="192.0.2.200", mail_from="ceo@example-corp.org", record_telemetry=False)
    print(f"[5] Spoofed Email (p=reject enforced) -> Verdict={res_enf['report']['verdict']} | disposition={res_enf['report']['dmarc']['disposition']}")
    return 0
