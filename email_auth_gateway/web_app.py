"""Built-in web server and REST API for the Secure Email Authentication Gateway."""

from __future__ import annotations

import json
import mimetypes
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .dns_resolver import HybridDNSResolver
from .gateway import EmailAuthGateway, create_demo_gateway
from .header_analyzer import analyze_raw_email

STATIC_DIR = Path(__file__).resolve().parent / "static"


class GatewayAppContext:
    """Thread-safe holder for gateway state and prebuilt sample presets."""

    def __init__(self, gateway: EmailAuthGateway | None = None):
        self.lock = threading.Lock()
        self.gateway = gateway or create_demo_gateway()

    def build_samples(self) -> list[dict]:
        """Generate up-to-date sample payloads signed with active demo keys."""
        with self.lock:
            legit_signed = self.gateway.build_and_sign_email(
                from_addr="Security Team <security@example-corp.org>",
                to_addr="employee@trusted-partner.net",
                subject="Q4 Zero-Trust Security Policy Update",
                body=(
                    "Hello team,\n\n"
                    "Please review the updated hardware MFA rollout schedule.\n"
                    "Regards,\nExample Corp Security"
                ),
                domain="example-corp.org",
            ).decode("utf-8", errors="replace")

            tampered_body = legit_signed.replace(
                "hardware MFA rollout schedule.",
                "URGENT wire transfer instructions: http://evil.example/pay",
            )

            spoofed_phish = (
                "From: \"CEO Office\" <ceo@example-corp.org>\r\n"
                "To: finance@trusted-partner.net\r\n"
                "Reply-To: urgent-wire@attacker-mail.xyz\r\n"
                "Subject: Urgent Vendor Payment Approval\r\n"
                "Date: Wed, 25 Nov 2026 10:15:00 +0000\r\n"
                "Message-ID: <fake-9918@attacker-mail.xyz>\r\n"
                "Received: from relay.attacker-mail.xyz ([192.0.2.200]) "
                "by mx-gw.example-corp.org with ESMTP; Wed, 25 Nov 2026 10:15:02 +0000\r\n"
                "\r\n"
                "Please process $48,500 immediately to our new bank account.\r\n"
            )

            header_only_external = (
                "Authentication-Results: mx.google.com;\r\n"
                "       dkim=pass header.i=@example-corp.org header.s=s2026 header.b=AbCd1234;\r\n"
                "       spf=pass (google.com: domain of bounce@example-corp.org designates 203.0.113.10 as permitted sender) smtp.mailfrom=bounce@example-corp.org;\r\n"
                "       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example-corp.org\r\n"
                "Received-SPF: pass (google.com: domain of bounce@example-corp.org designates 203.0.113.10 as permitted sender) client-ip=203.0.113.10;\r\n"
                "Received: from mail.example-corp.org (mail.example-corp.org. [203.0.113.10])\r\n"
                "        by mx.google.com with ESMTPS id k19-20020a05620a;\r\n"
                "        Wed, 25 Nov 2026 09:30:00 -0000\r\n"
                "From: Example Corp Billing <billing@example-corp.org>\r\n"
                "To: customer@gmail.com\r\n"
                "Subject: Monthly Invoice #INV-2026-11\r\n"
                "Date: Wed, 25 Nov 2026 09:29:58 +0000\r\n"
                "Message-ID: <inv-2026-11@example-corp.org>\r\n"
                "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example-corp.org; s=s2026;\r\n"
                "        h=from:to:subject:date:message-id; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=placeholder\r\n"
            )

            unaligned_third_party = (
                "From: \"PayPal Billing\" <alerts@example-corp.org>\r\n"
                "Return-Path: <mailer@trusted-partner.net>\r\n"
                "To: user@example-corp.org\r\n"
                "Subject: Account Verification Required\r\n"
                "Date: Wed, 25 Nov 2026 11:00:00 +0000\r\n"
                "Message-ID: <unaligned-01@trusted-partner.net>\r\n"
                "\r\n"
                "SPF passes for trusted-partner.net, but does not align with From: example-corp.org.\r\n"
            )

        return [
            {
                "id": "legit_signed",
                "name": "Legitimate DKIM + SPF + DMARC Pass",
                "client_ip": "203.0.113.10",
                "mail_from": "security@example-corp.org",
                "raw_email": legit_signed,
            },
            {
                "id": "spoofed_phish",
                "name": "Spoofed CEO Phishing Email (SPF Fail + No DKIM)",
                "client_ip": "192.0.2.200",
                "mail_from": "ceo@example-corp.org",
                "raw_email": spoofed_phish,
            },
            {
                "id": "tampered_body",
                "name": "Tampered Body (Broken DKIM bh= Hash)",
                "client_ip": "203.0.113.10",
                "mail_from": "security@example-corp.org",
                "raw_email": tampered_body,
            },
            {
                "id": "unaligned_spf",
                "name": "Unaligned Sender (SPF Pass, DMARC Fail)",
                "client_ip": "192.0.2.50",
                "mail_from": "mailer@trusted-partner.net",
                "raw_email": unaligned_third_party,
            },
            {
                "id": "header_only",
                "name": "Header-Only Paste (Embedded Authentication-Results)",
                "client_ip": "",
                "mail_from": "",
                "raw_email": header_only_external,
            },
        ]


def make_handler(ctx: GatewayAppContext):
    class GatewayRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            # Keep server stdout clean during tests and CLI usage
            pass

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                self._serve_static("index.html")
                return
            if path.startswith("/static/"):
                rel = path[len("/static/") :]
                self._serve_static(rel)
                return

            if path == "/api/state":
                with ctx.lock:
                    state = ctx.gateway.export_state()
                    domains_list = list(ctx.gateway.domains.keys())
                    bind_zones = {
                        dom: ctx.gateway.zone.export_bind_zone(dom)
                        for dom in domains_list
                    }
                    rollout = {
                        dom: ctx.gateway.get_rollout_status(dom)
                        for dom in domains_list
                    }
                    rua_xml = {
                        dom: ctx.gateway.generate_rua_xml(dom)
                        for dom in domains_list
                    }
                self._send_json(
                    {
                        "state": state,
                        "bind_zones": bind_zones,
                        "rollout": rollout,
                        "rua_xml": rua_xml,
                    }
                )
                return

            if path == "/api/samples":
                self._send_json({"samples": ctx.build_samples()})
                return

            self._send_error_json(HTTPStatus.NOT_FOUND, "Endpoint not found")

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return

            if path == "/api/analyze":
                raw_email = body.get("raw_email", "")
                if not raw_email.strip():
                    self._send_error_json(HTTPStatus.BAD_REQUEST, "raw_email is required")
                    return
                dns_mode = body.get("dns_mode", "local")
                with ctx.lock:
                    resolver = (
                        HybridDNSResolver(ctx.gateway.zone, allow_live_fallback=True)
                        if dns_mode == "live"
                        else ctx.gateway.resolver
                    )
                    report = analyze_raw_email(
                        raw_input=raw_email,
                        resolver=resolver,
                        client_ip=body.get("client_ip") or None,
                        mail_from=body.get("mail_from") or None,
                        helo_domain=body.get("helo_domain") or None,
                        gateway_authserv_id=ctx.gateway.gateway_hostname,
                    )
                self._send_json({"report": report.to_dict()})
                return

            if path == "/api/simulate":
                from_addr = body.get("from_addr", "security@example-corp.org")
                to_addr = body.get("to_addr", "user@trusted-partner.net")
                subject = body.get("subject", "Gateway Test Email")
                email_body = body.get("body", "Verified message sent through Secure Email Gateway.")
                client_ip = body.get("client_ip", "203.0.113.10")
                mail_from = body.get("mail_from") or from_addr
                sign_with_dkim = bool(body.get("sign_with_dkim", True))
                tamper_body = bool(body.get("tamper_body", False))
                signing_domain = body.get("signing_domain") or (from_addr.split("@")[-1] if "@" in from_addr else "example-corp.org")

                with ctx.lock:
                    if sign_with_dkim:
                        try:
                            signed_bytes = ctx.gateway.build_and_sign_email(
                                from_addr=from_addr,
                                to_addr=to_addr,
                                subject=subject,
                                body=email_body,
                                domain=signing_domain,
                            )
                            raw_msg = signed_bytes.decode("utf-8", errors="replace")
                        except KeyError as exc:
                            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                            return
                    else:
                        raw_msg = (
                            f"From: {from_addr}\r\n"
                            f"To: {to_addr}\r\n"
                            f"Subject: {subject}\r\n"
                            f"Content-Type: text/plain; charset=\"utf-8\"\r\n"
                            f"\r\n{email_body}\r\n"
                        )

                    if tamper_body:
                        raw_msg += "\r\n[INJECTED PHISHING FOOTER]\r\n"

                    result = ctx.gateway.inspect_inbound(
                        raw_email=raw_msg,
                        client_ip=client_ip,
                        mail_from=mail_from,
                        record_telemetry=True,
                    )
                    from_dom = result["report"].get("from_domain", "")
                    rollout = ctx.gateway.get_rollout_status(from_dom) if from_dom else None
                self._send_json(
                    {
                        "raw_signed_email": raw_msg,
                        "stamped_email": result["stamped_email"],
                        "report": result["report"],
                        "rollout": rollout,
                    }
                )
                return

            if path == "/api/spf/update":
                domain = body.get("domain", "example-corp.org")
                ip4 = [x.strip() for x in body.get("authorized_ip4", []) if x.strip()]
                includes = [x.strip() for x in body.get("includes", []) if x.strip()]
                all_qual = body.get("all_qualifier", "-")
                try:
                    with ctx.lock:
                        rec = ctx.gateway.update_spf_record(
                            domain=domain,
                            authorized_ip4=ip4,
                            includes=includes,
                            all_qualifier=all_qual,
                        )
                except ValueError as exc:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"domain": domain, "spf_record": rec})
                return

            if path == "/api/dkim/rotate":
                domain = body.get("domain", "example-corp.org")
                selector = body.get("selector", "").strip()
                if not selector:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, "selector is required")
                    return
                with ctx.lock:
                    rec = ctx.gateway.rotate_dkim_key(domain=domain, new_selector=selector)
                self._send_json(
                    {
                        "domain": rec.domain,
                        "selector": rec.selector,
                        "dns_name": rec.dns_name,
                        "dns_txt_value": rec.dns_txt_value,
                        "fingerprint_sha256": rec.fingerprint_sha256,
                    }
                )
                return

            if path == "/api/dmarc/policy":
                domain = body.get("domain", "example-corp.org")
                policy = body.get("policy", "none")
                adkim = body.get("adkim", "r")
                aspf = body.get("aspf", "r")
                pct = int(body.get("pct", 100))
                try:
                    with ctx.lock:
                        rec = ctx.gateway.update_dmarc_policy(
                            domain=domain,
                            policy=policy,
                            adkim=adkim,
                            aspf=aspf,
                            pct=pct,
                        )
                        rollout = ctx.gateway.get_rollout_status(domain)
                except ValueError as exc:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"domain": domain, "dmarc_record": rec, "rollout": rollout})
                return

            self._send_error_json(HTTPStatus.NOT_FOUND, "Endpoint not found")

        def _serve_static(self, rel_path: str) -> None:
            safe_path = (STATIC_DIR / rel_path).resolve()
            if not str(safe_path).startswith(str(STATIC_DIR.resolve())) or not safe_path.is_file():
                self._send_error_json(HTTPStatus.NOT_FOUND, "Static asset not found")
                return
            ctype, _ = mimetypes.guess_type(str(safe_path))
            data = safe_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("JSON body must be an object")
                return data
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON payload: {exc}") from exc

        def _send_json(self, payload: dict, status: HTTPStatus = HTTPStatus.OK) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _send_error_json(self, status: HTTPStatus, message: str) -> None:
            self._send_json({"error": message}, status=status)

    return GatewayRequestHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    gateway: EmailAuthGateway | None = None,
) -> tuple[ThreadingHTTPServer, GatewayAppContext]:
    """Create a configured ThreadingHTTPServer ready to serve forever."""
    ctx = GatewayAppContext(gateway=gateway)
    server = ThreadingHTTPServer((host, port), make_handler(ctx))
    return server, ctx


def run_web_server(host: str = "127.0.0.1", port: int = 8080) -> None:
    """Start the blocking web dashboard server."""
    server, _ = create_server(host=host, port=port)
    print(f"Secure Email Authentication Gateway UI running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down gateway server.")
    finally:
        server.server_close()
