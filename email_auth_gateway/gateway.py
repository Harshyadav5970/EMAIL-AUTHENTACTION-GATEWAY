"""Unified Secure Email Authentication Gateway orchestration."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

from .crypto_rsa import RSAPrivateKey
from .dkim import DKIMKeyRecord, generate_dkim_keys, sign_email
from .dmarc import build_dmarc_record, evaluate_rollout_readiness
from .dns_resolver import DNSZoneStore, HybridDNSResolver, normalize_domain
from .header_analyzer import HeaderAnalysisReport, analyze_raw_email
from .spf import build_spf_record


@dataclass
class GatewayDomainConfig:
    """Domain authentication configuration tracked by the gateway."""

    domain: str
    authorized_ip4: list[str] = field(default_factory=list)
    authorized_ip6: list[str] = field(default_factory=list)
    spf_includes: list[str] = field(default_factory=list)
    spf_all_qualifier: str = "-"
    dkim_selector: str = "s2026"
    dmarc_policy: str = "none"
    dmarc_sp: str | None = None
    dmarc_adkim: str = "r"
    dmarc_aspf: str = "r"
    dmarc_pct: int = 100
    dmarc_rua: list[str] = field(default_factory=list)
    dmarc_ruf: list[str] = field(default_factory=list)


class EmailAuthGateway:
    """End-to-end Secure Email Authentication Gateway (SPF + DKIM + DMARC)."""

    def __init__(
        self,
        zone_store: DNSZoneStore | None = None,
        allow_live_dns: bool = False,
        gateway_hostname: str = "mx-gw.example-corp.org",
    ):
        self.zone = zone_store or DNSZoneStore()
        self.allow_live_dns = allow_live_dns
        self.resolver = HybridDNSResolver(self.zone, allow_live_fallback=allow_live_dns)
        self.gateway_hostname = gateway_hostname
        self.domains: dict[str, GatewayDomainConfig] = {}
        self.private_keys: dict[tuple[str, str], RSAPrivateKey] = {}
        self.dkim_records: dict[tuple[str, str], DKIMKeyRecord] = {}
        self.telemetry: dict[str, dict[str, int]] = {}
        self.rua_events: dict[str, list[dict]] = {}

    def configure_domain(
        self,
        domain: str,
        authorized_ip4: list[str] | None = None,
        authorized_ip6: list[str] | None = None,
        spf_includes: list[str] | None = None,
        spf_all_qualifier: str = "-",
        selector: str = "s2026",
        dmarc_policy: str = "none",
        dmarc_sp: str | None = None,
        adkim: str = "r",
        aspf: str = "r",
        pct: int = 100,
        rua: list[str] | None = None,
        ruf: list[str] | None = None,
        key_bits: int = 2048,
        keys_dir: str | Path | None = None,
    ) -> dict:
        """Provision SPF, DKIM (RSA keypair + DNS), and DMARC DNS records for a domain."""
        norm_domain = normalize_domain(domain)
        norm_selector = normalize_domain(selector)

        ip4_list = list(authorized_ip4 or ["203.0.113.10/32"])
        ip6_list = list(authorized_ip6 or [])
        inc_list = list(spf_includes or [])
        rua_list = list(rua or [f"dmarc-reports@{norm_domain}"])
        ruf_list = list(ruf or [f"dmarc-forensics@{norm_domain}"])

        spf_record = build_spf_record(
            ip4=ip4_list,
            ip6=ip6_list,
            includes=inc_list,
            allow_mx=True,
            all_qualifier=spf_all_qualifier,
        )
        self.zone.set_txt(norm_domain, spf_record)
        self.zone.set_mx(norm_domain, [(10, f"mail.{norm_domain}")])
        first_ip4 = ip4_list[0].split("/")[0] if ip4_list else "203.0.113.10"
        self.zone.set_a(f"mail.{norm_domain}", [first_ip4])

        priv_key, dkim_rec = generate_dkim_keys(
            domain=norm_domain,
            selector=norm_selector,
            bits=key_bits,
            output_dir=keys_dir,
        )
        self.private_keys[(norm_domain, norm_selector)] = priv_key
        self.dkim_records[(norm_domain, norm_selector)] = dkim_rec
        self.zone.set_txt(dkim_rec.dns_name, dkim_rec.dns_txt_value)

        dmarc_record = build_dmarc_record(
            policy=dmarc_policy,
            subdomain_policy=dmarc_sp,
            adkim=adkim,
            aspf=aspf,
            pct=pct,
            rua=rua_list,
            ruf=ruf_list,
        )
        self.zone.set_txt(f"_dmarc.{norm_domain}", dmarc_record)

        cfg = GatewayDomainConfig(
            domain=norm_domain,
            authorized_ip4=ip4_list,
            authorized_ip6=ip6_list,
            spf_includes=inc_list,
            spf_all_qualifier=spf_all_qualifier,
            dkim_selector=norm_selector,
            dmarc_policy=dmarc_policy,
            dmarc_sp=dmarc_sp,
            dmarc_adkim=adkim,
            dmarc_aspf=aspf,
            dmarc_pct=pct,
            dmarc_rua=rua_list,
            dmarc_ruf=ruf_list,
        )
        self.domains[norm_domain] = cfg
        self.telemetry.setdefault(
            norm_domain,
            {"total": 0, "dmarc_pass": 0, "spf_aligned": 0, "dkim_aligned": 0},
        )
        self.rua_events.setdefault(norm_domain, [])

        return {
            "domain": norm_domain,
            "spf_record": spf_record,
            "dkim_dns_name": dkim_rec.dns_name,
            "dkim_txt_record": dkim_rec.dns_txt_value,
            "dkim_fingerprint": dkim_rec.fingerprint_sha256,
            "dmarc_dns_name": f"_dmarc.{norm_domain}",
            "dmarc_record": dmarc_record,
        }

    def rotate_dkim_key(
        self,
        domain: str,
        new_selector: str,
        bits: int = 2048,
        keys_dir: str | Path | None = None,
    ) -> DKIMKeyRecord:
        """Generate and publish a new DKIM selector key while keeping old selectors valid."""
        norm_domain = normalize_domain(domain)
        norm_selector = normalize_domain(new_selector)
        priv_key, dkim_rec = generate_dkim_keys(
            domain=norm_domain,
            selector=norm_selector,
            bits=bits,
            output_dir=keys_dir,
        )
        self.private_keys[(norm_domain, norm_selector)] = priv_key
        self.dkim_records[(norm_domain, norm_selector)] = dkim_rec
        self.zone.set_txt(dkim_rec.dns_name, dkim_rec.dns_txt_value)
        if norm_domain in self.domains:
            self.domains[norm_domain].dkim_selector = norm_selector
        return dkim_rec

    def update_dmarc_policy(
        self,
        domain: str,
        policy: str,
        subdomain_policy: str | None = None,
        adkim: str = "r",
        aspf: str = "r",
        pct: int = 100,
        rua: list[str] | None = None,
    ) -> str:
        """Update DMARC policy (e.g. p=none monitoring -> p=quarantine -> p=reject)."""
        norm_domain = normalize_domain(domain)
        cfg = self.domains.get(norm_domain)
        rua_list = rua if rua is not None else (cfg.dmarc_rua if cfg else [f"dmarc-reports@{norm_domain}"])
        ruf_list = cfg.dmarc_ruf if cfg else []
        record = build_dmarc_record(
            policy=policy,
            subdomain_policy=subdomain_policy,
            adkim=adkim,
            aspf=aspf,
            pct=pct,
            rua=rua_list,
            ruf=ruf_list,
        )
        self.zone.set_txt(f"_dmarc.{norm_domain}", record)
        if cfg:
            cfg.dmarc_policy = policy
            cfg.dmarc_sp = subdomain_policy
            cfg.dmarc_adkim = adkim
            cfg.dmarc_aspf = aspf
            cfg.dmarc_pct = pct
            cfg.dmarc_rua = list(rua_list)
        return record

    def update_spf_record(
        self,
        domain: str,
        authorized_ip4: list[str],
        authorized_ip6: list[str] | None = None,
        includes: list[str] | None = None,
        allow_mx: bool = True,
        all_qualifier: str = "-",
    ) -> str:
        """Update the SPF TXT record for a domain."""
        norm_domain = normalize_domain(domain)
        record = build_spf_record(
            ip4=authorized_ip4,
            ip6=authorized_ip6,
            includes=includes,
            allow_mx=allow_mx,
            all_qualifier=all_qualifier,
        )
        self.zone.set_txt(norm_domain, record)
        if norm_domain in self.domains:
            cfg = self.domains[norm_domain]
            cfg.authorized_ip4 = list(authorized_ip4)
            cfg.authorized_ip6 = list(authorized_ip6 or [])
            cfg.spf_includes = list(includes or [])
            cfg.spf_all_qualifier = all_qualifier
        return record

    def build_and_sign_email(
        self,
        from_addr: str,
        to_addr: str,
        subject: str,
        body: str,
        domain: str | None = None,
        selector: str | None = None,
        reply_to: str | None = None,
    ) -> bytes:
        """Construct an RFC 5322 email and sign it with the domain's active DKIM key."""
        sender_domain = normalize_domain(domain or from_addr.split("@")[-1])
        cfg = self.domains.get(sender_domain)
        sel = normalize_domain(selector or (cfg.dkim_selector if cfg else "s2026"))

        msg = EmailMessage()
        msg["From"] = from_addr
        msg["To"] = to_addr
        msg["Subject"] = subject
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=sender_domain)
        if reply_to:
            msg["Reply-To"] = reply_to
        msg.set_content(body)

        return self.sign_outgoing_raw(msg.as_bytes(), domain=sender_domain, selector=sel)

    def sign_outgoing_raw(
        self,
        raw_email: bytes | str,
        domain: str,
        selector: str | None = None,
        private_key: RSAPrivateKey | None = None,
    ) -> bytes:
        """DKIM-sign a raw email message using a registered or explicit private key."""
        norm_domain = normalize_domain(domain)
        cfg = self.domains.get(norm_domain)
        sel = normalize_domain(selector or (cfg.dkim_selector if cfg else "s2026"))
        key = private_key or self.private_keys.get((norm_domain, sel))
        if key is None:
            raise KeyError(f"No DKIM private key registered for selector='{sel}', domain='{norm_domain}'")
        return sign_email(raw_email, domain=norm_domain, selector=sel, private_key=key)

    def inspect_inbound(
        self,
        raw_email: bytes | str,
        client_ip: str | None = None,
        mail_from: str | None = None,
        helo_domain: str | None = None,
        record_telemetry: bool = True,
    ) -> dict:
        """Run full SPF/DKIM/DMARC verification, stamp headers, and return verdict + stamped message."""
        report = analyze_raw_email(
            raw_input=raw_email,
            resolver=self.resolver,
            client_ip=client_ip,
            mail_from=mail_from,
            helo_domain=helo_domain,
            gateway_authserv_id=self.gateway_hostname,
        )

        if record_telemetry and report.from_domain:
            self._record_telemetry(report)

        raw_str = raw_email.decode("utf-8", errors="replace") if isinstance(raw_email, bytes) else raw_email
        stamped_headers = [report.authentication_results_header]
        if report.spf.get("client_ip"):
            stamped_headers.append(
                f"Received-SPF: {report.spf['result']} ({self.gateway_hostname}: "
                f"{report.spf['explanation']}) client-ip={report.spf['client_ip']}; "
                f"envelope-from={report.return_path or report.from_address};"
            )
        stamped_raw = "\r\n".join(stamped_headers) + "\r\n" + raw_str.lstrip("\r\n")

        return {
            "report": report.to_dict(),
            "stamped_email": stamped_raw,
        }

    def get_rollout_status(self, domain: str) -> dict:
        """Return DMARC alignment telemetry and rollout recommendation for a domain."""
        norm_domain = normalize_domain(domain)
        stats = self.telemetry.get(
            norm_domain,
            {"total": 0, "dmarc_pass": 0, "spf_aligned": 0, "dkim_aligned": 0},
        )
        assessment = evaluate_rollout_readiness(stats)
        cfg = self.domains.get(norm_domain)
        assessment["current_policy"] = cfg.dmarc_policy if cfg else "none"
        assessment["domain"] = norm_domain
        return assessment

    def generate_rua_xml(self, domain: str) -> str:
        """Render an RFC 7489 DMARC aggregate RUA XML report from recorded gateway events."""
        norm_domain = normalize_domain(domain)
        cfg = self.domains.get(norm_domain)
        root = ET.Element("feedback")

        meta = ET.SubElement(root, "report_metadata")
        ET.SubElement(meta, "org_name").text = self.gateway_hostname
        ET.SubElement(meta, "email").text = f"postmaster@{self.gateway_hostname}"
        ET.SubElement(meta, "report_id").text = f"rua-{norm_domain}-001"

        pol_pub = ET.SubElement(root, "policy_published")
        ET.SubElement(pol_pub, "domain").text = norm_domain
        ET.SubElement(pol_pub, "adkim").text = cfg.dmarc_adkim if cfg else "r"
        ET.SubElement(pol_pub, "aspf").text = cfg.dmarc_aspf if cfg else "r"
        ET.SubElement(pol_pub, "p").text = cfg.dmarc_policy if cfg else "none"
        ET.SubElement(pol_pub, "pct").text = str(cfg.dmarc_pct if cfg else 100)

        for ev in self.rua_events.get(norm_domain, []):
            rec = ET.SubElement(root, "record")
            row = ET.SubElement(rec, "row")
            ET.SubElement(row, "source_ip").text = ev.get("source_ip", "0.0.0.0")
            ET.SubElement(row, "count").text = "1"
            pe = ET.SubElement(row, "policy_evaluated")
            ET.SubElement(pe, "disposition").text = ev.get("disposition", "none")
            ET.SubElement(pe, "dkim").text = "pass" if ev.get("dkim_aligned") else "fail"
            ET.SubElement(pe, "spf").text = "pass" if ev.get("spf_aligned") else "fail"

            ident = ET.SubElement(rec, "identifiers")
            ET.SubElement(ident, "header_from").text = norm_domain

            auth_res = ET.SubElement(rec, "auth_results")
            spf_el = ET.SubElement(auth_res, "spf")
            ET.SubElement(spf_el, "domain").text = ev.get("spf_domain", norm_domain)
            ET.SubElement(spf_el, "result").text = ev.get("spf_result", "none")

        ET.indent(root, space="  ")
        return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")

    def export_state(self) -> dict:
        """Return JSON-serializable overview of configured domains and DNS records."""
        return {
            "gateway_hostname": self.gateway_hostname,
            "allow_live_dns": self.allow_live_dns,
            "domains": {k: asdict(v) for k, v in self.domains.items()},
            "zone": self.zone.to_dict(),
            "telemetry": self.telemetry,
        }

    def save_config(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.export_state(), indent=2), encoding="utf-8")

    def _record_telemetry(self, report: HeaderAnalysisReport) -> None:
        dom = report.from_domain
        bucket = self.telemetry.setdefault(
            dom, {"total": 0, "dmarc_pass": 0, "spf_aligned": 0, "dkim_aligned": 0}
        )
        bucket["total"] += 1
        if report.dmarc["result"] == "pass":
            bucket["dmarc_pass"] += 1
        if report.dmarc["spf_aligned"]:
            bucket["spf_aligned"] += 1
        if report.dmarc["dkim_aligned"]:
            bucket["dkim_aligned"] += 1

        self.rua_events.setdefault(dom, []).append(
            {
                "source_ip": report.client_ip or "unknown",
                "disposition": report.dmarc["disposition"],
                "spf_aligned": report.dmarc["spf_aligned"],
                "dkim_aligned": report.dmarc["dkim_aligned"],
                "spf_domain": report.spf.get("domain", ""),
                "spf_result": report.spf.get("result", "none"),
            }
        )


def create_demo_gateway() -> EmailAuthGateway:
    """Create a pre-configured gateway with example-corp.org and trusted-partner.net."""
    gw = EmailAuthGateway(gateway_hostname="mx-gw.example-corp.org", allow_live_dns=False)
    gw.configure_domain(
        domain="example-corp.org",
        authorized_ip4=["203.0.113.10/32", "198.51.100.0/24"],
        selector="s2026",
        dmarc_policy="none",
        adkim="r",
        aspf="r",
        pct=100,
    )
    gw.configure_domain(
        domain="trusted-partner.net",
        authorized_ip4=["192.0.2.50/32"],
        selector="mail2026",
        dmarc_policy="reject",
        adkim="s",
        aspf="s",
        pct=100,
    )
    return gw
