"""Raw email header parser, authentication results extractor, and phishing/spoofing analyzer."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from .dkim import DKIMSignatureResult, parse_dkim_tags, verify_dkim
from .dmarc import DMARCResult, domains_align, evaluate_dmarc
from .dns_resolver import DNSResolver, normalize_domain
from .spf import SPFResult, evaluate_spf

_IP_IN_BRACKETS_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_AUTH_RES_KV_RE = re.compile(r"\b(spf|dkim|dmarc|arc)=([a-zA-Z0-9_-]+)(?:\s*\(([^)]*)\))?", re.IGNORECASE)
_AUTH_PROP_RE = re.compile(r"\b([a-zA-Z0-9_.-]+)=([^\s;]+)")


@dataclass
class ReceivedHop:
    """Parsed Received header hop."""

    hop_number: int
    from_host: str
    from_ip: str
    by_host: str
    protocol: str
    timestamp: str
    raw: str


@dataclass
class EmbeddedAuthHeader:
    """Authentication verdict extracted from existing Authentication-Results / Received-SPF headers."""

    source_header: str
    authserv_id: str = ""
    spf: str = ""
    dkim: str = ""
    dmarc: str = ""
    properties: dict[str, str] = field(default_factory=dict)
    raw: str = ""


@dataclass
class SecurityFinding:
    """Individual security observation or spoofing indicator."""

    severity: str  # info, low, medium, high, critical
    code: str
    title: str
    detail: str


@dataclass
class HeaderAnalysisReport:
    """Complete parsed header summary and live SPF/DKIM/DMARC evaluation."""

    from_display: str
    from_address: str
    from_domain: str
    return_path: str
    mail_from_domain: str
    reply_to: str
    subject: str
    date: str
    message_id: str
    client_ip: str
    helo_domain: str
    has_body: bool
    received_hops: list[ReceivedHop]
    embedded_auth_headers: list[EmbeddedAuthHeader]
    dkim_headers_parsed: list[dict]
    spf: dict
    dkim: list[dict]
    dmarc: dict
    findings: list[SecurityFinding]
    risk_score: int
    risk_level: str
    verdict: str
    recommended_action: str
    authentication_results_header: str

    def to_dict(self) -> dict:
        return asdict(self)


def analyze_raw_email(
    raw_input: str | bytes,
    resolver: DNSResolver,
    client_ip: str | None = None,
    mail_from: str | None = None,
    helo_domain: str | None = None,
    gateway_authserv_id: str = "gateway.example-corp.org",
) -> HeaderAnalysisReport:
    """Parse raw email headers (or full .eml) and evaluate SPF, DKIM, and DMARC."""
    raw_bytes = raw_input.encode("utf-8") if isinstance(raw_input, str) else raw_input
    normalized = raw_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(b"\n", b"\r\n")
    has_body = b"\r\n\r\n" in normalized and bool(normalized.split(b"\r\n\r\n", 1)[1].strip())

    msg = BytesParser(policy=policy.compat32).parsebytes(normalized)

    all_from = msg.get_all("From", [])
    from_display, from_addr = parseaddr(all_from[0] if all_from else "")
    from_domain = _extract_domain(from_addr)

    rp_raw = msg.get("Return-Path", "")
    _, rp_addr = parseaddr(rp_raw)
    reply_to_raw = msg.get("Reply-To", "")
    _, reply_to_addr = parseaddr(reply_to_raw)

    hops = _parse_received_headers(msg.get_all("Received", []))
    embedded_auth = _parse_embedded_auth_headers(
        msg.get_all("Authentication-Results", []),
        msg.get_all("Received-SPF", []),
    )

    dkim_headers_parsed = []
    for raw_dkim in msg.get_all("DKIM-Signature", []):
        tags = parse_dkim_tags(raw_dkim)
        dkim_headers_parsed.append(
            {
                "domain": tags.get("d", ""),
                "selector": tags.get("s", ""),
                "algorithm": tags.get("a", ""),
                "canonicalization": tags.get("c", ""),
                "signed_headers": [h.strip() for h in tags.get("h", "").split(":") if h.strip()],
                "has_body_hash": bool(tags.get("bh")),
                "has_signature": bool(tags.get("b")),
            }
        )

    # Infer client IP, MAIL FROM, and HELO from headers if not explicitly given
    inferred_ip = (client_ip or "").strip() or _infer_client_ip(embedded_auth, hops)
    inferred_mail_from = (mail_from or "").strip() or rp_addr or _infer_mail_from(embedded_auth) or from_addr
    mail_from_domain = _extract_domain(inferred_mail_from)
    inferred_helo = (helo_domain or "").strip() or _infer_helo(hops, mail_from_domain)

    # Run SPF evaluation
    if inferred_ip and (mail_from_domain or inferred_helo):
        spf_res = evaluate_spf(inferred_ip, mail_from_domain, resolver, helo_domain=inferred_helo)
    else:
        spf_res = SPFResult(
            result="none",
            domain=mail_from_domain,
            client_ip=inferred_ip,
            explanation="Client IP or MAIL FROM not available to run live SPF lookup.",
        )

    # Run DKIM verification
    if has_body:
        dkim_res_list = verify_dkim(normalized, resolver)
    elif dkim_headers_parsed:
        # Header-only paste without email body: inspect DNS key presence and report body-absent status
        dkim_res_list = _inspect_header_only_dkim(dkim_headers_parsed, embedded_auth, resolver)
    else:
        dkim_res_list = [DKIMSignatureResult(result="none", detail="No DKIM-Signature header present.")]

    # Run DMARC evaluation
    dmarc_res = evaluate_dmarc(
        from_domain=from_domain,
        spf_result=spf_res,
        dkim_results=dkim_res_list,
        resolver=resolver,
        sample_key=msg.get("Message-ID", "") or from_addr,
    )

    findings = _collect_security_findings(
        all_from=all_from,
        from_display=from_display,
        from_addr=from_addr,
        from_domain=from_domain,
        mail_from_domain=mail_from_domain,
        reply_to_addr=reply_to_addr,
        has_body=has_body,
        spf_res=spf_res,
        dkim_res_list=dkim_res_list,
        dmarc_res=dmarc_res,
        embedded_auth=embedded_auth,
    )

    risk_score, risk_level, verdict, action = _compute_risk_verdict(dmarc_res, spf_res, dkim_res_list, findings)
    auth_header = format_authentication_results(
        authserv_id=gateway_authserv_id,
        spf_res=spf_res,
        dkim_res_list=dkim_res_list,
        dmarc_res=dmarc_res,
        from_domain=from_domain,
    )

    return HeaderAnalysisReport(
        from_display=from_display,
        from_address=from_addr,
        from_domain=from_domain,
        return_path=rp_addr or inferred_mail_from,
        mail_from_domain=mail_from_domain,
        reply_to=reply_to_addr,
        subject=str(msg.get("Subject", "")),
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        client_ip=inferred_ip,
        helo_domain=inferred_helo,
        has_body=has_body,
        received_hops=hops,
        embedded_auth_headers=embedded_auth,
        dkim_headers_parsed=dkim_headers_parsed,
        spf={
            "result": spf_res.result,
            "domain": spf_res.domain,
            "client_ip": spf_res.client_ip,
            "record": spf_res.record,
            "dns_lookups": spf_res.dns_lookups,
            "explanation": spf_res.explanation,
            "trace": [asdict(t) for t in spf_res.trace],
        },
        dkim=[asdict(d) for d in dkim_res_list],
        dmarc={
            "result": dmarc_res.result,
            "disposition": dmarc_res.disposition,
            "from_domain": dmarc_res.from_domain,
            "spf_aligned": dmarc_res.spf_aligned,
            "dkim_aligned": dmarc_res.dkim_aligned,
            "spf_alignment_detail": dmarc_res.spf_alignment_detail,
            "dkim_alignment_detail": dmarc_res.dkim_alignment_detail,
            "policy_record": dmarc_res.policy.raw_record if dmarc_res.policy else None,
            "policy_p": dmarc_res.policy.p if dmarc_res.policy else None,
            "policy_adkim": dmarc_res.policy.adkim if dmarc_res.policy else None,
            "policy_aspf": dmarc_res.policy.aspf if dmarc_res.policy else None,
            "explanation": dmarc_res.explanation,
        },
        findings=findings,
        risk_score=risk_score,
        risk_level=risk_level,
        verdict=verdict,
        recommended_action=action,
        authentication_results_header=auth_header,
    )


def format_authentication_results(
    authserv_id: str,
    spf_res: SPFResult,
    dkim_res_list: list[DKIMSignatureResult],
    dmarc_res: DMARCResult,
    from_domain: str,
) -> str:
    """Format an RFC 8601 Authentication-Results header."""
    clauses: list[str] = []

    if dkim_res_list:
        for d in dkim_res_list:
            if d.result == "none":
                clauses.append("dkim=none")
            else:
                clauses.append(f"dkim={d.result} header.d={d.domain} header.s={d.selector}")
    else:
        clauses.append("dkim=none")

    spf_clause = f"spf={spf_res.result}"
    if spf_res.domain:
        spf_clause += f" smtp.mailfrom={spf_res.domain}"
    clauses.append(spf_clause)

    dmarc_clause = f"dmarc={dmarc_res.result}"
    if dmarc_res.policy:
        dmarc_clause += f" (p={dmarc_res.policy.p} dis={dmarc_res.disposition})"
    if from_domain:
        dmarc_clause += f" header.from={from_domain}"
    clauses.append(dmarc_clause)

    return f"Authentication-Results: {authserv_id}; " + "; ".join(clauses)


def _extract_domain(email_addr: str) -> str:
    if "@" not in email_addr:
        return ""
    return normalize_domain(email_addr.rsplit("@", 1)[1])


def _parse_received_headers(raw_received: list[str]) -> list[ReceivedHop]:
    hops: list[ReceivedHop] = []
    # Received headers are top-down (newest first); reverse so hop 1 is earliest sender
    for idx, hdr in enumerate(reversed(raw_received), start=1):
        flat = " ".join(hdr.split())
        from_m = re.search(r"\bfrom\s+([^\s(]+)", flat, re.IGNORECASE)
        by_m = re.search(r"\bby\s+([^\s(;]+)", flat, re.IGNORECASE)
        with_m = re.search(r"\bwith\s+([A-Za-z0-9_-]+)", flat, re.IGNORECASE)
        ip_m = _IP_IN_BRACKETS_RE.search(flat) or _IPV4_RE.search(flat)
        ts = flat.rsplit(";", 1)[1].strip() if ";" in flat else ""

        ip_val = ""
        if ip_m:
            candidate = ip_m.group(1) if ip_m.lastindex else ip_m.group(0)
            try:
                ipaddress.ip_address(candidate)
                ip_val = candidate
            except ValueError:
                ip_val = ""

        hops.append(
            ReceivedHop(
                hop_number=idx,
                from_host=from_m.group(1) if from_m else "",
                from_ip=ip_val,
                by_host=by_m.group(1) if by_m else "",
                protocol=with_m.group(1) if with_m else "",
                timestamp=ts,
                raw=flat,
            )
        )
    return hops


def _parse_embedded_auth_headers(
    auth_results_list: list[str],
    received_spf_list: list[str],
) -> list[EmbeddedAuthHeader]:
    parsed: list[EmbeddedAuthHeader] = []
    for raw in auth_results_list:
        flat = " ".join(raw.split())
        authserv = flat.split(";", 1)[0].strip() if ";" in flat else ""
        entry = EmbeddedAuthHeader(source_header="Authentication-Results", authserv_id=authserv, raw=flat)
        for mech, res, _ in _AUTH_RES_KV_RE.findall(flat):
            m_l = mech.lower()
            if m_l == "spf":
                entry.spf = res.lower()
            elif m_l == "dkim":
                entry.dkim = res.lower()
            elif m_l == "dmarc":
                entry.dmarc = res.lower()
        for k, v in _AUTH_PROP_RE.findall(flat):
            k_l = k.lower()
            if k_l not in {"spf", "dkim", "dmarc", "arc"}:
                entry.properties[k_l] = v.strip("<>\"'")
        parsed.append(entry)

    for raw in received_spf_list:
        flat = " ".join(raw.split())
        first_tok = flat.split(None, 1)[0].lower() if flat else ""
        entry = EmbeddedAuthHeader(source_header="Received-SPF", spf=first_tok, raw=flat)
        for k, v in _AUTH_PROP_RE.findall(flat):
            entry.properties[k.lower()] = v.strip("<>\"'")
        parsed.append(entry)

    return parsed


def _infer_client_ip(embedded: list[EmbeddedAuthHeader], hops: list[ReceivedHop]) -> str:
    for item in embedded:
        for key in ("client-ip", "smtp.remote-ip", "designates"):
            val = item.properties.get(key)
            if val:
                try:
                    ipaddress.ip_address(val)
                    return val
                except ValueError:
                    pass
    for hop in hops:
        if hop.from_ip:
            try:
                ip_obj = ipaddress.ip_address(hop.from_ip)
                if not ip_obj.is_loopback:
                    return hop.from_ip
            except ValueError:
                continue
    return hops[0].from_ip if hops else ""


def _infer_mail_from(embedded: list[EmbeddedAuthHeader]) -> str:
    for item in embedded:
        for key in ("smtp.mailfrom", "envelope-from"):
            if key in item.properties:
                return item.properties[key]
    return ""


def _infer_helo(hops: list[ReceivedHop], fallback: str) -> str:
    for hop in hops:
        if hop.from_host:
            return hop.from_host
    return fallback


def _inspect_header_only_dkim(
    dkim_headers_parsed: list[dict],
    embedded: list[EmbeddedAuthHeader],
    resolver: DNSResolver,
) -> list[DKIMSignatureResult]:
    embedded_dkim = next((e.dkim for e in embedded if e.dkim), "")
    results: list[DKIMSignatureResult] = []
    for d in dkim_headers_parsed:
        dom = normalize_domain(d["domain"])
        sel = normalize_domain(d["selector"])
        fqdn = f"{sel}._domainkey.{dom}" if dom and sel else ""
        dns_found = bool(fqdn and resolver.query_txt(fqdn))
        status = embedded_dkim if embedded_dkim in {"pass", "fail", "temperror", "permerror"} else "none"
        results.append(
            DKIMSignatureResult(
                result=status,
                domain=dom,
                selector=sel,
                algorithm=d["algorithm"],
                canonicalization=d["canonicalization"],
                signed_headers=d["signed_headers"],
                detail=(
                    f"Header-only input (message body omitted; full bh=/RSA check requires raw body). "
                    f"DNS key {fqdn}: {'found' if dns_found else 'not found'}; "
                    f"embedded Authentication-Results dkim={embedded_dkim or 'absent'}."
                ),
            )
        )
    return results


def _collect_security_findings(
    all_from: list[str],
    from_display: str,
    from_addr: str,
    from_domain: str,
    mail_from_domain: str,
    reply_to_addr: str,
    has_body: bool,
    spf_res: SPFResult,
    dkim_res_list: list[DKIMSignatureResult],
    dmarc_res: DMARCResult,
    embedded_auth: list[EmbeddedAuthHeader],
) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []

    if len(all_from) > 1:
        findings.append(
            SecurityFinding(
                severity="critical",
                code="MULTIPLE_FROM_HEADERS",
                title="Multiple RFC 5322 From headers detected",
                detail="RFC 7489 requires rejecting or flagging messages with multiple From headers (common parser-differential spoofing trick).",
            )
        )

    # Display-name spoofing check (e.g., "PayPal Support <attacker@evil.com>")
    if from_display and "@" in from_display:
        _, disp_addr = parseaddr(from_display)
        disp_dom = _extract_domain(disp_addr)
        if disp_dom and disp_dom != from_domain:
            findings.append(
                SecurityFinding(
                    severity="high",
                    code="DISPLAY_NAME_SPOOF",
                    title="Display name impersonates a different email domain",
                    detail=f"Display name contains '{disp_addr}' while actual From address is '{from_addr}'.",
                )
            )

    if reply_to_addr:
        reply_dom = _extract_domain(reply_to_addr)
        if reply_dom and from_domain and not domains_align(reply_dom, from_domain, mode="r"):
            findings.append(
                SecurityFinding(
                    severity="medium",
                    code="REPLY_TO_MISMATCH",
                    title="Reply-To domain differs from From domain",
                    detail=f"Replies route to '{reply_to_addr}' instead of '{from_domain}'.",
                )
            )

    if from_domain and mail_from_domain and not domains_align(mail_from_domain, from_domain, mode="r"):
        findings.append(
            SecurityFinding(
                severity="medium",
                code="ENVELOPE_FROM_MISMATCH",
                title="Envelope Return-Path does not align with From header",
                detail=f"MAIL FROM domain '{mail_from_domain}' does not align with From domain '{from_domain}'.",
            )
        )

    if spf_res.result in {"fail", "softfail"}:
        findings.append(
            SecurityFinding(
                severity="high" if spf_res.result == "fail" else "medium",
                code=f"SPF_{spf_res.result.upper()}",
                title=f"SPF verification returned {spf_res.result}",
                detail=spf_res.explanation,
            )
        )
    elif spf_res.result == "none":
        findings.append(
            SecurityFinding(
                severity="low",
                code="SPF_NONE",
                title="No SPF policy evaluated or published",
                detail=spf_res.explanation,
            )
        )

    if not has_body and any(d.domain for d in dkim_res_list):
        findings.append(
            SecurityFinding(
                severity="info",
                code="DKIM_HEADER_ONLY",
                title="Body omitted: DKIM cryptographic verification skipped",
                detail="Paste full raw .eml (headers + blank line + body) to cryptographically verify bh= and b=.",
            )
        )

    for d in dkim_res_list:
        if d.result == "fail":
            findings.append(
                SecurityFinding(
                    severity="critical",
                    code="DKIM_FAIL",
                    title="DKIM cryptographic verification failed",
                    detail=d.detail,
                )
            )

    if dmarc_res.result == "fail":
        sev = "critical" if dmarc_res.disposition == "reject" else "high"
        findings.append(
            SecurityFinding(
                severity=sev,
                code="DMARC_FAIL",
                title=f"DMARC alignment failed (disposition: {dmarc_res.disposition})",
                detail=dmarc_res.explanation,
            )
        )
    elif dmarc_res.policy is None:
        findings.append(
            SecurityFinding(
                severity="medium",
                code="DMARC_MISSING",
                title="No DMARC policy published for From domain",
                detail=f"Domain '{from_domain}' lacks a _dmarc TXT record, leaving it vulnerable to exact-domain spoofing.",
            )
        )
    elif dmarc_res.policy.p == "none":
        findings.append(
            SecurityFinding(
                severity="low",
                code="DMARC_MONITORING_ONLY",
                title="DMARC is in monitoring mode (p=none)",
                detail="Spoofed messages failing DMARC will still be delivered until policy is promoted to p=quarantine or p=reject.",
            )
        )

    if not findings:
        findings.append(
            SecurityFinding(
                severity="info",
                code="AUTH_ALL_CLEAR",
                title="All email authentication checks passed",
                detail="SPF, DKIM, and DMARC alignment verified cleanly.",
            )
        )
    return findings


def _compute_risk_verdict(
    dmarc_res: DMARCResult,
    spf_res: SPFResult,
    dkim_res_list: list[DKIMSignatureResult],
    findings: list[SecurityFinding],
) -> tuple[int, str, str, str]:
    score = 0
    if dmarc_res.result == "fail":
        score += 55
    elif dmarc_res.result == "none":
        score += 20

    if spf_res.result == "fail":
        score += 25
    elif spf_res.result == "softfail":
        score += 15
    elif spf_res.result in {"none", "permerror"}:
        score += 10

    if any(d.result == "fail" for d in dkim_res_list):
        score += 35
    elif all(d.result == "none" for d in dkim_res_list):
        score += 10

    for f in findings:
        if f.code in {"MULTIPLE_FROM_HEADERS", "DISPLAY_NAME_SPOOF"}:
            score += 25
        elif f.code == "REPLY_TO_MISMATCH":
            score += 10

    score = min(100, score)

    if score >= 70:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"

    if dmarc_res.result == "pass":
        verdict = "PASS"
        action = "Deliver message normally to recipient inbox."
    elif dmarc_res.result == "fail":
        if dmarc_res.disposition == "reject":
            verdict = "REJECT"
            action = "Reject message at SMTP gateway (550 5.7.1 DMARC policy reject)."
        elif dmarc_res.disposition == "quarantine":
            verdict = "QUARANTINE"
            action = "Route message to Spam/Quarantine folder and flag warning banner."
        else:
            verdict = "MONITORING FAIL (p=none)"
            action = "Deliver with monitoring telemetry (RUA report); prepare to enforce p=quarantine/reject."
    else:
        if spf_res.result == "fail" or any(d.result == "fail" for d in dkim_res_list):
            verdict = "SUSPICIOUS (NO DMARC)"
            action = "Flag as suspicious; publish _dmarc record to enforce spoofing protection."
        else:
            verdict = "UNPROTECTED (NO DMARC)"
            action = "Message delivered, but domain lacks DMARC policy protection."

    return score, level, verdict, action
