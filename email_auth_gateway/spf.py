"""RFC 7208 Sender Policy Framework (SPF) builder, parser, and evaluator."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .dns_resolver import DNSResolver, normalize_domain

MAX_DNS_LOOKUPS = 10

_QUALIFIER_RESULTS = {
    "+": "pass",
    "-": "fail",
    "~": "softfail",
    "?": "neutral",
}


@dataclass
class SPFMechanismTrace:
    """Single evaluated SPF term for diagnostics and UI rendering."""

    term: str
    matched: bool
    result: str | None = None
    detail: str = ""


@dataclass
class SPFResult:
    """Outcome of an RFC 7208 SPF check."""

    result: str  # pass, fail, softfail, neutral, none, temperror, permerror
    domain: str
    client_ip: str
    record: str | None = None
    explanation: str = ""
    dns_lookups: int = 0
    trace: list[SPFMechanismTrace] = field(default_factory=list)


def build_spf_record(
    ip4: list[str] | None = None,
    ip6: list[str] | None = None,
    includes: list[str] | None = None,
    allow_a: bool = False,
    allow_mx: bool = False,
    all_qualifier: str = "-",
) -> str:
    """Construct a valid v=spf1 DNS TXT record string."""
    if all_qualifier not in _QUALIFIER_RESULTS:
        raise ValueError(f"Invalid SPF all qualifier: {all_qualifier!r}")

    parts = ["v=spf1"]
    if allow_a:
        parts.append("a")
    if allow_mx:
        parts.append("mx")
    for net in ip4 or []:
        ipaddress.IPv4Network(net, strict=False)
        parts.append(f"ip4:{net}")
    for net in ip6 or []:
        ipaddress.IPv6Network(net, strict=False)
        parts.append(f"ip6:{net}")
    for inc in includes or []:
        parts.append(f"include:{normalize_domain(inc)}")

    qual = "" if all_qualifier == "+" else all_qualifier
    parts.append(f"{qual}all")
    return " ".join(parts)


def validate_spf_syntax(record: str) -> tuple[bool, list[str]]:
    """Validate SPF record syntax and return (is_valid, warnings_or_errors)."""
    issues: list[str] = []
    tokens = record.strip().split()
    if not tokens or tokens[0].lower() != "v=spf1":
        return False, ["SPF record must start with 'v=spf1'."]

    lookup_count = 0
    has_all = False
    for tok in tokens[1:]:
        if "=" in tok and not tok.startswith(("+", "-", "~", "?")):
            mod, val = tok.split("=", 1)
            if mod.lower() == "redirect":
                lookup_count += 1
                if not val:
                    issues.append("Empty redirect= domain.")
            elif mod.lower() not in {"exp"}:
                issues.append(f"Unknown modifier: {tok}")
            continue

        qual = "+"
        mech = tok
        if tok[0] in _QUALIFIER_RESULTS:
            qual = tok[0]
            mech = tok[1:]
        name, _, arg = mech.partition(":")
        name_l = name.lower()

        if name_l == "all":
            has_all = True
            if qual == "+":
                issues.append("'+all' permits any IP on the internet (dangerous configuration).")
        elif name_l == "ip4":
            try:
                ipaddress.IPv4Network(arg, strict=False)
            except ValueError:
                issues.append(f"Invalid IPv4 network in '{tok}'.")
        elif name_l == "ip6":
            try:
                ipaddress.IPv6Network(arg, strict=False)
            except ValueError:
                issues.append(f"Invalid IPv6 network in '{tok}'.")
        elif name_l in {"a", "mx", "include", "ptr", "exists"}:
            lookup_count += 1
            if name_l in {"include", "exists"} and not arg:
                issues.append(f"Mechanism '{tok}' requires a domain argument.")
        else:
            issues.append(f"Unknown SPF mechanism: '{tok}'.")

    if lookup_count > MAX_DNS_LOOKUPS:
        issues.append(f"SPF exceeds RFC 7208 limit of {MAX_DNS_LOOKUPS} DNS lookups ({lookup_count}).")
    if not has_all and "redirect=" not in record.lower():
        issues.append("SPF record has no terminating 'all' mechanism or 'redirect=' modifier.")

    has_hard_error = any(
        msg.startswith(("SPF record must", "Invalid IP", "Unknown SPF", "Empty redirect", "Mechanism", "SPF exceeds"))
        for msg in issues
    )
    return not has_hard_error, issues


def evaluate_spf(
    client_ip: str,
    domain: str,
    resolver: DNSResolver,
    helo_domain: str | None = None,
) -> SPFResult:
    """Evaluate SPF for (client_ip, mail_from_domain) per RFC 7208."""
    target_domain = normalize_domain(domain or helo_domain or "")
    if not target_domain:
        return SPFResult(
            result="none",
            domain="",
            client_ip=client_ip,
            explanation="No MAIL FROM or HELO domain provided for SPF check.",
        )

    try:
        ip_obj = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return SPFResult(
            result="permerror",
            domain=target_domain,
            client_ip=client_ip,
            explanation=f"Invalid client IP address: {client_ip!r}",
        )

    state = {"lookups": 0}
    trace: list[SPFMechanismTrace] = []
    return _eval_domain_spf(ip_obj, target_domain, resolver, state, trace, set())


def _eval_domain_spf(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    domain: str,
    resolver: DNSResolver,
    state: dict[str, int],
    trace: list[SPFMechanismTrace],
    visited: set[str],
) -> SPFResult:
    if domain in visited:
        return SPFResult(
            result="permerror",
            domain=domain,
            client_ip=str(ip_obj),
            dns_lookups=state["lookups"],
            trace=trace,
            explanation=f"Circular SPF include/redirect detected for {domain}.",
        )
    visited = visited | {domain}

    txt_records = resolver.query_txt(domain)
    spf_records = [
        r for r in txt_records
        if r.strip().lower() == "v=spf1" or r.strip().lower().startswith("v=spf1 ")
    ]

    if not spf_records:
        return SPFResult(
            result="none",
            domain=domain,
            client_ip=str(ip_obj),
            dns_lookups=state["lookups"],
            trace=trace,
            explanation=f"No SPF TXT record published for {domain}.",
        )
    if len(spf_records) > 1:
        return SPFResult(
            result="permerror",
            domain=domain,
            client_ip=str(ip_obj),
            dns_lookups=state["lookups"],
            trace=trace,
            explanation=f"Multiple v=spf1 records published for {domain} (RFC 7208 violation).",
        )

    record = spf_records[0].strip()
    tokens = record.split()[1:]
    redirect_target: str | None = None

    for tok in tokens:
        if "=" in tok and not tok.startswith(("+", "-", "~", "?")):
            mod, val = tok.split("=", 1)
            if mod.lower() == "redirect":
                redirect_target = normalize_domain(val)
            continue

        qual = "+"
        mech = tok
        if tok[0] in _QUALIFIER_RESULTS:
            qual = tok[0]
            mech = tok[1:]
        qualifier_result = _QUALIFIER_RESULTS[qual]

        # Split mechanism name / optional :domain / optional /cidr
        cidr_len: int | None = None
        if "/" in mech and not mech.lower().startswith(("ip4:", "ip6:")):
            mech_part, cidr_str = mech.rsplit("/", 1)
            try:
                cidr_len = int(cidr_str)
            except ValueError:
                return _permerror(domain, ip_obj, record, state, trace, f"Invalid CIDR length in {tok}")
        else:
            mech_part = mech

        name, _, arg = mech_part.partition(":")
        name_l = name.lower()

        if name_l == "all":
            trace.append(SPFMechanismTrace(term=tok, matched=True, result=qualifier_result, detail="Terminating 'all'"))
            return SPFResult(
                result=qualifier_result,
                domain=domain,
                client_ip=str(ip_obj),
                record=record,
                dns_lookups=state["lookups"],
                trace=trace,
                explanation=f"Matched '{tok}' in {domain} SPF record -> {qualifier_result}.",
            )

        if name_l == "ip4":
            matched = _match_ip_cidr(ip_obj, arg, ipv4=True)
            if matched is None:
                return _permerror(domain, ip_obj, record, state, trace, f"Invalid IPv4 syntax in {tok}")
            trace.append(SPFMechanismTrace(term=tok, matched=matched, result=qualifier_result if matched else None))
            if matched:
                return _matched_result(domain, ip_obj, record, qualifier_result, tok, state, trace)
            continue

        if name_l == "ip6":
            matched = _match_ip_cidr(ip_obj, arg, ipv4=False)
            if matched is None:
                return _permerror(domain, ip_obj, record, state, trace, f"Invalid IPv6 syntax in {tok}")
            trace.append(SPFMechanismTrace(term=tok, matched=matched, result=qualifier_result if matched else None))
            if matched:
                return _matched_result(domain, ip_obj, record, qualifier_result, tok, state, trace)
            continue

        # DNS-consuming mechanisms below
        state["lookups"] += 1
        if state["lookups"] > MAX_DNS_LOOKUPS:
            return _permerror(
                domain, ip_obj, record, state, trace,
                f"SPF DNS lookup limit ({MAX_DNS_LOOKUPS}) exceeded at '{tok}'."
            )

        if name_l == "a":
            target = normalize_domain(arg) if arg else domain
            matched = _match_a_records(ip_obj, target, resolver, cidr_len)
            trace.append(SPFMechanismTrace(term=tok, matched=matched, result=qualifier_result if matched else None, detail=f"A/AAAA lookup for {target}"))
            if matched:
                return _matched_result(domain, ip_obj, record, qualifier_result, tok, state, trace)

        elif name_l == "mx":
            target = normalize_domain(arg) if arg else domain
            matched = _match_mx_records(ip_obj, target, resolver, cidr_len)
            trace.append(SPFMechanismTrace(term=tok, matched=matched, result=qualifier_result if matched else None, detail=f"MX lookup for {target}"))
            if matched:
                return _matched_result(domain, ip_obj, record, qualifier_result, tok, state, trace)

        elif name_l == "include":
            if not arg:
                return _permerror(domain, ip_obj, record, state, trace, f"Missing domain in '{tok}'")
            inc_domain = normalize_domain(arg)
            sub_res = _eval_domain_spf(ip_obj, inc_domain, resolver, state, trace, visited)
            if sub_res.result == "permerror":
                return sub_res
            if sub_res.result == "temperror":
                return SPFResult(
                    result="temperror",
                    domain=domain,
                    client_ip=str(ip_obj),
                    record=record,
                    dns_lookups=state["lookups"],
                    trace=trace,
                    explanation=f"Temporary error evaluating include:{inc_domain}.",
                )
            matched = sub_res.result == "pass"
            trace.append(SPFMechanismTrace(term=tok, matched=matched, result=qualifier_result if matched else None, detail=f"include:{inc_domain} -> {sub_res.result}"))
            if matched:
                return _matched_result(domain, ip_obj, record, qualifier_result, tok, state, trace)

        elif name_l == "exists":
            if not arg:
                return _permerror(domain, ip_obj, record, state, trace, f"Missing domain in '{tok}'")
            matched = bool(resolver.query_a(normalize_domain(arg)))
            trace.append(SPFMechanismTrace(term=tok, matched=matched, result=qualifier_result if matched else None))
            if matched:
                return _matched_result(domain, ip_obj, record, qualifier_result, tok, state, trace)

        elif name_l == "ptr":
            # RFC 7208 discourages ptr; treated as non-matching in local evaluator
            trace.append(SPFMechanismTrace(term=tok, matched=False, detail="PTR discouraged by RFC 7208"))
        else:
            return _permerror(domain, ip_obj, record, state, trace, f"Unknown SPF mechanism: '{tok}'")

    if redirect_target:
        state["lookups"] += 1
        if state["lookups"] > MAX_DNS_LOOKUPS:
            return _permerror(
                domain, ip_obj, record, state, trace,
                f"SPF DNS lookup limit ({MAX_DNS_LOOKUPS}) exceeded at 'redirect={redirect_target}'."
            )
        trace.append(SPFMechanismTrace(term=f"redirect={redirect_target}", matched=True, detail="Redirecting evaluation"))
        redir_res = _eval_domain_spf(ip_obj, redirect_target, resolver, state, trace, visited)
        if redir_res.result == "none":
            return _permerror(domain, ip_obj, record, state, trace, f"Redirect target {redirect_target} has no SPF record.")
        return redir_res

    return SPFResult(
        result="neutral",
        domain=domain,
        client_ip=str(ip_obj),
        record=record,
        dns_lookups=state["lookups"],
        trace=trace,
        explanation=f"No SPF mechanism matched {client_ip} in {domain}; default neutral.",
    )


def _match_ip_cidr(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    cidr_str: str,
    ipv4: bool,
) -> bool | None:
    try:
        net = ipaddress.IPv4Network(cidr_str, strict=False) if ipv4 else ipaddress.IPv6Network(cidr_str, strict=False)
    except ValueError:
        return None
    return ip_obj.version == net.version and ip_obj in net


def _match_a_records(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    domain: str,
    resolver: DNSResolver,
    cidr_len: int | None,
) -> bool:
    if ip_obj.version == 4:
        candidates = resolver.query_a(domain)
        prefix = cidr_len if cidr_len is not None else 32
        for addr in candidates:
            try:
                net = ipaddress.IPv4Network(f"{addr}/{prefix}", strict=False)
                if ip_obj in net:
                    return True
            except ValueError:
                continue
    else:
        candidates = resolver.query_aaaa(domain)
        prefix = cidr_len if cidr_len is not None else 128
        for addr in candidates:
            try:
                net = ipaddress.IPv6Network(f"{addr}/{prefix}", strict=False)
                if ip_obj in net:
                    return True
            except ValueError:
                continue
    return False


def _match_mx_records(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    domain: str,
    resolver: DNSResolver,
    cidr_len: int | None,
) -> bool:
    for _, mx_host in resolver.query_mx(domain)[:10]:
        if _match_a_records(ip_obj, mx_host, resolver, cidr_len):
            return True
    return False


def _matched_result(
    domain: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    record: str,
    result: str,
    term: str,
    state: dict[str, int],
    trace: list[SPFMechanismTrace],
) -> SPFResult:
    return SPFResult(
        result=result,
        domain=domain,
        client_ip=str(ip_obj),
        record=record,
        dns_lookups=state["lookups"],
        trace=trace,
        explanation=f"Client IP {ip_obj} matched '{term}' for {domain} -> {result}.",
    )


def _permerror(
    domain: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    record: str | None,
    state: dict[str, int],
    trace: list[SPFMechanismTrace],
    reason: str,
) -> SPFResult:
    return SPFResult(
        result="permerror",
        domain=domain,
        client_ip=str(ip_obj),
        record=record,
        dns_lookups=state["lookups"],
        trace=trace,
        explanation=reason,
    )
