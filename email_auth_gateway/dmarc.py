"""RFC 7489 Domain-based Message Authentication, Reporting, and Conformance (DMARC)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .dkim import DKIMSignatureResult
from .dns_resolver import DNSResolver, normalize_domain
from .spf import SPFResult

# Common two-level public suffixes for accurate organizational domain extraction
_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.in", "org.in", "net.in", "gov.in", "ac.in",
    "com.br", "org.br", "net.br", "co.nz", "co.za",
    "com.sg", "com.mx", "com.cn", "org.cn",
}


@dataclass
class DMARCPolicy:
    """Parsed RFC 7489 DMARC record."""

    domain: str
    raw_record: str
    p: str = "none"          # none, quarantine, reject
    sp: str | None = None    # subdomain policy
    adkim: str = "r"         # r (relaxed) or s (strict)
    aspf: str = "r"          # r (relaxed) or s (strict)
    pct: int = 100
    rua: list[str] = field(default_factory=list)
    ruf: list[str] = field(default_factory=list)
    fo: str = "0"
    ri: int = 86400


@dataclass
class DMARCResult:
    """Outcome of a DMARC evaluation including SPF/DKIM alignment details."""

    result: str               # pass, fail, none, permerror
    disposition: str          # none, quarantine, reject
    from_domain: str
    policy: DMARCPolicy | None = None
    spf_aligned: bool = False
    dkim_aligned: bool = False
    spf_alignment_detail: str = ""
    dkim_alignment_detail: str = ""
    explanation: str = ""


def get_organizational_domain(domain: str) -> str:
    """Determine the RFC 7489 organizational domain (registrable domain)."""
    d = normalize_domain(domain)
    if not d:
        return ""
    labels = [lbl for lbl in d.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def domains_align(domain_a: str, domain_b: str, mode: str = "r") -> bool:
    """Check strict ('s') or relaxed ('r') identifier alignment."""
    a = normalize_domain(domain_a)
    b = normalize_domain(domain_b)
    if not a or not b:
        return False
    if mode.lower() == "s":
        return a == b
    return get_organizational_domain(a) == get_organizational_domain(b)


def build_dmarc_record(
    policy: str = "none",
    subdomain_policy: str | None = None,
    adkim: str = "r",
    aspf: str = "r",
    pct: int = 100,
    rua: list[str] | None = None,
    ruf: list[str] | None = None,
    fo: str = "0",
) -> str:
    """Build a standard v=DMARC1 DNS TXT record string."""
    p = policy.lower()
    if p not in {"none", "quarantine", "reject"}:
        raise ValueError(f"Invalid DMARC p= policy: {policy!r}")
    if subdomain_policy and subdomain_policy.lower() not in {"none", "quarantine", "reject"}:
        raise ValueError(f"Invalid DMARC sp= policy: {subdomain_policy!r}")
    if adkim.lower() not in {"r", "s"} or aspf.lower() not in {"r", "s"}:
        raise ValueError("DMARC adkim and aspf must be 'r' or 's'")
    if not (0 <= pct <= 100):
        raise ValueError("DMARC pct must be between 0 and 100")

    parts = ["v=DMARC1", f"p={p}"]
    if subdomain_policy:
        parts.append(f"sp={subdomain_policy.lower()}")
    parts.append(f"adkim={adkim.lower()}")
    parts.append(f"aspf={aspf.lower()}")
    if pct != 100:
        parts.append(f"pct={pct}")
    if rua:
        formatted = ",".join(addr if addr.startswith("mailto:") else f"mailto:{addr}" for addr in rua)
        parts.append(f"rua={formatted}")
    if ruf:
        formatted = ",".join(addr if addr.startswith("mailto:") else f"mailto:{addr}" for addr in ruf)
        parts.append(f"ruf={formatted}")
    if fo != "0":
        parts.append(f"fo={fo}")
    return "; ".join(parts)


def parse_dmarc_record(domain: str, record: str) -> DMARCPolicy:
    """Parse a v=DMARC1 TXT record into a DMARCPolicy object."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    if tags.get("v") != "DMARC1":
        raise ValueError("Not a valid v=DMARC1 record")
    p = tags.get("p", "").lower()
    if p not in {"none", "quarantine", "reject"}:
        raise ValueError(f"Invalid DMARC p= tag: {p!r}")

    sp = tags.get("sp", "").lower() or None
    if sp and sp not in {"none", "quarantine", "reject"}:
        sp = None

    adkim = tags.get("adkim", "r").lower()
    aspf = tags.get("aspf", "r").lower()
    if adkim not in {"r", "s"}:
        adkim = "r"
    if aspf not in {"r", "s"}:
        aspf = "r"

    try:
        pct = max(0, min(100, int(tags.get("pct", "100"))))
    except ValueError:
        pct = 100

    try:
        ri = int(tags.get("ri", "86400"))
    except ValueError:
        ri = 86400

    rua = [a.strip() for a in tags.get("rua", "").split(",") if a.strip()]
    ruf = [a.strip() for a in tags.get("ruf", "").split(",") if a.strip()]

    return DMARCPolicy(
        domain=normalize_domain(domain),
        raw_record=record,
        p=p,
        sp=sp,
        adkim=adkim,
        aspf=aspf,
        pct=pct,
        rua=rua,
        ruf=ruf,
        fo=tags.get("fo", "0"),
        ri=ri,
    )


def lookup_dmarc_policy(from_domain: str, resolver: DNSResolver) -> DMARCPolicy | None:
    """Look up _dmarc.<from_domain>, falling back to _dmarc.<org_domain> per RFC 7489."""
    norm = normalize_domain(from_domain)
    if not norm:
        return None

    candidates = [norm]
    org = get_organizational_domain(norm)
    if org and org != norm:
        candidates.append(org)

    for candidate in candidates:
        txts = resolver.query_txt(f"_dmarc.{candidate}")
        dmarc_txts = [t for t in txts if t.strip().startswith("v=DMARC1")]
        if len(dmarc_txts) == 1:
            try:
                return parse_dmarc_record(candidate, dmarc_txts[0])
            except ValueError:
                return None
        if len(dmarc_txts) > 1:
            return None
    return None


def evaluate_dmarc(
    from_domain: str,
    spf_result: SPFResult,
    dkim_results: list[DKIMSignatureResult],
    resolver: DNSResolver,
    sample_key: str | None = None,
) -> DMARCResult:
    """Evaluate DMARC alignment and determine final message disposition."""
    norm_from = normalize_domain(from_domain)
    if not norm_from:
        return DMARCResult(
            result="permerror",
            disposition="none",
            from_domain="",
            explanation="Missing RFC 5322 From domain.",
        )

    policy = lookup_dmarc_policy(norm_from, resolver)
    adkim = policy.adkim if policy else "r"
    aspf = policy.aspf if policy else "r"

    # SPF alignment requires SPF == pass AND aligned MAIL FROM domain
    spf_domain = normalize_domain(spf_result.domain)
    spf_domain_aligned = bool(spf_domain) and domains_align(spf_domain, norm_from, mode=aspf)
    spf_aligned = (spf_result.result == "pass") and spf_domain_aligned
    if spf_result.result != "pass":
        spf_detail = f"SPF result is '{spf_result.result}' (must be 'pass' to align)."
    elif spf_domain_aligned:
        spf_detail = f"SPF passed and MAIL FROM '{spf_domain}' aligns ({'strict' if aspf == 's' else 'relaxed'}) with From '{norm_from}'."
    else:
        spf_detail = f"SPF passed for '{spf_domain}', but it does NOT align ({'strict' if aspf == 's' else 'relaxed'}) with From '{norm_from}'."

    # DKIM alignment requires at least one DKIM == pass AND aligned d= domain
    dkim_aligned = False
    dkim_detail = "No valid DKIM signature present."
    for dkim in dkim_results:
        if dkim.result == "pass":
            if domains_align(dkim.domain, norm_from, mode=adkim):
                dkim_aligned = True
                dkim_detail = f"DKIM passed (d={dkim.domain}, s={dkim.selector}) and aligns ({'strict' if adkim == 's' else 'relaxed'}) with From '{norm_from}'."
                break
            else:
                dkim_detail = f"DKIM passed (d={dkim.domain}), but d= does NOT align with From '{norm_from}'."
        elif dkim.result != "none":
            dkim_detail = f"DKIM signature for d={dkim.domain} resulted in '{dkim.result}'."

    if policy is None:
        passed = spf_aligned or dkim_aligned
        return DMARCResult(
            result="none",
            disposition="none",
            from_domain=norm_from,
            policy=None,
            spf_aligned=spf_aligned,
            dkim_aligned=dkim_aligned,
            spf_alignment_detail=spf_detail,
            dkim_alignment_detail=dkim_detail,
            explanation=(
                f"No DMARC policy published for {norm_from}. "
                f"Alignment status: SPF={'aligned' if spf_aligned else 'unaligned'}, "
                f"DKIM={'aligned' if dkim_aligned else 'unaligned'}."
            ),
        )

    if spf_aligned or dkim_aligned:
        return DMARCResult(
            result="pass",
            disposition="none",
            from_domain=norm_from,
            policy=policy,
            spf_aligned=spf_aligned,
            dkim_aligned=dkim_aligned,
            spf_alignment_detail=spf_detail,
            dkim_alignment_detail=dkim_detail,
            explanation=f"DMARC passed under policy p={policy.p} (SPF aligned={spf_aligned}, DKIM aligned={dkim_aligned}).",
        )

    # DMARC failed: apply p= or sp= and pct=
    is_subdomain = norm_from != policy.domain
    target_policy = (policy.sp or policy.p) if is_subdomain else policy.p

    apply_policy = True
    if policy.pct < 100:
        seed = sample_key or f"{norm_from}:{spf_domain}"
        bucket = int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8], 16) % 100
        apply_policy = bucket < policy.pct

    disposition = target_policy if apply_policy else "none"
    mode_note = "monitoring only (p=none)" if target_policy == "none" else f"enforcing {disposition}"
    if not apply_policy:
        mode_note = f"sampled out by pct={policy.pct}% (monitored as none)"

    return DMARCResult(
        result="fail",
        disposition=disposition,
        from_domain=norm_from,
        policy=policy,
        spf_aligned=False,
        dkim_aligned=False,
        spf_alignment_detail=spf_detail,
        dkim_alignment_detail=dkim_detail,
        explanation=f"DMARC failed (neither SPF nor DKIM aligned); policy={target_policy}, {mode_note}.",
    )


def evaluate_rollout_readiness(stats: dict[str, int]) -> dict:
    """Assess DMARC monitoring telemetry and recommend transition from p=none -> quarantine -> reject."""
    total = max(0, int(stats.get("total", 0)))
    dmarc_pass = max(0, int(stats.get("dmarc_pass", 0)))
    spf_aligned = max(0, int(stats.get("spf_aligned", 0)))
    dkim_aligned = max(0, int(stats.get("dkim_aligned", 0)))

    if total == 0:
        return {
            "total": 0,
            "pass_rate": 0.0,
            "recommended_policy": "none",
            "ready_to_enforce": False,
            "rationale": "Collect monitoring telemetry under p=none before enforcing.",
        }

    pass_rate = round((dmarc_pass / total) * 100.0, 2)
    if pass_rate >= 98.0 and total >= 10:
        rec = "reject"
        ready = True
        rationale = f"{pass_rate}% of messages pass DMARC alignment. Safe to enforce p=reject."
    elif pass_rate >= 90.0:
        rec = "quarantine"
        ready = True
        rationale = f"{pass_rate}% alignment achieved. Promote to p=quarantine (e.g. pct=25 -> 100) before p=reject."
    else:
        rec = "none"
        ready = False
        rationale = f"Only {pass_rate}% alignment. Remain in p=none monitoring and fix unaligned senders first."

    return {
        "total": total,
        "dmarc_pass": dmarc_pass,
        "spf_aligned": spf_aligned,
        "dkim_aligned": dkim_aligned,
        "pass_rate": pass_rate,
        "recommended_policy": rec,
        "ready_to_enforce": ready,
        "rationale": rationale,
    }
