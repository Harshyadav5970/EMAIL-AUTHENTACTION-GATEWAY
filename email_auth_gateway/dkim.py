"""RFC 6376 DomainKeys Identified Mail (DKIM) key management, signing, and verification."""

from __future__ import annotations

import base64
import hashlib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from .crypto_rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    generate_rsa_keypair,
    sign_pkcs1_v15,
    verify_pkcs1_v15,
)
from .dns_resolver import DNSResolver, normalize_domain

DEFAULT_SIGNED_HEADERS = [
    "from",
    "to",
    "subject",
    "date",
    "message-id",
    "mime-version",
    "content-type",
]


@dataclass
class DKIMKeyRecord:
    """Published DKIM key record metadata."""

    domain: str
    selector: str
    public_key: RSAPublicKey
    dns_name: str
    dns_txt_value: str
    fingerprint_sha256: str


@dataclass
class DKIMSignatureResult:
    """Verification outcome for a single DKIM-Signature header."""

    result: str  # pass, fail, permerror, temperror, none
    domain: str = ""
    selector: str = ""
    algorithm: str = ""
    canonicalization: str = ""
    body_hash_valid: bool = False
    signature_valid: bool = False
    signed_headers: list[str] = field(default_factory=list)
    detail: str = ""


def build_dkim_dns_record(public_key: RSAPublicKey, testing: bool = False, strict: bool = False) -> str:
    """Format an RFC 6376 DKIM TXT record value."""
    parts = ["v=DKIM1", "k=rsa"]
    flags = []
    if testing:
        flags.append("y")
    if strict:
        flags.append("s")
    if flags:
        parts.append(f"t={':'.join(flags)}")
    parts.append(f"p={public_key.to_dkim_p_tag()}")
    return "; ".join(parts)


def generate_dkim_keys(
    domain: str,
    selector: str,
    bits: int = 2048,
    output_dir: str | Path | None = None,
    strict: bool = False,
) -> tuple[RSAPrivateKey, DKIMKeyRecord]:
    """Generate an RSA DKIM key pair and optionally persist PEM/TXT artifacts."""
    norm_domain = normalize_domain(domain)
    norm_selector = normalize_domain(selector)
    priv = generate_rsa_keypair(bits=bits)
    pub = priv.public_key
    dns_name = f"{norm_selector}._domainkey.{norm_domain}"
    dns_txt = build_dkim_dns_record(pub, strict=strict)

    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{norm_selector}.{norm_domain}.private.pem").write_text(priv.to_pem(), encoding="utf-8")
        (out / f"{norm_selector}.{norm_domain}.public.pem").write_text(pub.to_pem(), encoding="utf-8")
        (out / f"{norm_selector}.{norm_domain}.dns.txt").write_text(
            f"{dns_name}. 3600 IN TXT \"{dns_txt}\"\n", encoding="utf-8"
        )

    record = DKIMKeyRecord(
        domain=norm_domain,
        selector=norm_selector,
        public_key=pub,
        dns_name=dns_name,
        dns_txt_value=dns_txt,
        fingerprint_sha256=pub.fingerprint_sha256(),
    )
    return priv, record


def sign_email(
    raw_email: bytes | str,
    domain: str,
    selector: str,
    private_key: RSAPrivateKey,
    headers_to_sign: list[str] | None = None,
    canonicalization: str = "relaxed/relaxed",
    timestamp: int | None = None,
) -> bytes:
    """Sign an RFC 5322 email message and prepend a DKIM-Signature header."""
    raw_bytes = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
    raw_crlf = _normalize_crlf(raw_bytes)
    header_lines, body = _split_raw_message(raw_crlf)

    hdr_canon, body_canon = _parse_canon(canonicalization)
    canon_body = _canonicalize_body(body, body_canon)
    bh_b64 = base64.b64encode(hashlib.sha256(canon_body).digest()).decode("ascii")

    # Select headers present in the message (preserving order)
    wanted = [h.lower() for h in (headers_to_sign or DEFAULT_SIGNED_HEADERS)]
    present_names = {name.lower() for name, _ in header_lines}
    selected_h = [h for h in wanted if h in present_names]
    if "from" not in selected_h and "from" in present_names:
        selected_h.insert(0, "from")
    if not selected_h:
        raise ValueError("Cannot DKIM-sign message without any signable headers (e.g. From)")

    ts = int(time.time()) if timestamp is None else int(timestamp)
    norm_domain = normalize_domain(domain)
    norm_selector = normalize_domain(selector)

    dkim_stub = (
        f"DKIM-Signature: v=1; a=rsa-sha256; c={hdr_canon}/{body_canon};\r\n"
        f"\td={norm_domain}; s={norm_selector}; t={ts};\r\n"
        f"\th={':'.join(selected_h)};\r\n"
        f"\tbh={bh_b64};\r\n"
        f"\tb="
    )

    signed_blob = _build_signing_input(header_lines, selected_h, dkim_stub, hdr_canon)
    sig_bytes = sign_pkcs1_v15(private_key, signed_blob, hash_alg="sha256")
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    folded_sig = _fold_b64(sig_b64, width=64)

    dkim_header = f"{dkim_stub}{folded_sig}\r\n".encode("ascii")

    return dkim_header + raw_crlf


def verify_dkim(raw_email: bytes | str, resolver: DNSResolver) -> list[DKIMSignatureResult]:
    """Verify all DKIM-Signature headers in a raw email message."""
    raw_bytes = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
    raw_crlf = _normalize_crlf(raw_bytes)
    header_lines, body = _split_raw_message(raw_crlf)

    dkim_headers = [raw_line for name, raw_line in header_lines if name.lower() == "dkim-signature"]
    if not dkim_headers:
        return [DKIMSignatureResult(result="none", detail="No DKIM-Signature header present.")]

    results: list[DKIMSignatureResult] = []
    for raw_dkim in dkim_headers:
        results.append(_verify_single_dkim(raw_dkim, header_lines, body, resolver))
    return results


def parse_dkim_tags(header_value: str) -> dict[str, str]:
    """Parse semicolon-delimited DKIM tag=value pairs."""
    tags: dict[str, str] = {}
    for part in header_value.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    return tags


def _verify_single_dkim(
    raw_dkim_line: bytes,
    header_lines: list[tuple[str, bytes]],
    body: bytes,
    resolver: DNSResolver,
) -> DKIMSignatureResult:
    decoded = raw_dkim_line.decode("utf-8", errors="replace")
    _, _, hdr_val = decoded.partition(":")
    tags = parse_dkim_tags(hdr_val)

    domain = normalize_domain(tags.get("d", ""))
    selector = normalize_domain(tags.get("s", ""))
    alg = tags.get("a", "rsa-sha256").lower()
    canon = tags.get("c", "simple/simple").lower()
    bh_tag = "".join(tags.get("bh", "").split())
    b_tag = "".join(tags.get("b", "").split())
    h_tag = [h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()]

    if tags.get("v") != "1" or not domain or not selector or not bh_tag or not b_tag or not h_tag:
        return DKIMSignatureResult(
            result="permerror",
            domain=domain,
            selector=selector,
            algorithm=alg,
            canonicalization=canon,
            signed_headers=h_tag,
            detail="Malformed DKIM-Signature header: missing required tag (v, d, s, h, bh, or b).",
        )

    if alg not in {"rsa-sha256", "rsa-sha1"}:
        return DKIMSignatureResult(
            result="permerror",
            domain=domain,
            selector=selector,
            algorithm=alg,
            canonicalization=canon,
            signed_headers=h_tag,
            detail=f"Unsupported DKIM algorithm '{alg}'.",
        )
    hash_alg = "sha256" if alg == "rsa-sha256" else "sha1"

    try:
        hdr_canon, body_canon = _parse_canon(canon)
    except ValueError as exc:
        return DKIMSignatureResult(
            result="permerror",
            domain=domain,
            selector=selector,
            algorithm=alg,
            canonicalization=canon,
            signed_headers=h_tag,
            detail=str(exc),
        )

    # Query DNS <selector>._domainkey.<domain>
    dkim_fqdn = f"{selector}._domainkey.{domain}"
    txt_records = resolver.query_txt(dkim_fqdn)
    if not txt_records:
        return DKIMSignatureResult(
            result="permerror",
            domain=domain,
            selector=selector,
            algorithm=alg,
            canonicalization=canon,
            signed_headers=h_tag,
            detail=f"No DKIM public key TXT record found at {dkim_fqdn}.",
        )

    key_tags = parse_dkim_tags(txt_records[0])
    p_val = key_tags.get("p", "")
    if not p_val.strip():
        return DKIMSignatureResult(
            result="fail",
            domain=domain,
            selector=selector,
            algorithm=alg,
            canonicalization=canon,
            signed_headers=h_tag,
            detail=f"DKIM key at {dkim_fqdn} is revoked (empty p= tag).",
        )

    try:
        public_key = RSAPublicKey.from_dkim_p_tag(p_val)
    except Exception as exc:
        return DKIMSignatureResult(
            result="permerror",
            domain=domain,
            selector=selector,
            algorithm=alg,
            canonicalization=canon,
            signed_headers=h_tag,
            detail=f"Invalid DKIM public key in DNS at {dkim_fqdn}: {exc}",
        )

    # Check body hash
    canon_body = _canonicalize_body(body, body_canon)
    if "l" in tags:
        try:
            body_len = int(tags["l"])
            canon_body = canon_body[:body_len]
        except ValueError:
            return DKIMSignatureResult(
                result="permerror",
                domain=domain,
                selector=selector,
                algorithm=alg,
                canonicalization=canon,
                signed_headers=h_tag,
                detail="Invalid l= body length tag.",
            )

    computed_bh = base64.b64encode(hashlib.new(hash_alg, canon_body).digest()).decode("ascii")
    body_ok = computed_bh == bh_tag

    # Reconstruct DKIM-Signature header with b= value cleared (preserving whitespace/tags)
    dkim_for_verify = _strip_b_value(decoded)
    signing_input = _build_signing_input(header_lines, h_tag, dkim_for_verify, hdr_canon)

    try:
        sig_bytes = base64.b64decode(b_tag, validate=True)
        sig_ok = verify_pkcs1_v15(public_key, signing_input, sig_bytes, hash_alg=hash_alg)
    except Exception:
        sig_ok = False

    if body_ok and sig_ok:
        return DKIMSignatureResult(
            result="pass",
            domain=domain,
            selector=selector,
            algorithm=alg,
            canonicalization=f"{hdr_canon}/{body_canon}",
            body_hash_valid=True,
            signature_valid=True,
            signed_headers=h_tag,
            detail=f"DKIM signature verified ({alg}, d={domain}, s={selector}).",
        )

    reasons = []
    if not body_ok:
        reasons.append("body hash (bh=) mismatch — message body was modified")
    if not sig_ok:
        reasons.append("cryptographic signature (b=) verification failed")
    return DKIMSignatureResult(
        result="fail",
        domain=domain,
        selector=selector,
        algorithm=alg,
        canonicalization=f"{hdr_canon}/{body_canon}",
        body_hash_valid=body_ok,
        signature_valid=sig_ok,
        signed_headers=h_tag,
        detail="DKIM verification failed: " + "; ".join(reasons) + ".",
    )


# ---------------------------------------------------------------------------
# RFC 6376 Canonicalization & Message Helpers
# ---------------------------------------------------------------------------

def _normalize_crlf(raw: bytes) -> bytes:
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(b"\n", b"\r\n")


def _split_raw_message(raw_crlf: bytes) -> tuple[list[tuple[str, bytes]], bytes]:
    if b"\r\n\r\n" in raw_crlf:
        hdr_block, body = raw_crlf.split(b"\r\n\r\n", 1)
    elif raw_crlf.endswith(b"\r\n"):
        hdr_block, body = raw_crlf[:-2], b""
    else:
        hdr_block, body = raw_crlf, b""

    lines = hdr_block.split(b"\r\n") if hdr_block else []
    unfolded_headers: list[bytes] = []
    for line in lines:
        if line.startswith((b" ", b"\t")) and unfolded_headers:
            unfolded_headers[-1] = unfolded_headers[-1] + b"\r\n" + line
        else:
            unfolded_headers.append(line)

    parsed: list[tuple[str, bytes]] = []
    for hdr in unfolded_headers:
        if b":" in hdr:
            name = hdr.split(b":", 1)[0].decode("ascii", errors="replace").strip()
            parsed.append((name, hdr))
    return parsed, body


def _parse_canon(canon: str) -> tuple[str, str]:
    parts = canon.lower().split("/")
    hdr = parts[0] if parts[0] else "simple"
    body = parts[1] if len(parts) > 1 and parts[1] else "simple"
    if hdr not in {"simple", "relaxed"} or body not in {"simple", "relaxed"}:
        raise ValueError(f"Unsupported DKIM canonicalization: {canon!r}")
    return hdr, body


def _canonicalize_header(raw_header: bytes, mode: str) -> bytes:
    if mode == "simple":
        return raw_header
    # RFC 6376 Section 3.4.2 relaxed header canonicalization
    name_b, _, val_b = raw_header.partition(b":")
    name = name_b.decode("latin-1").strip().lower()
    val = val_b.decode("latin-1")
    # Unfold CRLF + WSP
    val = re.sub(r"\r\n[ \t]+", " ", val)
    # Reduce runs of WSP to single SP and strip leading/trailing WSP
    val = re.sub(r"[ \t]+", " ", val).strip(" \t")
    return f"{name}:{val}".encode("latin-1")


def _canonicalize_body(body: bytes, mode: str) -> bytes:
    if mode == "simple":
        if not body:
            return b"\r\n"
        lines = body.split(b"\r\n")
        while lines and lines[-1] == b"":
            lines.pop()
        if not lines:
            return b"\r\n"
        return b"\r\n".join(lines) + b"\r\n"

    # Relaxed body canonicalization (RFC 6376 Section 3.4.4)
    if not body:
        return b""
    lines = body.split(b"\r\n")
    canon_lines: list[bytes] = []
    for line in lines:
        # Ignore whitespace at end of line; reduce internal WSP sequences to single SP
        text = line.decode("latin-1").rstrip(" \t")
        text = re.sub(r"[ \t]+", " ", text)
        canon_lines.append(text.encode("latin-1"))

    while canon_lines and canon_lines[-1] == b"":
        canon_lines.pop()

    if not canon_lines:
        return b""
    return b"\r\n".join(canon_lines) + b"\r\n"


def _build_signing_input(
    header_lines: list[tuple[str, bytes]],
    signed_header_names: list[str],
    dkim_header_without_b: str,
    hdr_canon: str,
) -> bytes:
    # RFC 6376 Section 5.4.2: consume matching headers from bottom up when repeated
    used_indices: set[int] = set()
    chunks: list[bytes] = []

    for wanted in signed_header_names:
        w_lower = wanted.lower()
        for idx in range(len(header_lines) - 1, -1, -1):
            if idx in used_indices:
                continue
            if header_lines[idx][0].lower() == w_lower:
                used_indices.add(idx)
                chunks.append(_canonicalize_header(header_lines[idx][1], hdr_canon) + b"\r\n")
                break

    # Append DKIM-Signature with empty b= and NO trailing CRLF
    dkim_bytes = dkim_header_without_b.rstrip("\r\n").encode("latin-1")
    chunks.append(_canonicalize_header(dkim_bytes, hdr_canon))
    return b"".join(chunks)


def _strip_b_value(dkim_header_text: str) -> str:
    """Replace the b=<signature> value in a DKIM-Signature header with empty b=."""
    # Match either '; b=...' or 'b=...' followed by ';' or end of string
    return re.sub(
        r"([;\s]b\s*=\s*)[^;]*",
        r"\1",
        dkim_header_text,
        count=1,
        flags=re.IGNORECASE,
    )


def _fold_b64(b64_text: str, width: int = 64) -> str:
    if len(b64_text) <= width:
        return b64_text
    lines = [b64_text[i : i + width] for i in range(0, len(b64_text), width)]
    return "\r\n\t ".join(lines)
