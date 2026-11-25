"""Pluggable DNS resolution layer for SPF, DKIM, and DMARC.

Supports:
1. Local authoritative zone store (for controlled lab testing, zone file export,
   and deterministic automated verification).
2. Live DNS-over-HTTPS (DoH via Cloudflare/Google JSON DNS API) for inspecting
   real external domains when requested.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol


class DNSResolver(Protocol):
    """Protocol implemented by local and live DNS resolvers."""

    def query_txt(self, domain: str) -> list[str]: ...
    def query_a(self, domain: str) -> list[str]: ...
    def query_aaaa(self, domain: str) -> list[str]: ...
    def query_mx(self, domain: str) -> list[tuple[int, str]]: ...


def normalize_domain(domain: str) -> str:
    """Normalize a DNS domain name to lowercase without trailing dot."""
    return domain.strip().rstrip(".").lower()


@dataclass
class DNSZoneStore:
    """In-memory and JSON-serializable authoritative DNS record store."""

    txt_records: dict[str, list[str]] = field(default_factory=dict)
    a_records: dict[str, list[str]] = field(default_factory=dict)
    aaaa_records: dict[str, list[str]] = field(default_factory=dict)
    mx_records: dict[str, list[tuple[int, str]]] = field(default_factory=dict)

    def set_txt(self, name: str, value: str, append: bool = False) -> None:
        key = normalize_domain(name)
        if append and key in self.txt_records:
            if value not in self.txt_records[key]:
                self.txt_records[key].append(value)
        else:
            self.txt_records[key] = [value]

    def set_a(self, name: str, ips: list[str]) -> None:
        self.a_records[normalize_domain(name)] = list(ips)

    def set_aaaa(self, name: str, ips: list[str]) -> None:
        self.aaaa_records[normalize_domain(name)] = list(ips)

    def set_mx(self, name: str, mx_list: list[tuple[int, str]]) -> None:
        self.mx_records[normalize_domain(name)] = [
            (int(prio), normalize_domain(host)) for prio, host in mx_list
        ]

    def query_txt(self, domain: str) -> list[str]:
        return list(self.txt_records.get(normalize_domain(domain), []))

    def query_a(self, domain: str) -> list[str]:
        return list(self.a_records.get(normalize_domain(domain), []))

    def query_aaaa(self, domain: str) -> list[str]:
        return list(self.aaaa_records.get(normalize_domain(domain), []))

    def query_mx(self, domain: str) -> list[tuple[int, str]]:
        return sorted(self.mx_records.get(normalize_domain(domain), []))

    def to_dict(self) -> dict:
        return {
            "txt": self.txt_records,
            "a": self.a_records,
            "aaaa": self.aaaa_records,
            "mx": {k: [[p, h] for p, h in v] for k, v in self.mx_records.items()},
        }

    @classmethod
    def from_dict(cls, data: dict) -> DNSZoneStore:
        return cls(
            txt_records={normalize_domain(k): list(v) for k, v in data.get("txt", {}).items()},
            a_records={normalize_domain(k): list(v) for k, v in data.get("a", {}).items()},
            aaaa_records={normalize_domain(k): list(v) for k, v in data.get("aaaa", {}).items()},
            mx_records={
                normalize_domain(k): [(int(item[0]), normalize_domain(item[1])) for item in v]
                for k, v in data.get("mx", {}).items()
            },
        )

    def save_json(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def load_json(cls, path: str | Path) -> DNSZoneStore:
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def export_bind_zone(self, origin: str, ttl: int = 3600) -> str:
        """Render BIND-compatible zone records for a domain and its subdomains."""
        origin_norm = normalize_domain(origin)
        lines = [
            f"$ORIGIN {origin_norm}.",
            f"$TTL {ttl}",
            "",
        ]

        def rel_name(fqdn: str) -> str:
            if fqdn == origin_norm:
                return "@"
            suffix = "." + origin_norm
            if fqdn.endswith(suffix):
                return fqdn[: -len(suffix)]
            return f"{fqdn}."

        for host, ips in sorted(self.a_records.items()):
            if host == origin_norm or host.endswith("." + origin_norm):
                for ip in ips:
                    lines.append(f"{rel_name(host):<28} {ttl} IN A     {ip}")

        for host, ips in sorted(self.aaaa_records.items()):
            if host == origin_norm or host.endswith("." + origin_norm):
                for ip in ips:
                    lines.append(f"{rel_name(host):<28} {ttl} IN AAAA  {ip}")

        for host, mxs in sorted(self.mx_records.items()):
            if host == origin_norm or host.endswith("." + origin_norm):
                for prio, target in mxs:
                    lines.append(f"{rel_name(host):<28} {ttl} IN MX    {prio} {target}.")

        for host, txts in sorted(self.txt_records.items()):
            if host == origin_norm or host.endswith("." + origin_norm):
                for txt in txts:
                    formatted = _format_bind_txt(txt)
                    lines.append(f"{rel_name(host):<28} {ttl} IN TXT   {formatted}")

        return "\n".join(lines) + "\n"


def _format_bind_txt(value: str) -> str:
    """Split TXT values >255 chars into RFC 1035 / BIND quoted strings."""
    if len(value) <= 255:
        return f'"{value}"'
    chunks = [f'"{value[i : i + 255]}"' for i in range(0, len(value), 255)]
    return "( " + " ".join(chunks) + " )"


class LiveDoHDNSResolver:
    """Live DNS-over-HTTPS resolver using Cloudflare / Google JSON DNS endpoints."""

    def __init__(self, endpoint: str = "https://cloudflare-dns.com/dns-query", timeout: float = 4.0):
        self.endpoint = endpoint
        self.timeout = timeout

    def _query(self, domain: str, rtype: str) -> list[dict]:
        qname = normalize_domain(domain)
        url = f"{self.endpoint}?name={urllib.parse.quote(qname)}&type={urllib.parse.quote(rtype)}"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": "EmailAuthGateway/1.0"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return payload.get("Answer", [])

    def query_txt(self, domain: str) -> list[str]:
        answers = self._query(domain, "TXT")
        results: list[str] = []
        for ans in answers:
            if ans.get("type") == 16 and "data" in ans:
                raw = ans["data"].strip()
                # DoH JSON returns concatenated quoted strings like '"v=DKIM1;..." "part2"'
                if raw.startswith('"') and raw.endswith('"'):
                    parts = [p.strip('"') for p in raw.split('" "')]
                    raw = "".join(parts)
                results.append(raw)
        return results

    def query_a(self, domain: str) -> list[str]:
        return [a["data"] for a in self._query(domain, "A") if a.get("type") == 1 and "data" in a]

    def query_aaaa(self, domain: str) -> list[str]:
        return [a["data"] for a in self._query(domain, "AAAA") if a.get("type") == 28 and "data" in a]

    def query_mx(self, domain: str) -> list[tuple[int, str]]:
        mxs: list[tuple[int, str]] = []
        for ans in self._query(domain, "MX"):
            if ans.get("type") == 15 and "data" in ans:
                parts = ans["data"].split(None, 1)
                if len(parts) == 2:
                    mxs.append((int(parts[0]), normalize_domain(parts[1])))
        return sorted(mxs)


class HybridDNSResolver:
    """Checks the local zone store first, optionally falling back to live DoH."""

    def __init__(self, local_store: DNSZoneStore, allow_live_fallback: bool = False):
        self.local = local_store
        self.allow_live_fallback = allow_live_fallback
        self.live = LiveDoHDNSResolver() if allow_live_fallback else None

    def query_txt(self, domain: str) -> list[str]:
        res = self.local.query_txt(domain)
        if not res and self.live:
            try:
                return self.live.query_txt(domain)
            except Exception:
                return []
        return res

    def query_a(self, domain: str) -> list[str]:
        res = self.local.query_a(domain)
        if not res and self.live:
            try:
                return self.live.query_a(domain)
            except Exception:
                return []
        return res

    def query_aaaa(self, domain: str) -> list[str]:
        res = self.local.query_aaaa(domain)
        if not res and self.live:
            try:
                return self.live.query_aaaa(domain)
            except Exception:
                return []
        return res

    def query_mx(self, domain: str) -> list[tuple[int, str]]:
        res = self.local.query_mx(domain)
        if not res and self.live:
            try:
                return self.live.query_mx(domain)
            except Exception:
                return []
        return res
