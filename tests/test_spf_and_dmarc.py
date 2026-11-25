"""Tests for RFC 7208 SPF and RFC 7489 DMARC engines."""

import unittest

from email_auth_gateway.dkim import DKIMSignatureResult
from email_auth_gateway.dmarc import (
    build_dmarc_record,
    domains_align,
    evaluate_dmarc,
    evaluate_rollout_readiness,
    get_organizational_domain,
)
from email_auth_gateway.dns_resolver import DNSZoneStore
from email_auth_gateway.spf import build_spf_record, evaluate_spf, validate_spf_syntax


class TestSPFAndDMARC(unittest.TestCase):
    def setUp(self) -> None:
        self.zone = DNSZoneStore()
        self.zone.set_txt(
            "example-corp.org",
            build_spf_record(
                ip4=["203.0.113.10/32", "198.51.100.0/24"],
                includes=["_spf.partner.co.uk"],
                allow_mx=True,
                all_qualifier="-",
            ),
        )
        self.zone.set_mx("example-corp.org", [(10, "mail.example-corp.org")])
        self.zone.set_a("mail.example-corp.org", ["203.0.113.20"])
        self.zone.set_txt("_spf.partner.co.uk", "v=spf1 ip4:192.0.2.0/24 -all")

    def test_spf_cidr_mx_include_and_fail(self) -> None:
        self.assertEqual(evaluate_spf("203.0.113.10", "example-corp.org", self.zone).result, "pass")
        self.assertEqual(evaluate_spf("198.51.100.77", "example-corp.org", self.zone).result, "pass")
        self.assertEqual(evaluate_spf("203.0.113.20", "example-corp.org", self.zone).result, "pass")
        self.assertEqual(evaluate_spf("192.0.2.44", "example-corp.org", self.zone).result, "pass")
        self.assertEqual(evaluate_spf("192.0.99.1", "example-corp.org", self.zone).result, "fail")

    def test_spf_10_lookup_limit_permerror(self) -> None:
        # Chain 12 includes -> exceeds RFC 7208 max 10 DNS lookups
        for i in range(12):
            nxt = f"include:d{i+1}.example.net " if i < 11 else ""
            self.zone.set_txt(f"d{i}.example.net", f"v=spf1 {nxt}-all")
        res = evaluate_spf("192.0.2.1", "d0.example.net", self.zone)
        self.assertEqual(res.result, "permerror")
        self.assertGreater(res.dns_lookups, 10)

        ok, issues = validate_spf_syntax("v=spf1 +all")
        self.assertTrue(ok)
        self.assertTrue(any("+all" in msg for msg in issues))

    def test_dmarc_organizational_domain_and_alignment(self) -> None:
        self.assertEqual(get_organizational_domain("mail.alerts.example-corp.org"), "example-corp.org")
        self.assertEqual(get_organizational_domain("smtp.partner.co.uk"), "partner.co.uk")
        self.assertTrue(domains_align("mail.example-corp.org", "example-corp.org", mode="r"))
        self.assertFalse(domains_align("mail.example-corp.org", "example-corp.org", mode="s"))

    def test_dmarc_monitoring_to_reject_lifecycle(self) -> None:
        # Initially p=none (monitoring)
        self.zone.set_txt("_dmarc.example-corp.org", build_dmarc_record(policy="none", adkim="r", aspf="r"))
        spf_fail = evaluate_spf("192.0.99.1", "example-corp.org", self.zone)
        dmarc_mon = evaluate_dmarc("example-corp.org", spf_fail, [], self.zone)
        self.assertEqual(dmarc_mon.result, "fail")
        self.assertEqual(dmarc_mon.disposition, "none")

        # Promote to p=reject with strict alignment
        self.zone.set_txt("_dmarc.example-corp.org", build_dmarc_record(policy="reject", adkim="s", aspf="s"))
        dmarc_enf = evaluate_dmarc("example-corp.org", spf_fail, [], self.zone)
        self.assertEqual(dmarc_enf.result, "fail")
        self.assertEqual(dmarc_enf.disposition, "reject")

        # Subdomain alignment passes under relaxed DKIM, fails under strict DKIM
        dkim_sub = [DKIMSignatureResult(result="pass", domain="mail.example-corp.org", selector="s1")]
        dmarc_strict_fail = evaluate_dmarc("example-corp.org", spf_fail, dkim_sub, self.zone)
        self.assertEqual(dmarc_strict_fail.result, "fail")
        self.assertEqual(dmarc_strict_fail.disposition, "reject")

        # Rollout readiness assessment
        ready = evaluate_rollout_readiness({"total": 100, "dmarc_pass": 99, "spf_aligned": 95, "dkim_aligned": 99})
        self.assertEqual(ready["recommended_policy"], "reject")


if __name__ == "__main__":
    unittest.main()
