"""Tests for pure-Python RSA cryptography, PEM/DER encoding, and DKIM signing."""

import unittest

from email_auth_gateway.crypto_rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    generate_rsa_keypair,
    sign_pkcs1_v15,
    verify_pkcs1_v15,
)
from email_auth_gateway.dkim import build_dkim_dns_record, sign_email, verify_dkim
from email_auth_gateway.dns_resolver import DNSZoneStore


class TestRSACryptoAndDKIM(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.priv_2048 = generate_rsa_keypair(bits=2048)

    def test_rsa_2048_pem_roundtrip_and_signature(self) -> None:
        self.assertEqual(self.priv_2048.key_bits, 2048)
        pem_priv = self.priv_2048.to_pem(pkcs8=True)
        pem_pub = self.priv_2048.public_key.to_pem()
        p_tag = self.priv_2048.public_key.to_dkim_p_tag()

        loaded_priv = RSAPrivateKey.from_pem(pem_priv)
        loaded_pub = RSAPublicKey.from_pem(pem_pub)
        loaded_from_dkim = RSAPublicKey.from_dkim_p_tag(p_tag)

        msg = b"DKIM canonicalized header and body test payload"
        sig = sign_pkcs1_v15(loaded_priv, msg, hash_alg="sha256")
        self.assertTrue(verify_pkcs1_v15(loaded_pub, msg, sig, hash_alg="sha256"))
        self.assertTrue(verify_pkcs1_v15(loaded_from_dkim, msg, sig, hash_alg="sha256"))
        self.assertFalse(verify_pkcs1_v15(loaded_pub, msg + b"x", sig, hash_alg="sha256"))

    def test_dkim_sign_verify_relaxed_and_tamper_detection(self) -> None:
        zone = DNSZoneStore()
        dns_txt = build_dkim_dns_record(self.priv_2048.public_key)
        zone.set_txt("s2026._domainkey.example-corp.org", dns_txt)

        raw_email = (
            b"From: Security <security@example-corp.org>\r\n"
            b"To: user@trusted-partner.net\r\n"
            b"Subject:   Important   Update  \r\n"
            b"Date: Wed, 25 Nov 2026 10:00:00 +0000\r\n"
            b"Message-ID: <msg1@example-corp.org>\r\n"
            b"\r\n"
            b"Hello   world  \r\n"
            b"Line two.\r\n\r\n"
        )

        signed = sign_email(
            raw_email,
            domain="example-corp.org",
            selector="s2026",
            private_key=self.priv_2048,
            canonicalization="relaxed/relaxed",
            timestamp=1795600000,
        )
        results = verify_dkim(signed, zone)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].result, "pass")
        self.assertTrue(results[0].body_hash_valid)
        self.assertTrue(results[0].signature_valid)

        # Modify body -> bh= must fail
        tampered_body = signed.replace(b"Line two.", b"Line two - tampered.")
        res_bad_body = verify_dkim(tampered_body, zone)
        self.assertEqual(res_bad_body[0].result, "fail")
        self.assertFalse(res_bad_body[0].body_hash_valid)

        # Modify signed Subject header -> b= signature must fail even though body hash matches
        tampered_hdr = signed.replace(b"Important   Update", b"Urgent Wire Transfer")
        res_bad_hdr = verify_dkim(tampered_hdr, zone)
        self.assertEqual(res_bad_hdr[0].result, "fail")
        self.assertTrue(res_bad_hdr[0].body_hash_valid)
        self.assertFalse(res_bad_hdr[0].signature_valid)

    def test_dkim_simple_canonicalization_and_revoked_key(self) -> None:
        zone = DNSZoneStore()
        zone.set_txt("s1._domainkey.example.org", build_dkim_dns_record(self.priv_2048.public_key))
        raw = b"From: a@example.org\r\nSubject: Simple\r\n\r\nBody\r\n"
        signed = sign_email(raw, "example.org", "s1", self.priv_2048, canonicalization="simple/simple")
        self.assertEqual(verify_dkim(signed, zone)[0].result, "pass")

        # Revoke key by publishing empty p=
        zone.set_txt("s1._domainkey.example.org", "v=DKIM1; k=rsa; p=")
        self.assertEqual(verify_dkim(signed, zone)[0].result, "fail")


if __name__ == "__main__":
    unittest.main()
