"""Integration tests for HeaderAnalyzer, EmailAuthGateway, Web API, and CLI."""

import json
import threading
import unittest
import urllib.request

from email_auth_gateway.cli import main as cli_main
from email_auth_gateway.gateway import create_demo_gateway
from email_auth_gateway.web_app import create_server


class TestGatewayWebAndCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gw = create_demo_gateway()
        cls.server, cls.ctx = create_server(host="127.0.0.1", port=0, gateway=cls.gw)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path: str) -> tuple[int, str]:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}") as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post_json(self, path: str, payload: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_gateway_sign_verify_and_promote_reject(self) -> None:
        signed = self.gw.build_and_sign_email(
            from_addr="security@example-corp.org",
            to_addr="user@trusted-partner.net",
            subject="Gateway Signed Test",
            body="All checks should pass.",
        )
        ok_res = self.gw.inspect_inbound(
            signed, client_ip="203.0.113.10", mail_from="security@example-corp.org"
        )
        report = ok_res["report"]
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["spf"]["result"], "pass")
        self.assertEqual(report["dkim"][0]["result"], "pass")
        self.assertEqual(report["dmarc"]["result"], "pass")
        self.assertIn("Authentication-Results:", ok_res["stamped_email"])

        # RUA XML export contains recorded event
        rua_xml = self.gw.generate_rua_xml("example-corp.org")
        self.assertIn("<feedback>", rua_xml)
        self.assertIn("203.0.113.10", rua_xml)

    def test_web_ui_and_api_endpoints(self) -> None:
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("Email Authentication Gateway", html)

        _, samples_raw = self._get("/api/samples")
        samples = json.loads(samples_raw)["samples"]
        self.assertGreaterEqual(len(samples), 4)

        legit = next(s for s in samples if s["id"] == "legit_signed")
        res = self._post_json(
            "/api/analyze",
            {
                "raw_email": legit["raw_email"],
                "client_ip": legit["client_ip"],
                "mail_from": legit["mail_from"],
            },
        )
        self.assertEqual(res["report"]["verdict"], "PASS")

        tampered = next(s for s in samples if s["id"] == "tampered_body")
        res_tamp = self._post_json(
            "/api/analyze",
            {
                "raw_email": tampered["raw_email"],
                "client_ip": tampered["client_ip"],
                "mail_from": tampered["mail_from"],
            },
        )
        self.assertEqual(res_tamp["report"]["dkim"][0]["result"], "fail")

        # Promote DMARC to reject via API and verify spoofed simulation returns REJECT
        pol_res = self._post_json(
            "/api/dmarc/policy",
            {"domain": "example-corp.org", "policy": "reject", "adkim": "s", "aspf": "s", "pct": 100},
        )
        self.assertIn("p=reject", pol_res["dmarc_record"])

        sim_attack = self._post_json(
            "/api/simulate",
            {
                "from_addr": "ceo@example-corp.org",
                "mail_from": "attacker@evil.xyz",
                "client_ip": "192.0.2.200",
                "sign_with_dkim": False,
            },
        )
        self.assertEqual(sim_attack["report"]["verdict"], "REJECT")

    def test_cli_demo_and_verify(self) -> None:
        self.assertEqual(cli_main(["demo"]), 0)
        self.assertEqual(
            cli_main(["verify", "--input", "samples/spoofed_phish.eml", "--json"]),
            0,
        )


if __name__ == "__main__":
    unittest.main()
