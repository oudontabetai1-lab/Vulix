import unittest

import httpx

from tests.fixtures.header_matrix_app import SAFE_HEADERS, create_app
from wscan.passive_alerts import evaluate_envelopes


class HeaderMatrixFixtureTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.transport = httpx.ASGITransport(app=create_app())
        self.client = httpx.AsyncClient(
            transport=self.transport,
            base_url="http://header-matrix.test",
            follow_redirects=False,
        )

    async def asyncTearDown(self):
        await self.client.aclose()

    async def test_safe_page_has_all_required_security_headers(self):
        resp = await self.client.get("/safe")

        self.assertEqual(resp.status_code, 200)
        for header, expected in SAFE_HEADERS.items():
            self.assertEqual(resp.headers[header.lower()], expected)

    async def test_missing_page_removes_only_permissions_policy(self):
        resp = await self.client.get("/missing")

        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("permissions-policy", resp.headers)
        for header, expected in SAFE_HEADERS.items():
            if header == "Permissions-Policy":
                continue
            self.assertEqual(resp.headers[header.lower()], expected)

    async def test_unsafe_csp_keeps_header_but_allows_inline_script(self):
        resp = await self.client.get("/unsafe-csp")

        self.assertEqual(resp.status_code, 200)
        self.assertIn("'unsafe-inline'", resp.headers["content-security-policy"])
        self.assertEqual(resp.headers["strict-transport-security"], SAFE_HEADERS["Strict-Transport-Security"])

    async def test_short_hsts_keeps_header_with_low_max_age(self):
        resp = await self.client.get("/short-hsts")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["strict-transport-security"], "max-age=60")
        self.assertEqual(resp.headers["content-security-policy"], SAFE_HEADERS["Content-Security-Policy"])

    async def test_passive_alerts_reuse_fixture_header_decisions(self):
        """既存 safe twin と3危険ケースを Alert 変換で確認する。"""
        alerts_by_path = {}
        for path in ("/safe", "/missing", "/unsafe-csp", "/short-hsts"):
            response = await self.client.get(path)
            envelope = {
                "schema_version": "1.0", "capture_id": path,
                "protocol_supported": True, "scope": {"allowed": True},
                "capture_status": {"state": "captured"},
                "http": {"url": f"https://header-matrix.test{path}", "status": response.status_code,
                         "method": "GET", "response_headers": dict(response.headers),
                         "response_content_type": response.headers.get("content-type"),
                         "response_body_preview": response.text},
            }
            alerts_by_path[path] = {a["rule_id"] for a in evaluate_envelopes([envelope])["alerts"]}
        self.assertEqual(alerts_by_path["/safe"], set())
        self.assertIn("missing_permissions-policy", alerts_by_path["/missing"])
        self.assertIn("security_header_unsafe_csp", alerts_by_path["/unsafe-csp"])
        self.assertIn("security_header_short_hsts", alerts_by_path["/short-hsts"])


if __name__ == "__main__":
    unittest.main()
