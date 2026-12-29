"""Tests for the crawl graph snapshot API and pure projection function."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan.crawl_graph import (
    SCHEMA_VERSION,
    determine_completeness,
    generate_node_id,
    normalize_node_kind,
    project_crawl_graph,
)
from wscan.monitor import MonitorServer


class CrawlGraphProjectionTests(unittest.TestCase):
    """Unit tests for the pure projection function (no I/O)."""

    def test_deterministic_ids(self):
        """Test that node IDs are derived deterministically and stably."""
        url_a = "http://example.com/items?category=books"
        url_b = "http://example.com/login"

        id1 = generate_node_id("page", url_a)
        id2 = generate_node_id("page", url_a)
        self.assertEqual(id1, id2)
        self.assertTrue(id1.startswith("page_"))

        # Form and param IDs are also deterministic
        form_id1 = generate_node_id("form", url_b, "0")
        form_id2 = generate_node_id("form", url_b, "0")
        self.assertEqual(form_id1, form_id2)
        self.assertTrue(form_id1.startswith("form_"))

        param_id1 = generate_node_id("param", url_a, "query:category")
        param_id2 = generate_node_id("param", url_a, "query:category")
        self.assertEqual(param_id1, param_id2)
        self.assertTrue(param_id1.startswith("param_"))

        # Reordering inputs produces identical node IDs in the projected graph
        data1 = {
            "page_graph": {
                url_a: {"depth": 0, "forms": 0, "params": 1},
                url_b: {"depth": 1, "parent": url_a, "forms": 1, "params": 0},
            }
        }
        data2 = {
            "page_graph": {
                url_b: {"depth": 1, "parent": url_a, "forms": 1, "params": 0},
                url_a: {"depth": 0, "forms": 0, "params": 1},
            }
        }
        proj1 = project_crawl_graph(data1)
        proj2 = project_crawl_graph(data2)
        self.assertEqual(
            [n["id"] for n in proj1["nodes"]],
            [n["id"] for n in proj2["nodes"]],
        )
        self.assertEqual(proj1["edges"], proj2["edges"])

    def test_redaction_userinfo_and_query_secrets(self):
        """Test that user credentials, secret query params, and tokens are redacted."""
        raw_url = "http://admin:super_secret_pw@example.com/dashboard?token=tok_123456&client_secret=s3cr3t#access_token=frag_token_789"
        data = {
            "target_url": raw_url,
            "page_graph": {
                raw_url: {
                    "depth": 0,
                    "forms": 1,
                    "params": 2,
                }
            },
            "pages": [
                {
                    "url": raw_url,
                    "depth": 0,
                    "forms": 1,
                    "params": 2,
                    "param_names": ["token", "client_secret"],
                    "form_details": [
                        {
                            "action": raw_url,
                            "method": "post",
                            "fields": [{"name": "password", "type": "password"}],
                        }
                    ],
                }
            ],
            "findings": [
                {
                    "id": "f-1",
                    "url": raw_url,
                    "field_name": "token",
                    "check_type": "xss",
                    "severity": "high",
                }
            ],
        }
        proj = project_crawl_graph(data)

        # Target URL redacted
        self.assertNotIn("super_secret_pw", proj["target_url"])
        self.assertNotIn("tok_123456", proj["target_url"])
        self.assertNotIn("s3cr3t", proj["target_url"])
        self.assertNotIn("frag_token_789", proj["target_url"])
        self.assertIn("<redacted>@", proj["target_url"])
        self.assertIn("token=<redacted>", proj["target_url"])

        # Nodes redaction
        for node in proj["nodes"]:
            url_str = node.get("url", "")
            self.assertNotIn("super_secret_pw", url_str)
            self.assertNotIn("tok_123456", url_str)
            self.assertNotIn("s3cr3t", url_str)
            self.assertNotIn("frag_token_789", url_str)

            for act in node.get("actions", []):
                self.assertNotIn("super_secret_pw", act.get("action", ""))
                self.assertNotIn("tok_123456", act.get("action", ""))

            for f_ref in node.get("findings", []):
                self.assertNotIn("super_secret_pw", f_ref.get("url", ""))
                self.assertNotIn("tok_123456", f_ref.get("url", ""))

    def test_completeness_states(self):
        """Test completeness transitions: partial, unknown, and complete."""
        # 1. In-progress -> partial
        proj_prog = project_crawl_graph({
            "status": "scanning",
            "phase": "crawl",
            "nodes": [{"kind": "page", "url": "http://example.com"}],
        })
        self.assertEqual(proj_prog["completeness"], "partial")
        self.assertIn("scan_in_progress", proj_prog["completeness_reasons"])

        # 2. Aborted -> partial
        proj_abort = project_crawl_graph({
            "status": "aborted",
            "aborted": True,
            "nodes": [{"kind": "page", "url": "http://example.com"}],
        })
        self.assertEqual(proj_abort["completeness"], "partial")
        self.assertIn("scan_aborted", proj_abort["completeness_reasons"])

        # 3. Gaps present -> partial
        proj_gaps = project_crawl_graph({
            "status": "done",
            "scan_gaps": [{"url": "http://example.com/err"}],
            "nodes": [{"kind": "page", "url": "http://example.com"}],
        })
        self.assertEqual(proj_gaps["completeness"], "partial")
        self.assertIn("scan_gaps_present", proj_gaps["completeness_reasons"])

        # 4. Truncation detected -> partial
        proj_trunc = project_crawl_graph({
            "status": "done",
            "truncation_counts": {"unit_key_1": 2},
            "nodes": [{"kind": "page", "url": "http://example.com"}],
        })
        self.assertEqual(proj_trunc["completeness"], "partial")
        self.assertIn("truncation_detected", proj_trunc["completeness_reasons"])

        # 5. Idle -> unknown
        proj_idle = project_crawl_graph({
            "status": "idle",
            "nodes": [{"kind": "page", "url": "http://example.com"}],
        })
        self.assertEqual(proj_idle["completeness"], "unknown")
        self.assertIn("scan_idle", proj_idle["completeness_reasons"])

        # 6. Complete -> complete
        proj_done = project_crawl_graph({
            "status": "done",
            "nodes": [{"kind": "page", "url": "http://example.com"}],
        })
        self.assertEqual(proj_done["completeness"], "complete")
        self.assertIn("scan_completed", proj_done["completeness_reasons"])

    def test_unknown_node_kinds_preserved_as_unknown(self):
        """Test that arbitrary or unclassified node kinds are preserved as 'unknown'."""
        self.assertEqual(normalize_node_kind("websocket"), "unknown")
        self.assertEqual(normalize_node_kind("custom_service"), "unknown")
        self.assertEqual(normalize_node_kind("PAGE"), "page")
        self.assertEqual(normalize_node_kind("FORM"), "form")
        self.assertEqual(normalize_node_kind("PARAM"), "param")

        data = {
            "status": "done",
            "nodes": [
                {
                    "id": "ws-1",
                    "kind": "websocket_endpoint",
                    "url": "ws://example.com/socket",
                    "label": "Live Socket",
                    "metadata": {"protocol": "json"},
                },
                {
                    "id": "page-1",
                    "kind": "page",
                    "url": "http://example.com/home",
                },
            ],
            "edges": [
                {"source": "page-1", "target": "ws-1", "kind": "connects_to"},
            ],
        }
        proj = project_crawl_graph(data)
        kinds = {n["kind"] for n in proj["nodes"]}
        self.assertIn("unknown", kinds)
        self.assertIn("page", kinds)
        self.assertEqual(proj["summary"]["unknown_count"], 1)

        # Unknown node attributes are retained and ID is in the unknown_ namespace
        unk_node = next(n for n in proj["nodes"] if n["kind"] == "unknown")
        self.assertTrue(unk_node["id"].startswith("unknown_"))
        self.assertEqual(unk_node["metadata"].get("original_kind"), "websocket_endpoint")
        self.assertEqual(unk_node["metadata"].get("protocol"), "json")

    def test_empty_scan(self):
        """Test that an empty scan produces a well-formed projection schema."""
        proj = project_crawl_graph({})
        self.assertEqual(proj["version"], SCHEMA_VERSION)
        self.assertEqual(proj["scan_id"], "")
        self.assertEqual(proj["target_url"], "")
        self.assertEqual(proj["completeness"], "unknown")
        self.assertIn("empty_scan", proj["completeness_reasons"])
        self.assertEqual(proj["nodes"], [])
        self.assertEqual(proj["edges"], [])
        self.assertEqual(proj["summary"]["total_nodes"], 0)
        self.assertEqual(proj["summary"]["pages_count"], 0)
        self.assertEqual(proj["summary"]["forms_count"], 0)
        self.assertEqual(proj["summary"]["params_count"], 0)
        self.assertEqual(proj["summary"]["unknown_count"], 0)
        self.assertEqual(proj["summary"]["total_edges"], 0)
        self.assertEqual(proj["summary"]["findings_count"], 0)


class CrawlGraphApiTests(unittest.TestCase):
    """Integration tests for the HTTP crawl graph endpoints and authentication."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self._orig_base = monitor_mod.OUTPUT_BASE
        monitor_mod.OUTPUT_BASE = self.tmp
        self.token = "auth_token_for_tests"
        self.srv = MonitorServer(port=0, auth_token=self.token)
        self.client = TestClient(self.srv.app)
        self.auth_headers = {"Authorization": f"Bearer {self.token}"}

    def tearDown(self):
        monitor_mod.OUTPUT_BASE = self._orig_base

    def test_auth_enforced_on_endpoints(self):
        """Verify that requests without token receive 401."""
        res1 = self.client.get("/api/v1/scan/crawl-graph")
        self.assertEqual(res1.status_code, 401)

        res2 = self.client.get("/api/v1/scans/test_scan_id/crawl-graph")
        self.assertEqual(res2.status_code, 401)

    def test_active_scan_crawl_graph_endpoint(self):
        """Verify /api/v1/scan/crawl-graph returns live scan projection."""
        self.srv.api_scan_id = "live_scan_001"
        self.srv.api_target = "http://example.com/test"
        self.srv.api_scan_status = "scanning"
        self.srv.api_phase = "crawl"
        self.srv._scan_page_graph["http://example.com/test"] = {
            "depth": 0,
            "forms": 1,
            "inputs": 1,
            "params": 0,
        }

        res = self.client.get("/api/v1/scan/crawl-graph", headers=self.auth_headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["scan_id"], "live_scan_001")
        self.assertEqual(data["completeness"], "partial")
        self.assertIn("scan_in_progress", data["completeness_reasons"])
        self.assertEqual(len(data["nodes"]), 1)
        self.assertEqual(data["nodes"][0]["url"], "http://example.com/test")

    def test_historical_scan_crawl_graph_endpoint(self):
        """Verify /api/v1/scans/{scan_id}/crawl-graph loads and projects saved scan data."""
        import json

        scan_dir = self.tmp / "scan_hist_001"
        scan_dir.mkdir(parents=True, exist_ok=True)

        evidence = {
            "target": "http://history.example.com",
            "status": "done",
            "visited_urls": [
                "http://history.example.com/",
                "http://history.example.com/about",
            ],
            "findings": [
                {
                    "id": "f_1",
                    "url": "http://history.example.com/about",
                    "field_name": "q",
                    "check_type": "xss",
                    "severity": "medium",
                }
            ],
            "attack_plans": [
                {
                    "url": "http://history.example.com/about",
                    "page_purpose": "About company",
                    "fields": [{"name": "q"}],
                }
            ],
        }
        (scan_dir / "evidence.json").write_text(json.dumps(evidence), encoding="utf-8")

        res = self.client.get("/api/v1/scans/scan_hist_001/crawl-graph", headers=self.auth_headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["scan_id"], "scan_hist_001")
        self.assertEqual(data["completeness"], "complete")
        self.assertEqual(data["summary"]["pages_count"], 2)

        about_node = next(n for n in data["nodes"] if n["url"] == "http://history.example.com/about")
        self.assertEqual(len(about_node["findings"]), 1)
        self.assertEqual(about_node["findings"][0]["check_type"], "xss")

    def test_nonexistent_scan_id_returns_404(self):
        """Verify that requesting a missing scan returns 404."""
        res = self.client.get("/api/v1/scans/nonexistent_scan_xyz/crawl-graph", headers=self.auth_headers)
        self.assertEqual(res.status_code, 404)
        self.assertEqual(res.json(), {"error": "not found"})

    def test_historical_scan_crawl_graph_findings_absent_backward_compatibility(self):
        """Verify data['findings'] defaults to [] and findings_available is preserved when absent."""
        import json

        scan_dir = self.tmp / "scan_findings_absent"
        scan_dir.mkdir(parents=True, exist_ok=True)

        evidence = {
            "target": "http://history.example.com",
            "status": "done",
            "findings_available": False,
            "visited_urls": ["http://history.example.com/"],
        }
        (scan_dir / "evidence.json").write_text(json.dumps(evidence), encoding="utf-8")

        loaded = self.srv._load_crawl_graph_data_from_dir(scan_dir, "scan_findings_absent")
        self.assertEqual(loaded["findings"], [])
        self.assertIs(loaded["findings_available"], False)

        res = self.client.get("/api/v1/scans/scan_findings_absent/crawl-graph", headers=self.auth_headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["scan_id"], "scan_findings_absent")
        for node in data["nodes"]:
            self.assertFalse(node.get("findings_available", True))

    def test_broken_urls_redacted_while_preserving_distinct_nodes_edges_and_findings(self):
        """壊れた URL の userinfo を隠し、別々の node ID・辺・Finding 紐付けを保つ。"""
        import json

        url_a = "http://a.test //u:MARKER_A&x=1@x.test"
        url_b = "http://b.test //u:MARKER_B&x=1@y.test"
        url_ftp = "ftp:///u:MARKER_FTP x@h.test"
        url_emb = "http://h.test/r?next=http://u:MARKER_EMB@evil.test/"
        url_ok = "http://example.test/ok?q=1"
        data = {
            "scan_id": "scan_broken_graph",
            "status": "done",
            "target_url": url_a,
            "page_graph": {
                url_a: {"depth": 0, "forms": 0, "params": 0, "via": {"href": url_ftp}},
                url_b: {"depth": 1, "parent": url_a, "forms": 0, "params": 0},
                url_ok: {"depth": 1, "parent": url_a, "forms": 0, "params": 0},
            },
            "pages": [
                {
                    "url": url_a,
                    "depth": 0,
                    "forms": 1,
                    "params": 0,
                    "form_details": [
                        {"action": url_ftp, "method": "post", "fields": [{"name": "q", "type": "text"}]}
                    ],
                }
            ],
            "visited_urls": [url_emb],
            "nodes": [{"kind": "custom_kind", "url": url_ftp, "label": url_ftp}],
            "findings": [
                {"id": "f_a", "url": url_a, "field_name": "q", "check_type": "xss", "severity": "high"},
                {"id": "f_b", "url": url_b, "field_name": "p", "check_type": "sqli", "severity": "medium"},
            ],
        }
        proj = project_crawl_graph(data)
        dumped = json.dumps(proj, ensure_ascii=False)
        for marker in ("MARKER_A", "MARKER_B", "MARKER_FTP", "MARKER_EMB"):
            self.assertNotIn(marker, dumped)

        self.assertEqual(proj["target_url"], "[redacted-url]")
        id_a = generate_node_id("page", url_a)
        id_b = generate_node_id("page", url_b)
        id_ok = generate_node_id("page", url_ok)
        self.assertNotEqual(id_a, id_b)

        by_id = {n["id"]: n for n in proj["nodes"]}
        self.assertIn(id_a, by_id)
        self.assertIn(id_b, by_id)
        self.assertEqual(by_id[id_a]["url"], "[redacted-url]")
        self.assertEqual(by_id[id_a]["label"], "[redacted-url]")
        self.assertEqual(by_id[id_b]["url"], "[redacted-url]")
        self.assertEqual(by_id[id_b]["label"], "[redacted-url]")
        self.assertEqual(by_id[id_ok]["url"], url_ok)

        # 辺と Finding の対応付けが別々のまま保たれる
        edges = {(e["source"], e["target"], e["kind"]) for e in proj["edges"]}
        self.assertIn((id_a, id_b, "navigates_to"), edges)
        self.assertIn((id_a, id_ok, "navigates_to"), edges)
        self.assertEqual([f["id"] for f in by_id[id_a]["findings"]], ["f_a"])
        self.assertEqual([f["id"] for f in by_id[id_b]["findings"]], ["f_b"])
        self.assertEqual(by_id[id_a]["findings"][0]["url"], "[redacted-url]")
        self.assertEqual(by_id[id_b]["findings"][0]["url"], "[redacted-url]")

        # 埋め込み userinfo は <redacted>@ になり、整った URL はそのまま
        id_emb = generate_node_id("page", url_emb)
        self.assertEqual(by_id[id_emb]["url"], "http://h.test/r?next=http://<redacted>@evil.test/")

    def test_report_page_flow_html_redacts_broken_and_userinfo_urls(self):
        """HTML レポートの保存される page_graph が壊れた URL や userinfo を出さない。"""
        from wscan.report import ReportGenerator

        url_a = "http://a.test //u:MARKER_RPT_A&x=1@x.test"
        url_ftp = "ftp:///u:MARKER_RPT_FTP x@h.test"
        url_ok = "http://example.test/ok"
        html = ReportGenerator(self.tmp)._build_page_flow_html(
            {
                url_a: {"parent": "", "depth": 0, "forms": 0, "inputs": 0, "params": 0},
                url_ftp: {"parent": url_a, "depth": 1, "forms": 0, "inputs": 0, "params": 0},
                url_ok: {"parent": "", "depth": 0, "forms": 0, "inputs": 0, "params": 0},
            },
            {url_a: 1},
        )
        self.assertNotIn("MARKER_RPT_A", html)
        self.assertNotIn("MARKER_RPT_FTP", html)
        self.assertIn("[redacted-url]", html)
        self.assertIn(url_ok, html)

    def test_report_page_flow_html_unique_nodes_parents_and_cycle_guard(self):
        """R1: 伏せた後の URL が重なる親子・兄弟・壊れた URL・循環親でも node が一意で自参照・循環しない。"""
        import json
        import re
        from wscan.report import ReportGenerator

        rg = ReportGenerator(self.tmp)
        base = "http://h.test"

        def parse_nodes(graph):
            html = rg._build_page_flow_html(graph, {})
            m = re.search(r"var RPT_SM_NODES = (\[.*?\]);", html, re.DOTALL)
            self.assertIsNotNone(m)
            return json.loads(m.group(1)), html

        cases = [
            (
                "token_parent_child",
                {
                    f"{base}/": {"parent": "", "depth": 0},
                    f"{base}/a?token=TOK1": {"parent": f"{base}/", "depth": 1},
                    f"{base}/a?token=TOK2": {"parent": f"{base}/a?token=TOK1", "depth": 2},
                },
                ("TOK1", "TOK2"),
                True,
            ),
            (
                "userinfo_parent_child",
                {
                    f"{base}/": {"parent": "", "depth": 0},
                    "http://u:PW1@h.test/x": {"parent": f"{base}/", "depth": 1},
                    "http://u:PW2@h.test/x": {"parent": "http://u:PW1@h.test/x", "depth": 2},
                },
                ("PW1", "PW2"),
                True,
            ),
            (
                "token_siblings",
                {
                    f"{base}/": {"parent": "", "depth": 0},
                    f"{base}/a?token=SIB1": {"parent": f"{base}/", "depth": 1},
                    f"{base}/a?token=SIB2": {"parent": f"{base}/", "depth": 1},
                },
                ("SIB1", "SIB2"),
                False,
            ),
            (
                "broken_parent_child",
                {
                    f"{base}/": {"parent": "", "depth": 0},
                    "http:////u:BR1@h.test/x": {"parent": f"{base}/", "depth": 1},
                    "http:////u:BR2@h.test/y": {"parent": "http:////u:BR1@h.test/x", "depth": 2},
                },
                ("BR1", "BR2"),
                True,
            ),
        ]
        for label, graph, markers, check_chain in cases:
            nodes, html = parse_nodes(graph)
            self.assertEqual(len(nodes), len(graph), label)
            urls = [n["url"] for n in nodes]
            self.assertEqual(len(set(urls)), len(nodes), label)
            for n in nodes:
                self.assertNotEqual(n["url"], n["parent"], (label, n))
            for mk in markers:
                self.assertNotIn(mk, html, label)
            if check_chain:
                # 親が 1 番目の伏せ字ノードを指していること
                self.assertEqual(nodes[1]["parent"], nodes[0]["url"], label)
                self.assertEqual(nodes[2]["parent"], nodes[1]["url"], label)

        # 自参照・2 ノード循環・循環へ入る尾のノード（どの順でも閉路が切れ、尾の親は保たれる）
        cyc_nodes, _ = parse_nodes({
            f"{base}/self": {"parent": f"{base}/self", "depth": 0},
            f"{base}/tail": {"parent": f"{base}/a", "depth": 2},
            f"{base}/a": {"parent": f"{base}/b", "depth": 0},
            f"{base}/b": {"parent": f"{base}/a", "depth": 1},
        })
        self.assertEqual(len(cyc_nodes), 4)
        by_u = {n["url"]: n["parent"] for n in cyc_nodes}
        self.assertEqual(by_u[f"{base}/tail"], f"{base}/a")
        for start in by_u:
            seen = set()
            cur = start
            while cur and cur in by_u:
                self.assertNotIn(cur, seen)
                seen.add(cur)
                cur = by_u[cur]

        # followup 4: 番号付きノードの href は番号無し伏せ字 URL、壊れた URL は href=""（リンク無し）
        tok_nodes, tok_html = parse_nodes({
            f"{base}/a?token=TOK1": {"parent": "", "depth": 0},
            f"{base}/a?token=TOK2": {"parent": "", "depth": 0},
            "http:////u:BR1@h.test/x": {"parent": "", "depth": 0},
        })
        self.assertEqual(tok_nodes[0]["href"], f"{base}/a?token=<redacted>")
        self.assertEqual(tok_nodes[1]["href"], f"{base}/a?token=<redacted>")
        self.assertEqual(tok_nodes[2]["href"], "")
        self.assertIn(f'href="{base}/a?token=&lt;redacted&gt;"', tok_html)
        self.assertNotIn(f'href="{base}/a?token=&lt;redacted&gt;#__redacted1__"', tok_html)
        self.assertNotIn('href="[redacted-url]', tok_html)
        self.assertIn("('href' in n) ? n.href : n.url", tok_html)

    def test_numbered_shown_urls_all_orders_and_table_carryover_for_k1(self):
        """K1: 番号付き別名が同名の実 URL を上書きせず、全順序と table 引き継ぎで欠落・付け替えが起きない。"""
        import itertools
        import json
        import re
        from wscan import url_scope
        from wscan.report import ReportGenerator

        rg = ReportGenerator(self.tmp)
        u_lit = "http://h.test/a?token=x#__redacted1__"
        u1 = "http://h.test/a?token=1"
        u2 = "http://h.test/a?token=2"
        u3 = "http://h.test/a?token=3"

        for order in itertools.permutations((u_lit, u1, u2)):
            names = url_scope.numbered_shown_urls(order, url_scope.redact_url)
            self.assertEqual(set(names.values()), {u_lit, u1, u2}, order)
            self.assertEqual(len(names), 3, order)
            html = rg._build_page_flow_html({u: {"parent": "", "depth": 0} for u in order}, {})
            m = re.search(r"var RPT_SM_NODES = (\[.*?\]);", html, re.DOTALL)
            self.assertIsNotNone(m)
            nodes = json.loads(m.group(1))
            self.assertEqual(len(nodes), 3, order)
            self.assertEqual(len({n["url"] for n in nodes}), 3, order)

        # crawl review 相当: table を引き継いだ 2 回目の呼び出しで一度割り当てた表示名を付け替えない
        table: dict[str, str] = {}
        first = url_scope.numbered_shown_urls([u1, u2], url_scope.redact_url, table)
        rev1 = {v: k for k, v in first.items()}
        second = url_scope.numbered_shown_urls([u1, u2, u_lit], url_scope.redact_url, table)
        rev2 = {v: k for k, v in second.items()}
        self.assertEqual(rev2[u1], rev1[u1])
        self.assertEqual(rev2[u2], rev1[u2])
        self.assertEqual(set(second.values()), {u1, u2, u_lit})
        self.assertEqual(len(second), 3)
        self.assertEqual(table[rev1[u1]], u1)

        table2: dict[str, str] = {}
        first2 = url_scope.numbered_shown_urls([u_lit, u1, u2], url_scope.redact_url, table2)
        rev_a = {v: k for k, v in first2.items()}
        second2 = url_scope.numbered_shown_urls([u_lit, u1, u2, u3], url_scope.redact_url, table2)
        rev_b = {v: k for k, v in second2.items()}
        for u in (u_lit, u1, u2):
            self.assertEqual(rev_b[u], rev_a[u])
        self.assertEqual(len(second2), 4)

    def test_redact_graph_text_or_url_preserves_prose_and_redacts_bearer(self):
        """F-3: http: 始まりの通常文で Bearer 伏せ字が外れず、//TODO や Login?session=1 を過剰に伏せない。"""
        from wscan.crawl_graph import _redact_graph_text_or_url

        bearer_res = _redact_graph_text_or_url("HTTP: Authorization: Bearer SECRET_BEARER_123")
        self.assertNotIn("SECRET_BEARER_123", bearer_res)
        self.assertIn("Bearer <redacted>", bearer_res)
        self.assertEqual(_redact_graph_text_or_url("//TODO: ask bob@x"), "//TODO: ask bob@x")
        self.assertEqual(_redact_graph_text_or_url("Login?session=1"), "Login?session=1")
        self.assertEqual(_redact_graph_text_or_url("http:////u:MARKER@h.test/x"), "[redacted-url]")
        self.assertEqual(_redact_graph_text_or_url("ftp:///u:MARKER x@h.test"), "[redacted-url]")
        self.assertEqual(_redact_graph_text_or_url("////u:MARKER@h.test/a"), "[redacted-url]")


if __name__ == "__main__":
    unittest.main()
