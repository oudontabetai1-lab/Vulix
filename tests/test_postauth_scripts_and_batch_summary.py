"""ログイン後巡回の script 収集と、バッチの summary 保存が実際に通ること（ブラウザ・通信なし）。"""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

from wscan.batch_runner import BatchResult, BatchRunner, BatchTarget
from wscan.engine import ScanEngine

URL = "http://fixture.test/private"
SCRIPT = "http://fixture.test/app.js"


class Browser:
    """ログイン後巡回が呼ぶものだけを持つ。1 ページ目が script へのリンクを含む。"""

    def __init__(self):
        self.page = self
        self.url = ""
        self.network = SimpleNamespace(allowed_hosts=None)

    async def navigate(self, url, **kwargs):
        self.url = url
        return True

    async def content(self):
        return "<html></html>"

    async def find_forms(self):
        return []

    async def get_url_params(self):
        return []

    async def screenshot_b64(self, label=""):
        return ""

    async def collect_links_rich(self, base_url, same_domain=False):
        return [{"url": SCRIPT}, {"url": "http://fixture.test/next"}]

    def is_on_login_page(self, login_url):
        return False


def test_post_auth_crawl_collects_linked_scripts_and_continues(tmp_path):
    engine = ScanEngine(
        URL, checks=["xss"], llm_provider="none", output_dir=tmp_path, open_report=False,
        enable_waf_detection=False, enable_ai_analysis=False, enable_payload_learning=False,
        enable_adaptive_payloads=False, enable_sitemap_crawl=False, depth=2,
    )
    engine._browser = Browser()
    engine._protected_resource_response = AsyncMock(return_value=(None, "", False))
    engine._fetch_script_subresource = AsyncMock(return_value="var a = 1;")

    pages = asyncio.run(engine._phase_crawl_postauth())

    assert [p.url for p in pages] == [URL, "http://fixture.test/next"]
    assert pages[0].external_scripts[SCRIPT] == "var a = 1;"


def test_batch_summary_is_saved(tmp_path):
    runner = BatchRunner([BatchTarget("http://fixture.test/")], output_base=tmp_path)
    runner.results = [
        BatchResult(BatchTarget("http://fixture.test/")),
        BatchResult(BatchTarget("http://fixture.test/x"), error="boom"),
    ]

    saved = json.loads(runner.save_batch_summary_json().read_text(encoding="utf-8"))

    assert [t["terminal_outcome"]["status"] for t in saved["targets"]] == ["done", "failed"]
