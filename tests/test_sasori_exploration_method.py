"""sasori_crawler 探索方式の単体テストと headless UI コントラクトテスト（サーバー不使用）。"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from wscan.permission_boundary import EXPLORATION_METHODS
from wscan.runtime_scope_guard import ScopePolicy
from wscan.sasori_provider import SASORI_PINNED_SHA
from wscan.workspace_exploration import (
    DEFAULT_EXPLORATION_BUDGET,
    EXPLORATION_METHOD_METADATA,
    EXPLORATION_METHOD_ORDER,
    WorkspaceExplorationManager,
    evaluate_exploration_methods,
)


def _make_fake_sasori(tmp_path: Path, *, with_entry: bool = True, sha: str | None = SASORI_PINNED_SHA) -> Path:
    root = tmp_path / "sasori_install"
    (root / "dist" / "bin").mkdir(parents=True, exist_ok=True)
    if with_entry:
        (root / "dist" / "bin" / "index.js").write_text("// stub\n", encoding="utf-8")
    if sha is not None:
        (root / "dist" / ".vulix-sasori-sha").write_text(sha + "\n", encoding="utf-8")
    return root


def _make_fake_node(tmp_path: Path) -> Path:
    node = tmp_path / "fake_node"
    node.write_text("#!/bin/sh\n", encoding="utf-8")
    node.chmod(0o755)
    return node


def _by_id(rows: list[dict]) -> dict[str, dict]:
    return {row["id"]: row for row in rows}


def test_sasori_crawler_registered_in_methods_and_metadata():
    assert "sasori_crawler" in EXPLORATION_METHODS
    assert "sasori_crawler" in EXPLORATION_METHOD_ORDER
    meta = EXPLORATION_METHOD_METADATA["sasori_crawler"]
    assert meta["deterministic"] is True
    assert meta["requires_llm"] is False
    assert meta["requires_exploration_flag"] is True
    assert meta["requires_scope"] is True
    assert meta["zero_additional_tx"] is False


def test_sasori_crawler_availability_reason_order_matches_adr(tmp_path: Path):
    loopback_scope = ScopePolicy(target_urls=("http://127.0.0.1:8000/",))
    external_scope = ScopePolicy(target_urls=("https://example.com/",))
    mixed_scope = ScopePolicy(
        target_urls=("http://127.0.0.1:8000/",),
        access_urls=("https://external.example.com/",),
    )
    fake_node = _make_fake_node(tmp_path)

    # 0. exploration_only_profile=False -> feature_disabled (insufficient_permission)
    r0 = _by_id(evaluate_exploration_methods(exploration_only_enabled=False, scope_policy=loopback_scope))
    assert not r0["sasori_crawler"]["available"]
    assert r0["sasori_crawler"]["reason_code"] == "feature_disabled"
    assert r0["sasori_crawler"]["availability_status"] == "insufficient_permission"

    # 1. features.sasori_crawl=False -> feature_disabled
    r1 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=False,
            sasori_dir="",
        )
    )
    assert not r1["sasori_crawler"]["available"]
    assert r1["sasori_crawler"]["reason_code"] == "feature_disabled"

    # 2. sasori_dir 未設定 / index.js 欠如 -> sasori_binary_missing
    r2 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir="",
        )
    )
    assert not r2["sasori_crawler"]["available"]
    assert r2["sasori_crawler"]["reason_code"] == "sasori_binary_missing"

    # 3. SHA 欠如 / 不一致 -> unsupported_version
    no_sha = _make_fake_sasori(tmp_path / "nosha", with_entry=True, sha=None)
    r3a = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(no_sha),
            sasori_node_executable=str(fake_node),
        )
    )
    assert not r3a["sasori_crawler"]["available"]
    assert r3a["sasori_crawler"]["reason_code"] == "unsupported_version"

    bad_sha = _make_fake_sasori(tmp_path / "badsha", with_entry=True, sha="f" * 40)
    r3b = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(bad_sha),
            sasori_node_executable=str(fake_node),
        )
    )
    assert not r3b["sasori_crawler"]["available"]
    assert r3b["sasori_crawler"]["reason_code"] == "unsupported_version"

    # 4. node 不在 -> node_missing
    valid_dir = _make_fake_sasori(tmp_path / "valid", with_entry=True, sha=SASORI_PINNED_SHA)
    r4 = _by_id(
        evaluate_exploration_methods(
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(valid_dir),
            sasori_node_executable="",
        )
    )
    assert not r4["sasori_crawler"]["available"]
    assert r4["sasori_crawler"]["reason_code"] == "node_missing"

    # 5. loopback 以外のスコープ（単体・混在とも）-> non_loopback_scope_unsupported
    for scope in (external_scope, mixed_scope):
        r5 = _by_id(
            evaluate_exploration_methods(
                exploration_only_enabled=True,
                scope_policy=scope,
                sasori_crawl_enabled=True,
                sasori_dir=str(valid_dir),
                sasori_node_executable=str(fake_node),
            )
        )
        assert not r5["sasori_crawler"]["available"]
        assert r5["sasori_crawler"]["reason_code"] == "non_loopback_scope_unsupported"
        assert str(valid_dir) not in json.dumps(r5["sasori_crawler"], ensure_ascii=False)

    # 6. 全条件を満たす loopback スコープ（LLM 無効でも利用可能）
    r6 = _by_id(
        evaluate_exploration_methods(
            llm_cfg={"provider": "none", "send_policy": "disabled"},
            exploration_only_enabled=True,
            scope_policy=loopback_scope,
            sasori_crawl_enabled=True,
            sasori_dir=str(valid_dir),
            sasori_node_executable=str(fake_node),
        )
    )
    assert r6["sasori_crawler"]["available"] is True
    assert r6["sasori_crawler"]["availability_status"] == "available"
    assert r6["sasori_crawler"]["reason_code"] == ""
    assert str(valid_dir) not in json.dumps(r6["sasori_crawler"], ensure_ascii=False)


def test_sasori_crawler_cannot_launch_outside_exploration_boundary(tmp_path: Path):
    """探索専用プロファイル境界外（フラグ off / 非 loopback スコープ）では起動を拒否する。"""
    mgr = WorkspaceExplorationManager()
    loopback_scope = ScopePolicy(target_urls=("http://127.0.0.1:8000/",))
    external_scope = ScopePolicy(target_urls=("https://example.com/",))
    launched = []

    def _forbidden_factory(**kw):
        launched.append(kw)
        raise AssertionError("should not launch")

    # 1. exploration_only_enabled=False -> boundary.check_launch() で拒否
    asyncio.run(
        mgr._run_sasori_crawler(
            principal="p1",
            assessment_id="default",
            scan_id="",
            scope_policy=loopback_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=False,
            sasori_crawl_enabled=True,
            sasori_provider_factory=_forbidden_factory,
        )
    )
    st1 = mgr.get_method_states("p1", "default")["sasori_crawler"]
    assert st1["state"] == "failed"
    assert st1["last_reason"] == "feature_disabled"
    assert launched == []

    # 2. 非 loopback スコープ -> 入口で拒否
    asyncio.run(
        mgr._run_sasori_crawler(
            principal="p2",
            assessment_id="default",
            scan_id="",
            scope_policy=external_scope,
            budget=DEFAULT_EXPLORATION_BUDGET,
            exploration_only_enabled=True,
            sasori_crawl_enabled=True,
            sasori_provider_factory=_forbidden_factory,
        )
    )
    st2 = mgr.get_method_states("p2", "default")["sasori_crawler"]
    assert st2["state"] == "failed"
    assert st2["last_reason"] == "non_loopback_scope_unsupported"
    assert launched == []


def test_exploration_launch_ui_renders_sasori_crawler_and_hides_sasori_dir():
    """headless UI テスト（route mock）: sasori_crawler の表示・理由表示・併用選択・sasori_dir 非露出。"""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node executable not available")

    script = r"""
const exp = require('./templates/ui/exploration-launch-module.js');

function makeEl(tag) {
  const el = {
    tagName: tag.toUpperCase(),
    textContent: '',
    value: '',
    type: '',
    checked: false,
    disabled: false,
    hidden: false,
    className: '',
    href: '',
    style: {},
    attrs: {},
    children: [],
    listeners: {},
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren() { this.children = []; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    removeEventListener() {},
  };
  return el;
}
function collectText(node) {
  if (!node) return '';
  let out = node.textContent || '';
  for (const c of (node.children || [])) out += ' ' + collectText(c);
  return out;
}
function collectInputs(node, acc = []) {
  if (!node) return acc;
  if (node.tagName === 'INPUT') acc.push(node);
  for (const c of (node.children || [])) collectInputs(c, acc);
  return acc;
}

const host = makeEl('div');
const doc = {
  createElement: makeEl,
  createTextNode: (t) => ({ tagName: '#TEXT', textContent: String(t), children: [] }),
  getElementById: (id) => (id === 'workspaceExploration' ? host : null),
};
global.location = { hash: '#/crawl' };
global.addEventListener = () => {};
global.removeEventListener = () => {};

let mode = 'unavailable';
const api = {
  createScope: () => ({
    cancelAll() {},
    async get(url) {
      if (url.startsWith('/api/v1/workspace/exploration/status')) {
        const sasoriMethod = mode === 'unavailable'
          ? { id: 'sasori_crawler', label: 'Sasori Browser Crawler', available: false, state: 'unavailable', reason_code: 'sasori_binary_missing', reason: '利用不可: Sasori が未導入、または実行ファイルが見つかりません。' }
          : { id: 'sasori_crawler', label: 'Sasori Browser Crawler', available: true, state: 'completed', completeness: 'complete', observed_count: 3, reason: '', last_reason: '完了' };
        return {
          ok: true,
          data: {
            methods: [
              { id: 'http_crawler', label: 'HTTP Crawler', available: true, state: 'idle', reason: '' },
              sasoriMethod,
              { id: 'manual_observation', label: '手動観測', available: true, state: 'idle', reason: '' },
            ],
            preflight: { budget: { max_steps: 25, max_requests: 50, max_duration_seconds: 180, max_concurrency: 1 } },
            graph_link: '#/crawl?mode=graph',
          },
        };
      }
      return { ok: false };
    },
    async post() { return { ok: true, data: {} }; },
  }),
};

(async () => {
  const ctrl = exp.createExplorationLaunchController({ document: doc, api, getActiveScanId: () => '' });
  await new Promise(r => setTimeout(r, 20));
  const unavailText = collectText(host);
  const unavailChecks = collectInputs(host).filter(i => i.type === 'checkbox').map(i => ({ value: i.value, disabled: i.disabled }));

  mode = 'available';
  await ctrl.refresh();
  const availText = collectText(host);
  const availChecks = collectInputs(host).filter(i => i.type === 'checkbox').map(i => ({ value: i.value, disabled: i.disabled }));
  ctrl.destroy();

  console.log(JSON.stringify({
    methodOrder: exp.METHOD_ORDER,
    unavailText,
    unavailChecks,
    availText,
    availChecks,
  }));
})();
"""
    completed = subprocess.run(
        [node_bin, "-e", script],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    data = json.loads(completed.stdout)
    assert "sasori_crawler" in data["methodOrder"]
    assert "Sasori Browser Crawler" in data["unavailText"]
    assert "未導入" in data["unavailText"]
    assert "sasori_dir" not in data["unavailText"]
    unavail_map = {c["value"]: c["disabled"] for c in data["unavailChecks"]}
    assert unavail_map["sasori_crawler"] is True
    assert unavail_map["http_crawler"] is False
    assert unavail_map["manual_observation"] is False

    avail_map = {c["value"]: c["disabled"] for c in data["availChecks"]}
    assert avail_map["sasori_crawler"] is False
    assert "(complete, 3件)" in data["availText"]
    assert "sasori_dir" not in data["availText"]
