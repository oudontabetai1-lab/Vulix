"""既定 checks 単一の正本・動的導出・入口一貫性・除外理由 coverage の回帰テスト。

以下を固定する:
1. 既定 checks は SCANNERS レジストリから動的に導出され、新 scanner 追加時に
   安全な検査は既定へ自動で入り、状態変更/前提不足/opt-in/契約未宣言は理由付きで除外される。
2. 主要入口（CLI parser・serve defaults・settings_schema・capability_manifest・
   launcher・auto_config・batch_runner・ScanEngine）がすべて同じ正本を返す。
3. config/wscan.yaml や --checks での明示指定は後方互換として尊重される。
4. 既定から除外された scanner は check_coverage（および HTML/SARIF）に理由付きで出る。
"""
from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import patch

import main
import launcher
from wscan import auto_config
from wscan.batch_runner import BatchRunner
from wscan.capability_manifest import (
    DEFAULT_CHECKS,
    build_capability_manifest,
    classify_default_checks,
    compute_default_checks,
    get_default_checks,
)
from wscan.check_coverage import compute_check_coverage
from wscan.engine import ScanEngine
from wscan.report import ReportGenerator
from wscan.sarif import SarifExporter
from wscan.scanner_contract import (
    ALL_CARRIERS,
    CapabilityState,
    CarrierCapability,
    CostClass,
    ExecutionKind,
    Prerequisite,
    ScannerContract,
    StateChangeClass,
)
from wscan.scanners import SCANNERS
from wscan.scanners.base import BaseScanner
from wscan.settings_schema import FIELDS, build_effective_config
from wscan.settings_schema import form_defaults


# 既定チェック一覧のスナップショット（明示レビュー用）。
# 既定集合が変わったときはこの定数を意図的に更新する。
EXPECTED_DEFAULT_CHECKS: tuple[str, ...] = (
    "cache_poisoning",
    "clickjacking",
    "cms",
    "cors",
    "csrf",
    "directory_artifacts",
    "dom_xss",
    "header_injection",
    "host_header",
    "http_methods",
    "info_disclosure",
    "js_static",
    "jwt",
    "ldap",
    "open_redirect",
    "os",
    "path_traversal",
    "privesc",
    "secret_leak",
    "security_headers",
    "session",
    "sqli",
    "sri",
    "ssrf",
    "ssti",
    "transport_security",
    "xss",
)


def test_default_checks_snapshot_matches_expected_set():
    """既定チェック集合が明示レビュー済みのスナップショットと完全一致する。"""
    assert DEFAULT_CHECKS == EXPECTED_DEFAULT_CHECKS
    assert tuple(get_default_checks()) == EXPECTED_DEFAULT_CHECKS


def _all_unsupported_caps() -> tuple[CarrierCapability, ...]:
    return tuple(
        CarrierCapability(
            carrier=c,
            state=CapabilityState.UNSUPPORTED,
            reason="synthetic test scanner",
        )
        for c in ALL_CARRIERS
    )


def _make_dummy_scanner(
    check_id: str,
    *,
    state_change: StateChangeClass | None = StateChangeClass.READ_ONLY,
    prerequisites: frozenset[Prerequisite] = frozenset(),
    always_state_changing: bool = False,
    opt_in: bool = False,
    opt_in_reason: str = "",
) -> type:
    attrs: dict = {
        "CHECK_TYPE": check_id,
        "SEVERITY": "medium",
        "ALWAYS_STATE_CHANGING": always_state_changing,
    }
    if state_change is not None:
        attrs["CONTRACT"] = ScannerContract(
            execution_kinds=frozenset({ExecutionKind.PAGE_ANALYSIS}),
            capabilities=_all_unsupported_caps(),
            prerequisites=prerequisites,
            state_change=state_change,
            cost=CostClass.LOW,
        )
    if opt_in:
        attrs["OPT_IN"] = True
        if opt_in_reason:
            attrs["OPT_IN_REASON"] = opt_in_reason
    return type(f"Dummy_{check_id}", (BaseScanner,), attrs)


def test_dynamic_derivation_includes_new_safe_scanner_and_excludes_unsafe_with_reasons():
    """SCANNERS にダミー scanner を足すと、安全なら既定に入り、危険/不明/前提不足/opt-in は理由付きで除外される。"""
    safe_cls = _make_dummy_scanner("dummy_safe_ro", state_change=StateChangeClass.READ_ONLY)
    cond_cls = _make_dummy_scanner("dummy_safe_cond", state_change=StateChangeClass.CONDITIONAL)
    mutating_cls = _make_dummy_scanner("dummy_mutating", state_change=StateChangeClass.ALWAYS)
    no_contract_cls = _make_dummy_scanner("dummy_no_contract", state_change=None)
    prereq_cls = _make_dummy_scanner(
        "dummy_needs_oob",
        state_change=StateChangeClass.READ_ONLY,
        prerequisites=frozenset({Prerequisite.OOB_SINK}),
    )
    opt_in_cls = _make_dummy_scanner(
        "dummy_opt_in",
        state_change=StateChangeClass.READ_ONLY,
        opt_in=True,
        opt_in_reason="外部 API 利用のため opt-in",
    )

    augmented = dict(SCANNERS)
    augmented.update({
        "dummy_safe_ro": safe_cls,
        "dummy_safe_cond": cond_cls,
        "dummy_mutating": mutating_cls,
        "dummy_no_contract": no_contract_cls,
        "dummy_needs_oob": prereq_cls,
        "dummy_opt_in": opt_in_cls,
    })

    defaults, excluded = classify_default_checks(augmented)
    assert "dummy_safe_ro" in defaults
    assert "dummy_safe_cond" in defaults

    for excluded_id in ("dummy_mutating", "dummy_no_contract", "dummy_needs_oob", "dummy_opt_in"):
        assert excluded_id not in defaults
        assert excluded_id in excluded
        assert excluded[excluded_id], f"{excluded_id} must have a non-empty exclusion reason"

    assert any("state_change=always" in r for r in excluded["dummy_mutating"])
    assert any("不明" in r for r in excluded["dummy_no_contract"])
    assert any("OOB" in r for r in excluded["dummy_needs_oob"])
    assert any("opt-in" in r for r in excluded["dummy_opt_in"])

    # capability manifest も同じ動的導出結果になる
    manifest = build_capability_manifest(augmented)
    assert manifest["default_checks"] == list(defaults)
    assert manifest["scanners"]["dummy_safe_ro"]["is_default"] is True
    assert manifest["scanners"]["dummy_mutating"]["is_default"] is False
    assert manifest["scanners"]["dummy_no_contract"]["is_default"] is False


def test_every_registered_scanner_is_either_default_or_explained():
    """実 SCANNERS の全検査が既定か除外理由つきのどちらかに漏れなく分類される。"""
    defaults, excluded = classify_default_checks(SCANNERS)
    assert set(defaults) | set(excluded) == set(SCANNERS)
    assert set(defaults) & set(excluded) == set()
    assert defaults == DEFAULT_CHECKS
    assert list(defaults) == get_default_checks()
    assert compute_default_checks(SCANNERS) == DEFAULT_CHECKS
    # 状態変更 (always)・永続書き込み (persistent_write)・opt-in は1つも既定に入らない
    for check_id in defaults:
        cls = SCANNERS[check_id]
        assert cls.CONTRACT.state_change != StateChangeClass.ALWAYS
        assert not getattr(cls, "ALWAYS_STATE_CHANGING", False)
        assert not getattr(cls, "PERSISTENT_WRITE", False)
        assert not getattr(cls, "OPT_IN", False)
    for excluded_id in ("race_condition", "stored_xss", "websocket"):
        assert excluded_id not in defaults
        assert excluded_id in excluded and excluded[excluded_id]


def test_all_entrypoints_return_same_default_checks(tmp_path):
    """CLI・serve defaults・settings_schema・manifest・launcher・auto_config・batch・engine が同一正本を返す。"""
    expected = list(DEFAULT_CHECKS)

    # 1. capability_manifest
    assert build_capability_manifest()["default_checks"] == expected

    # 2. CLI parser (bundled config/wscan.yaml omits scan.checks so single source of truth applies)
    with patch.object(sys, "argv", ["main.py", "scan", "http://127.0.0.1:9"]):
        args = main.parse_args()
    assert args.checks == expected
    assert main._effective_checks(args) == expected

    # 3. serve defaults builder
    assert form_defaults({})["checks"] == expected
    assert form_defaults(main._CFG)["checks"] == expected

    # 4. settings_schema & effective config
    checks_field = next(f for f in FIELDS if f["key"] == "checks")
    assert checks_field["default"] == expected
    assert build_effective_config({})["values"]["checks"] == expected

    # 5. launcher
    assert launcher._DEFAULT_CHECKS == expected
    assert set(expected).issubset(set(launcher._ALL_CHECKS.keys()))

    # 6. auto_config
    assert auto_config.WizardResult().checks == expected
    assert auto_config._build_result({}).checks == expected

    # 7. batch_runner
    batch_yaml = tmp_path / "batch.yaml"
    batch_yaml.write_text("targets:\n  - url: http://127.0.0.1:9\n", encoding="utf-8")
    runner = BatchRunner.load_from_yaml(str(batch_yaml))
    assert runner.targets[0].checks == expected

    # 8. ScanEngine
    engine = ScanEngine("http://127.0.0.1:9", llm_provider="none", monitor=None)
    assert engine.checks == expected


def test_explicit_config_and_cli_checks_are_still_respected(tmp_path):
    """wscan.yaml の明示 checks と CLI の --checks 指定は後方互換として尊重され、null は既定の正本を使う。"""
    cfg_path = tmp_path / "wscan.yaml"
    cfg_path.write_text("scan:\n  checks:\n    - sqli\n    - xss\n", encoding="utf-8")
    loaded = main._load_config(cfg_path)
    assert loaded["checks"] == ["sqli", "xss"]

    null_cfg_path = tmp_path / "wscan_null.yaml"
    null_cfg_path.write_text("scan:\n  checks: null\n", encoding="utf-8")
    loaded_null = main._load_config(null_cfg_path)
    assert loaded_null["checks"] == list(EXPECTED_DEFAULT_CHECKS)

    with patch.object(sys, "argv", ["main.py", "scan", "http://127.0.0.1:9", "--checks", "sqli", "xss"]):
        args = main.parse_args()
    assert args.checks == ["sqli", "xss"]
    assert main._effective_checks(args) == ["sqli", "xss"]


def test_excluded_state_changing_and_opt_in_scanners_appear_in_coverage_with_reasons(tmp_path):
    """既定 scan で除外された状態変更・前提不足・opt-in scanner が coverage / HTML / SARIF に理由付きで残る。"""
    engine = SimpleNamespace(
        checks=list(DEFAULT_CHECKS),
        scanners={k: object() for k in DEFAULT_CHECKS},
        visited_urls=set(),
        reached_urls=set(),
        scan_matrix=[],
        all_findings=[],
    )
    summary = ScanEngine.coverage_summary(engine)
    cc = summary["check_coverage"]

    assert cc["coverage_status"] == "PARTIAL"
    assert set(cc["selected"]) == set(DEFAULT_CHECKS)

    # 状態変更（deserialization, mass_assignment, race_condition）、永続書き込み（stored_xss, websocket）、
    # opt-in（outdated_components, tls_scan）が not_selected に残り、かつ理由が記録されている（0 finding に丸めない）
    for check_id in (
        "deserialization",
        "mass_assignment",
        "race_condition",
        "stored_xss",
        "websocket",
        "outdated_components",
        "tls_scan",
    ):
        assert check_id in cc["not_selected"]
        assert check_id in cc["not_selected_reasons"]
        assert cc["not_selected_reasons"][check_id]

    assert any("state_change=always" in r for r in cc["not_selected_reasons"]["deserialization"])
    assert any("state_change=always" in r for r in cc["not_selected_reasons"]["race_condition"])
    assert any("persistent_write" in r for r in cc["not_selected_reasons"]["stored_xss"])
    assert any("persistent_write" in r for r in cc["not_selected_reasons"]["websocket"])
    assert any("API 仕様" in r for r in cc["not_selected_reasons"]["mass_assignment"])
    assert any("opt-in" in r for r in cc["not_selected_reasons"]["outdated_components"])
    assert any("opt-in" in r for r in cc["not_selected_reasons"]["tls_scan"])

    # HTML レポートにも除外 check と理由が出る
    html = ReportGenerator(tmp_path)._build_coverage_html(summary)
    assert "deserialization" in html
    assert "state_change=always" in html
    assert "outdated_components" in html

    # SARIF 補助情報にも not_selected_reasons が出る
    sarif = SarifExporter().export([], coverage=summary)
    sarif_cc = sarif["runs"][0]["properties"]["coverage"]["check_coverage"]
    assert "deserialization" in sarif_cc["not_selected"]
    assert "deserialization" in sarif_cc["not_selected_reasons"]


def test_compute_check_coverage_records_reason_for_contractless_scanner():
    """CONTRACT 未宣言の scanner は既定未選択時に不明理由が coverage へ残る。"""
    no_contract_cls = _make_dummy_scanner("dummy_unknown", state_change=None)
    cc = compute_check_coverage(
        ["sqli", "dummy_unknown"],
        ["sqli"],
        contracts={"sqli": SCANNERS["sqli"].CONTRACT, "dummy_unknown": None},
        scanners={"sqli": SCANNERS["sqli"], "dummy_unknown": no_contract_cls},
    )
    assert cc["not_selected"] == ["dummy_unknown"]
    assert any("不明" in r for r in cc["not_selected_reasons"]["dummy_unknown"])


def test_auto_config_filters_out_non_default_excluded_checks():
    """auto_config の LLM 応答検証は always / persistent_write / opt-in 検査を弾く。"""
    res = auto_config._build_result({
        "checks": [
            "sqli",
            "xss",
            "deserialization",
            "race_condition",
            "stored_xss",
            "websocket",
            "outdated_components",
            "tls_scan",
        ]
    })
    assert res.checks == ["sqli", "xss"]

    # 除外対象しか返らなかった場合は既定の正本へフォールバックする
    res_only_excluded = auto_config._build_result({
        "checks": ["deserialization", "race_condition", "stored_xss", "tls_scan"]
    })
    assert res_only_excluded.checks == list(EXPECTED_DEFAULT_CHECKS)
