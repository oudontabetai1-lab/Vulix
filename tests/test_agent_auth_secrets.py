"""Agent login secret の prompt 非混入と domain scope 契約。"""
import json

from wscan.llm_agent_browser import AgentBrowserScanner, build_agent_sensitive_data
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest


def test_auth_secrets_are_placeholders_in_task():
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        auth_user="real-user",
        auth_pass="real-password",
        login_url="https://login.example.test/sign-in",
        totp_secret="JBSWY3DPEHPK3PXP",
    )
    task = scanner._build_task()
    assert "real-user" not in task
    assert "real-password" not in task
    assert "JBSWY3DPEHPK3PXP" not in task
    assert "WSCAN_AUTH_USER" in task
    assert "WSCAN_bu_2fa_code" in task


def test_sensitive_data_is_domain_scoped_and_totp_named_for_browser_use():
    data = build_agent_sensitive_data(
        "https://login.example.test/sign-in", "user", "pass", "totp-secret"
    )
    assert data == {
        "login.example.test": {
            "WSCAN_AUTH_USER": "user",
            "WSCAN_AUTH_PASS": "pass",
            "WSCAN_bu_2fa_code": "totp-secret",
        }
    }


def test_storage_state_auth_task_does_not_request_missing_placeholders():
    scanner = AgentBrowserScanner(
        "https://app.example.test",
        login_url="https://app.example.test/login",
        storage_state="state.json",
    )
    from wscan.agent_harness import AgentRole, AgentWorkItem

    work = AgentWorkItem("auth", AgentRole.AUTHENTICATOR, scanner.login_url)
    task = scanner._build_work_task(work, [])
    assert "WSCAN_AUTH_USER" not in task
    assert "AUTH COMPLETE" in task


def test_resume_auth_fingerprint_covers_credentials_headers_and_storage(tmp_path):
    # 非秘密（login_url/storage/header 名）は spec 用 context hash、秘密（user/pass/TOTP/header 値）は
    # 永続化しない material を harness が per-run salt 付き scrypt で照合する。
    from wscan.agent_harness import AgentHarness, AgentRunSpec

    storage = tmp_path / "storage.json"
    storage.write_text('{"cookies":[]}', encoding="utf-8")
    base = dict(
        target_url="https://app.example.test",
        login_url="https://app.example.test/login",
        auth_user="account-a",
        auth_pass="password-a",
        totp_secret="totp-a",
        extra_headers={"Authorization": "Bearer a"},
        storage_state=str(storage),
    )
    original = AgentBrowserScanner(**base)._auth_context_hash()
    assert len(original) == 64
    assert AgentBrowserScanner(
        **(base | {"login_url": "https://app.example.test/other-login"})
    )._auth_context_hash() != original

    def run_spec(ctx):
        return AgentRunSpec("agent", "https://app.example.test", (), (), (), (), ("xss",),
                            "none", "m", 5, auth_context_hash=ctx)

    material = AgentBrowserScanner(**base)._auth_secret_material()
    out = tmp_path / "run"
    AgentHarness(out, run_spec(original), auth_secret_material=material)
    persisted = (out / "agent_state.json").read_text()
    for secret in ("account-a", "password-a", "totp-a", "Bearer a"):
        assert secret not in persisted
    # 同一認証なら resume 可。
    AgentHarness(out, run_spec(original), resume=True, auth_secret_material=material)
    for change in (
        {"auth_user": "account-b"},
        {"auth_pass": "password-b"},
        {"totp_secret": "totp-b"},
        {"extra_headers": {"Authorization": "Bearer b"}},
    ):
        scanner = AgentBrowserScanner(**(base | change))
        with pytest.raises(ValueError, match="auth mismatch|spec mismatch"):
            AgentHarness(out, run_spec(scanner._auth_context_hash()), resume=True,
                         auth_secret_material=scanner._auth_secret_material())
    storage.write_text('{"cookies":[{"name":"session","value":"b"}]}', encoding="utf-8")
    assert AgentBrowserScanner(**base)._auth_context_hash() != original


def test_auth_context_hash_uses_resolved_openai_compatible_endpoint(monkeypatch):
    # env で解決される実効エンドポイントの変更も resume 同一性に反映する。
    monkeypatch.setenv("WSCAN_LLM_BASE_URL", "http://llm-a.test/v1")
    a = AgentBrowserScanner("https://app.example.test", llm_provider="openai_compatible")._auth_context_hash()
    monkeypatch.setenv("WSCAN_LLM_BASE_URL", "http://llm-b.test/v1")
    b = AgentBrowserScanner("https://app.example.test", llm_provider="openai_compatible")._auth_context_hash()
    assert a != b


def test_auth_context_hash_includes_normalized_proxy_without_credentials():
    # プロキシ設定の有無・エンドポイント変更を resume 同一性に反映し、パスワードなどの資格情報は含めない。
    hash_no_proxy = AgentBrowserScanner("https://app.example.test")._auth_context_hash()
    hash_proxy = AgentBrowserScanner(
        "https://app.example.test", proxy="http://127.0.0.1:8080"
    )._auth_context_hash()
    hash_auth_proxy = AgentBrowserScanner(
        "https://app.example.test", proxy="http://user:secret-pass@127.0.0.1:8080"
    )._auth_context_hash()
    hash_other_creds = AgentBrowserScanner(
        "https://app.example.test", proxy="http://admin:different-pass@127.0.0.1:8080"
    )._auth_context_hash()
    hash_diff_port = AgentBrowserScanner(
        "https://app.example.test", proxy="http://127.0.0.1:9090"
    )._auth_context_hash()

    # プロキシ有無で hash が異なる
    assert hash_no_proxy != hash_proxy
    # 異なるプロキシエンドポイントで hash が異なる
    assert hash_proxy != hash_diff_port
    # 資格情報のみが異なる同一エンドポイントは同一の hash（資格情報は hash に含めない）
    assert hash_proxy == hash_auth_proxy == hash_other_creds
    # パスワードが hash 文字列に漏洩しない
    assert "secret-pass" not in hash_auth_proxy
    assert "user" not in hash_auth_proxy


def test_agent_resume_safe_twins_proxy_identity(tmp_path):
    # safe twins: no-proxy resume, same-proxy resume, changed-proxy resume
    from wscan.agent_harness import AgentHarness, AgentRunSpec

    def make_scanner(proxy=""):
        return AgentBrowserScanner("https://app.example.test", proxy=proxy)

    def make_spec(scanner):
        return AgentRunSpec(
            "agent",
            "https://app.example.test",
            (),
            (),
            (),
            (),
            ("xss",),
            "none",
            "m",
            5,
            auth_context_hash=scanner._auth_context_hash(),
            proxy=scanner.proxy,
        )

    scanner_none = make_scanner("")
    spec_none = make_spec(scanner_none)

    scanner_proxy_a = make_scanner("http://user:secret@127.0.0.1:8080")
    spec_proxy_a = make_spec(scanner_proxy_a)

    scanner_proxy_b = make_scanner("http://127.0.0.1:9090")
    spec_proxy_b = make_spec(scanner_proxy_b)

    # AgentRunSpec の proxy は資格情報が除外され正規化される
    assert spec_proxy_a.proxy == "http://127.0.0.1:8080"
    assert "secret" not in spec_proxy_a.proxy
    assert "user" not in spec_proxy_a.proxy

    # Safe Twin 1: no-proxy 初回実行 -> no-proxy での再開は成功
    out_none = tmp_path / "run_no_proxy"
    AgentHarness(out_none, spec_none, auth_secret_material=scanner_none._auth_secret_material())
    AgentHarness(out_none, spec_none, resume=True, auth_secret_material=scanner_none._auth_secret_material())

    # Safe Twin 2: proxy 設定での初回実行 -> 同一 proxy（資格情報変更含む）での再開は成功
    out_proxy = tmp_path / "run_proxy"
    harness_proxy = AgentHarness(
        out_proxy, spec_proxy_a, auth_secret_material=scanner_proxy_a._auth_secret_material()
    )
    harness_proxy._write_manifest(coverage_complete=False)

    # 永続化された state/manifest にプロキシパスワードが漏洩しない
    persisted_state = (out_proxy / "agent_state.json").read_text(encoding="utf-8")
    assert "secret" not in persisted_state
    assert (out_proxy / "agent_manifest.json").exists()
    persisted_manifest = (out_proxy / "agent_manifest.json").read_text(encoding="utf-8")
    assert "secret" not in persisted_manifest

    # 同一エンドポイント（資格情報なし表記含む）での再開
    scanner_proxy_same_ep = make_scanner("http://127.0.0.1:8080")
    spec_proxy_same = make_spec(scanner_proxy_same_ep)
    AgentHarness(
        out_proxy,
        spec_proxy_same,
        resume=True,
        auth_secret_material=scanner_proxy_same_ep._auth_secret_material(),
    )

    # Safe Twin 3: proxy 変更または proxy 欠落での再開は拒否（spec mismatch）
    # (a) proxy 有り run を proxy 無しで再開
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(
            out_proxy,
            spec_none,
            resume=True,
            auth_secret_material=scanner_none._auth_secret_material(),
        )

    # (b) proxy 有り run を別エンドポイント proxy で再開
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(
            out_proxy,
            spec_proxy_b,
            resume=True,
            auth_secret_material=scanner_proxy_b._auth_secret_material(),
        )

    # (c) proxy 無し run を proxy 有りで再開
    with pytest.raises(ValueError, match="spec mismatch"):
        AgentHarness(
            out_none,
            spec_proxy_a,
            resume=True,
            auth_secret_material=scanner_proxy_a._auth_secret_material(),
        )


@pytest.mark.asyncio
async def test_engine_redacts_reflected_login_secrets_from_artifacts(tmp_path):
    from wscan.agent_engine import AgentEngine

    result = SimpleNamespace(
        findings=[], steps_taken=1, success=False, error="",
        final_summary="target echoed user-secret and password-secret",
        harness_status="partial", coverage_gaps=["auth incomplete"],
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner") as scanner:
        scanner.return_value.run = AsyncMock(return_value=result)
        engine = AgentEngine(
            "https://app.example.test", auth_user="user-secret",
            auth_pass="password-secret", output_dir=str(tmp_path), open_report=False,
        )
        await engine.run()

    artifacts = (tmp_path / "evidence.json").read_text() + (tmp_path / "agent_summary.md").read_text()
    assert "user-secret" not in artifacts
    assert "password-secret" not in artifacts
    assert "<redacted>" in artifacts


@pytest.mark.asyncio
async def test_engine_redacts_values_without_corrupting_evidence_json(tmp_path):
    from wscan.agent_engine import AgentEngine

    result = SimpleNamespace(
        findings=[], steps_taken=1, success=False, error="",
        final_summary='a says "hello"', harness_status="partial",
        coverage_gaps=['a " gap'],
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner") as scanner:
        scanner.return_value.run = AsyncMock(return_value=result)
        engine = AgentEngine(
            "https://app.example.test/a", auth_user="a", auth_pass='"',
            output_dir=str(tmp_path), open_report=False,
        )
        await engine.run()

    evidence = json.loads((tmp_path / "evidence.json").read_text())
    assert set(evidence) >= {"target", "final_summary", "coverage_gaps", "findings"}
    assert evidence["final_summary"] == (
        "<redacted> s<redacted>ys <redacted>hello<redacted>"
    )


@pytest.mark.asyncio
async def test_rejected_non_resume_invocation_preserves_existing_artifacts(tmp_path):
    from wscan.agent_engine import AgentEngine

    evidence = tmp_path / "evidence.json"
    reproduction = tmp_path / "reproduction.json"
    evidence.write_text("original evidence")
    reproduction.write_text("original reproduction")
    result = SimpleNamespace(
        findings=[], steps_taken=0, success=False,
        error="Agent output already contains harness state",
        final_summary="", preserve_existing_artifacts=True,
    )
    with patch("wscan.llm_agent_browser.AgentBrowserScanner") as scanner:
        scanner.return_value.run = AsyncMock(return_value=result)
        engine = AgentEngine(
            "https://app.example.test", output_dir=str(tmp_path), open_report=False
        )
        returned = await engine.run()

    assert returned is result
    assert evidence.read_text() == "original evidence"
    assert reproduction.read_text() == "original reproduction"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [RuntimeError("missing API key"), ModuleNotFoundError("missing dependency")])
@pytest.mark.parametrize("resume,existing", [(True, True), (False, True), (True, False)])
async def test_llm_initialization_failure_preserves_only_existing_resume_artifacts(
    tmp_path, failure, resume, existing,
):
    from wscan.agent_engine import AgentEngine

    output_dir = tmp_path / "run"
    originals = {
        "evidence.json": b"original evidence",
        "reproduction.json": b"original reproduction",
        "agent_summary.md": b"original summary",
    }
    if existing:
        output_dir.mkdir()
        for name, content in originals.items():
            (output_dir / name).write_bytes(content)

    with patch(
        "wscan.llm_agent_browser._build_llm", side_effect=failure,
    ), patch(
        "wscan.llm_agent_browser.check_agent_config_directory", return_value=(True, ""),
    ):
        engine = AgentEngine(
            "https://app.example.test", output_dir=str(output_dir),
            open_report=False, resume=resume,
        )
        result = await engine.run()

    assert result.error.startswith(str(failure))
    assert ("requirements-agent.txt" in result.error) == isinstance(failure, ImportError)
    assert result.success is False
    assert result.preserve_existing_artifacts is (resume and existing)
    if resume and existing:
        assert {p.name: p.read_bytes() for p in output_dir.iterdir()} == originals
    else:
        evidence = json.loads((output_dir / "evidence.json").read_text())
        assert evidence["findings"] == []


def test_auth_context_hash_strips_url_credentials_and_resume_enforces_them(tmp_path):
    """login_url / llm_base_url / ollama_url の資格情報は無塩 hash に入れず scrypt で照合する。"""
    from wscan.agent_harness import (
        SCHEMA_VERSION,
        SPEC_HASH_FORMAT_SALTED,
        AgentHarness,
        AgentRunSpec,
        _auth_fingerprint,
    )

    base = dict(
        target_url="https://tuser:tpass@app.example.test/?tkey=tval",
        login_url="https://luser:lpass@login.example.test/sign-in?lkey=lval",
        llm_provider="openai_compatible",
        llm_base_url="https://buser:bpass@llm.example.test/v1?bkey=bval",
        ollama_url="http://ouser:opass@ollama.example.test:11434?okey=oval",
        auth_user="acct",
        auth_pass="acct-pw",
    )
    orig_scanner = AgentBrowserScanner(**base)
    orig_ctx = orig_scanner._auth_context_hash()
    legacy_ctx = orig_scanner._legacy_auth_context_hash()
    assert orig_ctx != legacy_ctx

    # 資格情報だけ変えても無塩の _auth_context_hash は変わらない（辞書攻撃できない）
    for delta in (
        {"login_url": "https://luser:other@login.example.test/sign-in?lkey=lval"},
        {"login_url": "https://luser:lpass@login.example.test/sign-in?lkey=other"},
        {"llm_base_url": "https://buser:other@llm.example.test/v1?bkey=bval"},
        {"llm_base_url": "https://buser:bpass@llm.example.test/v1?bkey=other"},
        {"ollama_url": "http://ouser:other@ollama.example.test:11434?okey=oval"},
        {"ollama_url": "http://ouser:opass@ollama.example.test:11434?okey=other"},
    ):
        assert AgentBrowserScanner(**(base | delta))._auth_context_hash() == orig_ctx

    def make_spec(scanner):
        return AgentRunSpec(
            "agent",
            scanner.target_url,
            (scanner.target_url,),
            (),
            (),
            (),
            ("xss",),
            scanner.llm_provider,
            "m",
            5,
            auth_context_hash=scanner._auth_context_hash(),
        )

    out_new = tmp_path / "new_run"
    AgentHarness(
        out_new,
        make_spec(orig_scanner),
        auth_secret_material=orig_scanner._auth_secret_material(),
    )
    # 同一条件の resume は成功
    AgentHarness(
        out_new,
        make_spec(orig_scanner),
        resume=True,
        auth_secret_material=orig_scanner._auth_secret_material(),
    )
    # URL 中の資格情報だけ違う resume は拒否
    for delta in (
        {"target_url": "https://tuser:other@app.example.test/?tkey=tval"},
        {"login_url": "https://luser:other@login.example.test/sign-in?lkey=lval"},
        {"login_url": "https://luser:lpass@login.example.test/sign-in?lkey=other"},
        {"llm_base_url": "https://buser:other@llm.example.test/v1?bkey=bval"},
        {"ollama_url": "http://ouser:other@ollama.example.test:11434?okey=oval"},
    ):
        other = AgentBrowserScanner(**(base | delta))
        with pytest.raises(ValueError, match="auth mismatch|spec mismatch"):
            AgentHarness(
                out_new,
                make_spec(other),
                resume=True,
                auth_secret_material=other._auth_secret_material(),
            )

    # 旧形式 checkpoint（login_url 等の生 URL を旧 context hash に含めた状態）からの resume と移行
    out_legacy = tmp_path / "legacy_run"
    out_legacy.mkdir()
    old_salt = "abcdef0123456789abcdef0123456789"
    old_spec_hash = make_spec(orig_scanner).legacy_spec_hash(
        auth_context_hash=legacy_ctx
    )
    legacy_payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": "agent-legacy-auth",
        "spec_hash": old_spec_hash,
        "status": "partial",
        "phase": "executing",
        "consumed_steps": 1,
        "auth_salt": old_salt,
        "auth_fingerprint": _auth_fingerprint(
            orig_scanner._legacy_auth_secret_material(), old_salt
        ),
    }
    state_file = out_legacy / "agent_state.json"
    state_file.write_text(json.dumps(legacy_payload), encoding="utf-8")

    # 旧形式でも login_url の資格情報だけ違う resume は拒否
    wrong_login = AgentBrowserScanner(
        **(base | {"login_url": "https://luser:wrong@login.example.test/sign-in?lkey=lval"})
    )
    with pytest.raises(ValueError, match="spec mismatch|auth mismatch"):
        AgentHarness(
            out_legacy,
            make_spec(wrong_login),
            resume=True,
            auth_secret_material=wrong_login._auth_secret_material(),
            legacy_auth_context_hash=wrong_login._legacy_auth_context_hash(),
            legacy_auth_secret_material=wrong_login._legacy_auth_secret_material(),
        )

    # 一致する resume は成功し、新形式へ移行して旧ハッシュを消す
    AgentHarness(
        out_legacy,
        make_spec(orig_scanner),
        resume=True,
        auth_secret_material=orig_scanner._auth_secret_material(),
        legacy_auth_context_hash=orig_scanner._legacy_auth_context_hash(),
        legacy_auth_secret_material=orig_scanner._legacy_auth_secret_material(),
    )
    migrated_text = state_file.read_text(encoding="utf-8")
    migrated = json.loads(migrated_text)
    assert migrated["spec_hash_format"] == SPEC_HASH_FORMAT_SALTED
    assert old_spec_hash not in migrated_text
    assert legacy_ctx not in migrated_text
    # 移行後は新形式で再 resume でき、login_url の資格情報違いは拒否される
    AgentHarness(
        out_legacy,
        make_spec(orig_scanner),
        resume=True,
        auth_secret_material=orig_scanner._auth_secret_material(),
    )
    with pytest.raises(ValueError, match="auth mismatch|spec mismatch"):
        AgentHarness(
            out_legacy,
            make_spec(wrong_login),
            resume=True,
            auth_secret_material=wrong_login._auth_secret_material(),
        )
