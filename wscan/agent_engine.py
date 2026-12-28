"""
Agent Engine
============
Orchestrates an AgentBrowserScanner run, converts results to standard
Finding objects, generates an HTML report, and integrates with
MonitorServer for real-time dashboard updates.

Usage (CLI-level — see main.py `agent` subcommand):
    scanner = AgentEngine(url, llm_provider="claude", ...)
    await scanner.run()
"""
from __future__ import annotations

import contextlib
import datetime
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, TYPE_CHECKING
from .finding_provenance import AgentEvidenceDetails
from .url_normalize import normalize_proxy_server
from . import output_masks

from rich.console import Console
from rich.panel import Panel

if TYPE_CHECKING:
    from wscan.monitor import MonitorServer

console = Console()


def _scope_list(values) -> list[str]:
    """API/UI の list または改行・カンマ区切り文字列を list に揃える。"""
    if isinstance(values, str):
        values = values.replace(",", "\n").splitlines()
    return [str(value).strip() for value in (values or []) if str(value).strip()]


def _agent_observability(wave_errors, sample_limit: int = 5, secrets=()) -> dict:
    """Agent の wave_errors をレポートの observability 形式へ集計する（純粋関数）。

    集計前に秘密値を伏せる（区切りの無い記録は全文がカテゴリ名＝dict キーになるため）。
    """
    wave_errors = [_redact_exact_secrets(note, secrets) for note in wave_errors]
    by_category: dict[str, int] = {}
    for note in wave_errors:
        category = str(note).split(":", 1)[0].strip() or "other"
        by_category[category] = by_category.get(category, 0) + 1
    return {
        "total": len(wave_errors),
        "by_category": by_category,
        "samples": [str(note) for note in wave_errors[:sample_limit]],
    }


def _warn_capture_failures(wave_errors) -> None:
    """ブラウザ状態を取れなかった理由を終了時に表示する（0 件を安全と読ませない）。"""
    notes = [str(n) for n in wave_errors if str(n).startswith("agent_capture_failed:")]
    if notes:
        console.print(
            "[yellow]警告: Agent がブラウザ状態の一部を取得できませんでした: [/yellow]"
            + ", ".join(notes), soft_wrap=True,
        )


def _redact_exact_secrets(value: str, secrets) -> str:
    """Agent/target が秘密値を反射しても成果物へ残さない。"""
    text = str(value or "")
    values = sorted({str(item) for item in secrets if str(item)}, key=len, reverse=True)
    if not values:
        return text
    # 一度だけ置換し、短い秘密値が置換マーカー自身を再置換しないようにする。
    pattern = "|".join(re.escape(item) for item in values)
    return "<redacted>".join(
        re.sub(pattern, "<redacted>", part)
        for part in text.split("<redacted>")
    )


def _redact_artifact_values(value, secrets):
    """JSON のキー・構文を保ったまま、文字列値だけを再帰的に伏せる。"""
    if isinstance(value, dict):
        return {key: _redact_artifact_values(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_artifact_values(item, secrets) for item in value]
    if isinstance(value, str):
        return output_masks.mask(_redact_exact_secrets(value, secrets))
    return value


@dataclass
class AgentHandoffData:
    """偵察フェーズで収集したデータ（通常スキャンへの引き渡しデータ）。"""
    discovered_urls: list = field(default_factory=list)
    auth_user: str = ""
    auth_pass: str = ""
    login_url: str = ""
    summary: str = ""
    # 既存の位置引数との互換性を保つため、新規フィールドは末尾に置く。
    findings: list = field(default_factory=list)
    cookies: list = field(default_factory=list)
    storage_state: dict = field(default_factory=dict)
    coverage_complete: bool = True
    coverage_gaps: list = field(default_factory=list)
    network_guard_errors: list = field(default_factory=list)
    incomplete_reason: str = ""
    llm_stop: bool = False

# Base output directory (same convention as ScanEngine)
OUTPUT_BASE = Path.cwd() / "output"


def _convert_agent_findings(agent_findings: list) -> list:
    """Agent 独自形式の Finding を共通レポート形式へ変換する。"""
    from wscan.scanners.base import Finding

    converted = []
    for af in agent_findings:
        details: dict = AgentEvidenceDetails(
            agent_dynamic_reproduced=bool(getattr(af, "dynamic_verified", False))
        )
        for key in ("run_id", "episode_id", "correlation_id"):
            value = str(getattr(af, key, "") or "")
            if value:
                details[key] = value
        converted.append(Finding(
            check_type=af.check_type,
            severity=af.severity,
            url=af.url,
            field_name=af.field_name,
            payload=af.payload,
            evidence=af.evidence,
            evidence_details=details,
            verification_note=(
                "Deterministic scanner reproduced the hypothesis and verify_finding returned true."
                if getattr(af, "deterministic_confirmed", False)
                else "Independent Agent dynamic replay observed; "
                "deterministic scanner verification is still pending."
                if getattr(af, "dynamic_verified", False)
                else "Deterministic oracle matched responses the Agent observed (grounding tool); "
                "not independently reproduced."
                if getattr(af, "grounding_confirmed", False)
                else ""
            ),
            source=getattr(af, "source", "agent"),
            agent_verified=getattr(af, "agent_verified", False),
            confidence=("confirmed" if getattr(af, "deterministic_confirmed", False) else "tentative"),
            verification_state=("reproduced" if getattr(af, "deterministic_confirmed", False) else "assumed"),
        ))
    return converted


class AgentEngine:
    """
    High-level orchestrator for agent-browser mode scans.

    Parameters
    ----------
    url             : Target URL to scan
    llm_provider    : 'claude' | 'openai' | 'ollama'
    llm_model       : Model name (empty = provider default)
    ollama_url      : Ollama endpoint URL
    checks          : List of vulnerability types to test
    headless        : Run browser headless
    auth_user       : Login username
    auth_pass       : Login password
    login_url       : Login page URL
    max_steps       : Max agent steps
    output_dir      : Output directory path (auto-generated if None)
    open_report     : Auto-open HTML report in browser on completion
    monitor         : Optional MonitorServer for real-time updates
    port            : Dashboard port (used when started with dashboard)
    target_urls     : Agent の security probe を許可する追加攻撃対象 URL
    access_urls     : 訪問・認証のみ許可する URL
    exclude_urls    : security probe を禁止する URL パターン
    exclude_fields  : security probe を禁止するフィールド名
    extra_headers   : Agent ブラウザの全リクエストへ追加する HTTP ヘッダ
    """

    def __init__(
        self,
        url: str,
        llm_provider: str = "claude",
        llm_model: str = "",
        ollama_url: str = "http://localhost:11434",
        checks: Optional[list[str]] = None,
        headless: bool = True,
        auth_user: str = "",
        auth_pass: str = "",
        login_url: str = "",
        max_steps: int = 50,
        output_dir: Optional[str] = None,
        open_report: bool = True,
        monitor: Optional["MonitorServer"] = None,
        port: int = 8765,
        llm_base_url: str = "",
        llm_fallbacks: list | None = None,
        target_urls: Optional[list[str]] = None,
        access_urls: Optional[list[str]] = None,
        exclude_urls: Optional[list[str]] = None,
        exclude_fields: Optional[list[str]] = None,
        extra_headers: Optional[dict] = None,
        totp_secret: str = "",
        storage_state: str = "",
        resume: bool = False,
        report_lang: str = "ja",
        proxy: str = "",
        llm_timeout_seconds: float = 30.0,
        llm_max_retries: int = 2,
        agent_vision: str = "auto",
        agent_jit_context: bool = False,
        agent_experience_memory: bool = False,
        grounding_tools: bool = True,
        runtime_profile: str = "standard",
        execution_profile: str = "agent",
        exploration_only_feature_enabled: bool = False,
        llm_send_policy: str | None = None,
        allow_external_llm: bool | None = None,
        allowed_llm_endpoints: tuple[str, ...] | list[str] | None = None,
        saved_connection=None,
        secret_store=None,
        config_snapshot=None,
        llm_api_key: str | None = None,
        scan_budget_state=None,
        test_values: Optional[dict] = None,
        test_value_profile: str = "",
        test_value: Optional[list] = None,
        test_value_runtime: Any = None,
        phase_owner: Any = None,
    ):
        from .agent_harness import parse_runtime_profile
        from .permission_boundary import parse_execution_profile
        # 未知の profile は起動前に入力エラーにする
        self.runtime_profile = parse_runtime_profile(runtime_profile).value
        self.execution_profile = parse_execution_profile(execution_profile).value
        self.exploration_only_feature_enabled = bool(exploration_only_feature_enabled)
        self.url = url.rstrip("/")
        from .i18n import normalize_lang
        self.report_lang = normalize_lang(report_lang)
        self.llm_provider = llm_provider
        self.llm_model = llm_model
        self.ollama_url = ollama_url
        self.llm_base_url = llm_base_url
        self.llm_fallbacks = llm_fallbacks
        self.llm_max_retries = llm_max_retries
        self.llm_send_policy = llm_send_policy
        self.allow_external_llm = allow_external_llm
        self.allowed_llm_endpoints = allowed_llm_endpoints
        self.saved_connection = saved_connection
        self.secret_store = secret_store
        self.config_snapshot = config_snapshot
        self.llm_api_key = llm_api_key
        self.scan_budget_state = scan_budget_state
        self.phase_owner = phase_owner
        self.checks = checks if checks is not None else ["xss", "sqli", "ssti", "os", "path_traversal", "ssrf"]
        self.headless = headless
        self.auth_user = auth_user
        self.auth_pass = auth_pass
        self.login_url = login_url
        self.agent_vision = agent_vision
        self.agent_jit_context = bool(agent_jit_context)
        self.agent_experience_memory = bool(agent_experience_memory)
        self.grounding_tools = bool(grounding_tools)
        self.max_steps = max_steps
        self.open_report = open_report
        self.monitor = monitor
        self.port = port
        self.target_urls = _scope_list(target_urls)
        self.access_urls = _scope_list(access_urls)
        self.exclude_urls = _scope_list(exclude_urls)
        self.exclude_fields = _scope_list(exclude_fields)
        self.extra_headers = dict(extra_headers or {})
        self.totp_secret = str(totp_secret or "")
        self.storage_state = str(storage_state or "")
        self.resume = bool(resume)
        self.wave_errors: list[str] = []
        self.proxy = normalize_proxy_server(proxy)
        import math as _math
        try:
            val = float(llm_timeout_seconds)
            self.llm_timeout_seconds = val if (_math.isfinite(val) and val > 0) else 30.0
        except (TypeError, ValueError):
            self.llm_timeout_seconds = 30.0

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_dir = Path(output_dir) if output_dir else OUTPUT_BASE / f"agent_{ts}"
        self._existing_run_dir = self.output_dir.is_dir()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        from wscan.agent_test_values import save_test_values_snapshot
        from wscan.test_values_runtime import ValueRuntime, has_configured_test_values
        self._test_values_config = test_values
        self._test_value_profile = str(test_value_profile or "")
        self._test_value_overrides = test_value
        self._has_supplied_test_values = has_configured_test_values(
            test_values, profile=self._test_value_profile, overrides=test_value
        )
        if test_value_runtime is not None:
            self.test_value_runtime = test_value_runtime
        elif self.resume and self._existing_run_dir:
            # 再開時は既存出力先へ先走って新規 snapshot を書かず、harness の checkpoint 復元へ委ねる。
            # 秘密値の伏せ込み登録は _registered_secret_values() で事前登録する（書き込みなし）。
            self.test_value_runtime = None
        else:
            self.test_value_runtime = ValueRuntime(
                test_values,
                profile=test_value_profile,
                overrides=test_value,
                persist=lambda: save_test_values_snapshot(self.output_dir, self.test_value_runtime),
                note=lambda reason: self.wave_errors.append(reason) if reason not in self.wave_errors else None,
            )
        if self.monitor is not None:
            try:
                self.output_dir.resolve().relative_to(OUTPUT_BASE.resolve())
                self.monitor.bind_scan_dir(self.output_dir.name)
            except (ValueError, OSError):
                self.monitor.bind_scan_dir("")
            except Exception as exc:
                console.print(f"[yellow]Warning: Could not bind monitor scan id: {exc}[/yellow]")

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    test_value_runtime: Any = None
    phase_owner: Any = None

    def _optional_test_value_runtime(self):
        return getattr(self, "test_value_runtime", None)

    def _optional_phase_owner(self):
        return getattr(self, "phase_owner", None)

    def _peek_checkpoint_test_values_snapshot(self):
        """再開先の既存 agent_state.json から test_values snapshot を読み取り専用で参照する。"""
        if not (getattr(self, "resume", False) and getattr(self, "_existing_run_dir", False)):
            return None
        out = getattr(self, "output_dir", None)
        if out is None:
            return None
        state_path = Path(out) / "agent_state.json"
        if not state_path.is_file():
            return None
        try:
            import json
            raw = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            return None
        snap = raw.get("test_values") if isinstance(raw, dict) else None
        return snap if isinstance(snap, dict) else None

    def _pre_registered_test_value_secrets(self) -> tuple[str, ...]:
        """banner/status/LLM 準備より前に伏せ込み登録する env 由来テスト秘密値（書き込み・採用なし）。"""
        from wscan.test_values_runtime import collect_env_secret_values
        values: list[str] = []
        runtime = self._optional_test_value_runtime()
        if runtime is not None and hasattr(runtime, "resolver"):
            for secret_val in getattr(runtime.resolver, "secrets", {}).values():
                try:
                    raw = secret_val.reveal()
                except Exception:
                    raw = ""
                if raw:
                    values.append(raw)
        values.extend(
            collect_env_secret_values(
                getattr(self, "_test_values_config", None),
                profile=getattr(self, "_test_value_profile", ""),
                snapshot=self._peek_checkpoint_test_values_snapshot(),
            )
        )
        return tuple(dict.fromkeys(values))

    def _configured_secret_values(self) -> list[tuple[str, str]]:
        """値ベース redaction に登録する設定済み資格情報（run/run_recon で共有）。"""
        entries = [
            ("auth_user", self.auth_user),
            ("auth_password", self.auth_pass),
            ("totp_secret", self.totp_secret),
            *((f"header:{k}", v) for k, v in self.extra_headers.items()),
        ]
        for secret_val in self._pre_registered_test_value_secrets():
            entries.append(("test_value", secret_val))
        return entries

    @contextlib.contextmanager
    def _registered_secret_values(self):
        """実行期間だけ設定済み資格情報を登録する（ダッシュボードのライブイベントを伏せる）。"""
        from . import url_scope
        url_scope.clear_secret_values()
        urls = output_masks.config_urls(
            targets=[self.url, self.target_urls], access=self.access_urls, exclude=self.exclude_urls,
            proxy=self.proxy, login_url=self.login_url,
            llm_base_urls=[self.llm_base_url, self.ollama_url],
            allowed_llm_endpoints=self.allowed_llm_endpoints,
        )
        # 内側で作る ScanEngine（scanner ツール）はこの登録を消せない。
        _store = getattr(self, "secret_store", None)
        store_cm = _store if _store is not None else contextlib.nullcontext()
        with url_scope.secret_scope(), output_masks.scope(urls), store_cm:
            url_scope.register_secret_values(self._configured_secret_values())
            # 利用者指定の Cookie と test 値は、最初の出力より前に console からも伏せる。
            from wscan.agent_page_bridge import user_cookie_values
            cookie_values = user_cookie_values(self)
            url_scope.register_secret_values(("cookie", v) for v in cookie_values)
            output_masks.add_values([*cookie_values, *self._pre_registered_test_value_secrets()])
            runtime = self._optional_test_value_runtime()
            if runtime is not None:
                runtime.register_secrets()
            output_masks.add_output_dir(self.output_dir)
            yield

    def _should_defer_test_values_save(self) -> bool:
        """既存 run ディレクトリを保全すべきときは AgentBrowserScanner の検証後まで保存を遅らせる。"""
        if not getattr(self, "_existing_run_dir", False):
            return False
        if getattr(self, "resume", False):
            return True
        out = getattr(self, "output_dir", None)
        return bool(
            out is not None
            and (
                (Path(out) / "agent_state.json").is_file()
                or (Path(out) / "agent_steps.jsonl").is_file()
            )
        )

    async def run(self):
        with self._registered_secret_values():
            return await self._run()

    async def _run(self):
        """Run the agent browser scan end-to-end."""
        from wscan.llm_agent_browser import AgentBrowserScanner, AgentScanResult
        from wscan.report import ReportGenerator

        console.print(Panel.fit(
            f"[bold magenta]WScan — Agent Browser Mode[/bold magenta]\n"
            f"Target  : [yellow]{self.url}[/yellow]\n"
            f"LLM     : [blue]{self.llm_provider}[/blue]"
            + (f" / {self.llm_model}" if self.llm_model else "") + "\n"
            f"Checks  : [green]{', '.join(self.checks)}[/green]\n"
            f"Steps   : [dim]max {self.max_steps}[/dim]",
            border_style="magenta",
        ))

        owner = self._optional_phase_owner()
        if owner is not None and callable(getattr(owner, "fence_active", None)) and owner.fence_active():
            return AgentScanResult(
                findings=[],
                steps_taken=0,
                summary="Agent run fenced before start.",
                error="",
                cancelled=True,
                run_status="cancelled",
                stop_reason="phase_fence_active",
            )

        runtime = self._optional_test_value_runtime()
        if runtime is not None:
            runtime.register_secrets()
            if not self._should_defer_test_values_save():
                runtime.save()

        scanner = AgentBrowserScanner(
            target_url=self.url,
            llm_provider=self.llm_provider,
            llm_model=self.llm_model,
            ollama_url=self.ollama_url,
            llm_base_url=self.llm_base_url,
            llm_fallbacks=self.llm_fallbacks,
            checks=self.checks,
            headless=self.headless,
            auth_user=self.auth_user,
            auth_pass=self.auth_pass,
            login_url=self.login_url,
            max_steps=self.max_steps,
            agent_vision=self.agent_vision,
            monitor=self.monitor,
            target_urls=self.target_urls,
            access_urls=self.access_urls,
            exclude_urls=self.exclude_urls,
            exclude_fields=self.exclude_fields,
            extra_headers=self.extra_headers,
            totp_secret=self.totp_secret,
            storage_state=self.storage_state,
            harness_output_dir=self.output_dir,
            resume=self.resume,
            proxy=self.proxy,
            llm_timeout_seconds=self.llm_timeout_seconds,
            llm_max_retries=self.llm_max_retries,
            llm_send_policy=self.llm_send_policy,
            allow_external_llm=self.allow_external_llm,
            allowed_llm_endpoints=self.allowed_llm_endpoints,
            saved_connection=self.saved_connection,
            secret_store=self.secret_store,
            config_snapshot=self.config_snapshot,
            llm_api_key=self.llm_api_key,
            scan_budget_state=self.scan_budget_state,
            agent_jit_context=self.agent_jit_context,
            experience_memory=self.agent_experience_memory,
            grounding_tools=self.grounding_tools,
            runtime_profile=self.runtime_profile,
            execution_profile=self.execution_profile,
            exploration_only_feature_enabled=self.exploration_only_feature_enabled,
            test_value_runtime=runtime,
            test_values_supplied=getattr(self, "_has_supplied_test_values", False),
            phase_owner=owner,
        )

        result: AgentScanResult = await scanner.run()
        result.network_guard_errors = list(getattr(scanner, "_network_guard_errors", ()))
        self.wave_errors.extend(result.network_guard_errors)
        self.wave_errors.extend(getattr(scanner, "_observability_notes", ()))
        _warn_capture_failures(self.wave_errors)
        if result.network_guard_errors:
            result.success = False
            result.coverage_gaps = list(dict.fromkeys([
                *result.coverage_gaps,
                "network_scope_blocked: one or more browser requests were blocked",
            ]))
        from wscan.terminal_outcome import agent_result_outcome
        outcome = agent_result_outcome(result)

        if getattr(result, "preserve_existing_artifacts", False) or (
            self.resume and self._existing_run_dir and result.error
            and not result.findings
        ):
            result.preserve_existing_artifacts = True
            # 既存 run の拒否・**新たな finding を1件も得られなかった** resume 失敗時は、
            # 既存 evidence/reproduction を保全する。resume 中に新規 probe を実行して checkpoint
            # 済みの finding を回収した後で verifier/reviewer が落ちたケースは、回収した finding を
            # 書き出すため保全せず下へ流す（さもないと stale な pre-resume 成果物が残る）。
            console.print(
                f"[{outcome['console_style']}]{outcome['message']}"
                f"[/{outcome['console_style']}]"
            )
            if self.monitor:
                await self.monitor.emit_status(outcome["label"], outcome["status"])
            return result

        # AgentFindings → 共通 Finding 変換は Hybrid 偵察でも同じ経路を使う。
        findings = _convert_agent_findings(result.findings)
        raw_session_secrets = (
            scanner._collect_session_secrets()
            if callable(getattr(scanner, "_collect_session_secrets", None))
            else ()
        )
        session_secrets = (
            tuple(s for s in raw_session_secrets if isinstance(s, str) and s)
            if isinstance(raw_session_secrets, (list, tuple, set, frozenset))
            else ()
        )
        artifact_secrets = list(dict.fromkeys([
            self.auth_user,
            self.auth_pass,
            self.totp_secret,
            *self.extra_headers.values(),
            *self._pre_registered_test_value_secrets(),
            *session_secrets,
        ]))
        safe_summary = _redact_artifact_values(result.final_summary, artifact_secrets)
        for finding in findings:
            for attr in ("url", "field_name", "payload", "evidence"):
                setattr(finding, attr, _redact_artifact_values(getattr(finding, attr), artifact_secrets))

        # Save evidence JSON
        evidence_path = self.output_dir / "evidence.json"
        import json
        evidence_data = _redact_artifact_values(
            {
                "target": self.url,
                "llm_provider": self.llm_provider,
                "llm_model": self.llm_model,
                "checks": self.checks,
                "steps_taken": result.steps_taken,
                "success": result.success,
                "error": result.error,
                "status": outcome["status"],
                "terminal_outcome": outcome,
                "final_summary": safe_summary,
                "harness_status": getattr(result, "harness_status", ""),
                "coverage_gaps": getattr(result, "coverage_gaps", []),
                "network_guard_errors": getattr(result, "network_guard_errors", []),
                "auth_verification_status": getattr(result, "auth_verification_status", None),
                "auth_verification_reasons": getattr(result, "auth_verification_reasons", []),
                "findings": [f.to_dict() for f in findings],
            },
            artifact_secrets,
        )
        evidence_path.write_text(
            output_masks.mask(json.dumps(evidence_data, ensure_ascii=False, indent=2)),
            encoding="utf-8",
        )

        # Save final agent summary as markdown
        if safe_summary:
            summary_path = self.output_dir / "agent_summary.md"
            summary_path.write_text(safe_summary, encoding="utf-8")

        # 通常スキャンと同じ再現成果物を Agent 仮説にも生成する。assumed/reproduced は
        # verification_state で明確に区別され、秘密値は exporter 側で伏せる。
        from wscan.reproduction import write_reproduction_package
        # 認証（user/pass・TOTP・storage-state）を使った run の finding は認証セッション無しでは
        # 再現不能なので、reproduction に authorization_required を立てる。
        # bearer/カスタム認証ヘッダは extra_headers として渡る。Agent path は
        # register_sensitive_headers を呼ばないため `_is_sensitive_header` は `X-Company-Auth` 等の
        # カスタム名を認識できない。operator が明示指定した extra_headers は認証/コンテキスト付与と
        # みなし、**存在するだけで** authenticated 扱いにする（authorization_required=true が安全側。
        # 良性ヘッダでも注記が付くだけで無害）。
        authenticated_run = bool(
            (self.auth_user and self.auth_pass)
            or self.totp_secret
            or self.storage_state
            or self.extra_headers
        )
        write_reproduction_package(
            findings, self.output_dir, authenticated=authenticated_run
        )

        # 初期化・実行のハードエラー、または history 上の非成功で 0 findings を「正常完了」に
        # 見せない。evidence は残すが、成功レポートと完了イベントは生成しない。findings が
        # あれば不完全でも検出結果は有効なのでレポートは生成する。
        incomplete_empty = (
            outcome["status"] in {"incomplete", "aborted"} and not result.findings
        )
        if outcome["status"] == "failed" or incomplete_empty:
            if self.monitor:
                await self.monitor.emit_status(outcome["label"], outcome["status"])
            return result

        # Generate HTML report
        gen = ReportGenerator(self.output_dir, lang=self.report_lang)
        report_coverage = {
            "scan_status": outcome["status"],
            "terminal_outcome": outcome,
            "completion_reasons": [outcome["reason"]] if outcome["reason"] else [],
            "auth_verification_status": getattr(result, "auth_verification_status", None),
            "auth_verification_reasons": getattr(result, "auth_verification_reasons", []),
            "coverage_gaps": getattr(result, "coverage_gaps", []),
        }
        report_path = gen.generate(
            target=self.url,
            findings=findings,
            visited_urls=[self.url],
            checks=self.checks,
            coverage=report_coverage,
            observability=_agent_observability(self.wave_errors, secrets=artifact_secrets),
        )

        console.print(
            f"\n[{outcome['console_style']}]{outcome['label']}"
            f"[/{outcome['console_style']}]  "
            f"[cyan]{len(findings)}[/cyan] finding(s)  "
            f"Report: [cyan]{report_path}[/cyan]"
        )
        if outcome["reason"]:
            console.print(f"  [{outcome['console_style']}]Reason: {outcome['reason']}[/]")
        auth_status = getattr(result, "auth_verification_status", None)
        if auth_status:
            auth_style = "green" if auth_status == "verified" else "yellow"
            reasons = getattr(result, "auth_verification_reasons", [])
            reason_str = f" [dim]({', '.join(reasons)})[/dim]" if (reasons and auth_status != "verified") else ""
            console.print(f"  Auth verification: [{auth_style}]{auth_status}[/{auth_style}]{reason_str}")

        if self.open_report and report_path.exists():
            from wscan.open_policy import open_in_browser
            open_in_browser(str(report_path))

        if self.monitor:
            await self.monitor.emit_status(
                f"{outcome['label']} — {len(findings)} finding(s)",
                outcome["status"],
            )
            # Push findings to dashboard
            for f in findings:
                try:
                    await self.monitor.emit_finding(f.to_dict())
                except Exception:
                    pass

        return result

    # ------------------------------------------------------------------
    # Recon-only mode (ハイブリッドスキャンの Phase 1)
    # ------------------------------------------------------------------

    async def run_recon(self) -> AgentHandoffData:
        """
        偵察モードでエージェントを実行し、発見したURL・Finding・サイト情報を返す。
        URL 発見を主目的としつつ、探索中に見つけた脆弱性仮説も Phase 2 へ渡す。

        Hybrid の Phase 1 は ScanEngine より先に走るため、この間だけ設定済み資格情報を
        登録して偵察中のライブイベントを伏せる（終了時・例外時に解除。Phase 2 は
        ScanEngine が自身の開始時に登録し直す）。
        """
        with self._registered_secret_values():
            return await self._run_recon()

    async def _run_recon(self) -> AgentHandoffData:
        from wscan.llm_agent_browser import AgentBrowserScanner

        console.print(Panel.fit(
            f"[bold cyan]WScan — Agent Recon Mode (Phase 1)[/bold cyan]\n"
            f"Target  : [yellow]{self.url}[/yellow]\n"
            f"LLM     : [blue]{self.llm_provider}[/blue]"
            + (f" / {self.llm_model}" if self.llm_model else "") + "\n"
            f"Steps   : [dim]max {self.max_steps}[/dim]",
            border_style="cyan",
        ))

        if self.monitor:
            await self.monitor.emit_status(
                f"Agent偵察 Phase 1: {self.url} を探索中", "running"
            )

        owner = self._optional_phase_owner()
        if owner is not None and callable(getattr(owner, "fence_active", None)) and owner.fence_active():
            return AgentHandoffData(
                discovered_urls=[],
                findings=[],
                summary="Recon fenced before start.",
                coverage_complete=False,
                coverage_gaps=["phase_fence_active"],
                incomplete_reason="phase_fence_active",
            )

        runtime = self._optional_test_value_runtime()
        if runtime is not None:
            runtime.register_secrets()
            if not self._should_defer_test_values_save():
                runtime.save()

        scanner = AgentBrowserScanner(
            target_url=self.url,
            llm_provider=self.llm_provider,
            llm_model=self.llm_model,
            ollama_url=self.ollama_url,
            llm_base_url=self.llm_base_url,
            llm_fallbacks=self.llm_fallbacks,
            checks=self.checks,
            headless=self.headless,
            auth_user=self.auth_user,
            auth_pass=self.auth_pass,
            login_url=self.login_url,
            max_steps=self.max_steps,
            agent_vision=self.agent_vision,
            monitor=self.monitor,
            recon_mode=True,
            target_urls=self.target_urls,
            access_urls=self.access_urls,
            exclude_urls=self.exclude_urls,
            exclude_fields=self.exclude_fields,
            extra_headers=self.extra_headers,
            totp_secret=self.totp_secret,
            storage_state=self.storage_state,
            harness_output_dir=self.output_dir,
            resume=self.resume,
            proxy=self.proxy,
            llm_timeout_seconds=self.llm_timeout_seconds,
            llm_max_retries=self.llm_max_retries,
            llm_send_policy=self.llm_send_policy,
            allow_external_llm=self.allow_external_llm,
            allowed_llm_endpoints=self.allowed_llm_endpoints,
            saved_connection=self.saved_connection,
            secret_store=self.secret_store,
            config_snapshot=self.config_snapshot,
            llm_api_key=self.llm_api_key,
            scan_budget_state=self.scan_budget_state,
            agent_jit_context=self.agent_jit_context,
            experience_memory=self.agent_experience_memory,
            grounding_tools=self.grounding_tools,
            runtime_profile=self.runtime_profile,
            execution_profile=self.execution_profile,
            exploration_only_feature_enabled=self.exploration_only_feature_enabled,
            test_value_runtime=runtime,
            test_values_supplied=getattr(self, "_has_supplied_test_values", False),
            phase_owner=owner,
        )

        result = await scanner.run()
        result.network_guard_errors = list(getattr(scanner, "_network_guard_errors", ()))
        self.wave_errors.extend(result.network_guard_errors)
        self.wave_errors.extend(getattr(scanner, "_observability_notes", ()))
        _warn_capture_failures(self.wave_errors)
        budget_stopped = str(result.error or "").startswith("llm_budget_exhausted:")
        if result.network_guard_errors:
            result.success = False
            result.coverage_gaps = list(dict.fromkeys([
                *result.coverage_gaps,
                "network_scope_blocked: one or more browser requests were blocked",
            ]))
        from wscan.terminal_outcome import agent_result_outcome
        outcome = agent_result_outcome(result)
        if "vision:text_only" in getattr(result, "coverage_gaps", []):
            (self.output_dir / "agent_vision_note.md").write_text(
                "model has no image input; running text-only (DOM only; visual checks unavailable)\n",
                encoding="utf-8",
            )

        # 初期化・実行のハードエラー（browser-use 未導入=ImportError／provider 不在等）を
        # 「偵察完了」と誤表示しない。呼び出し側の Hybrid 失敗ブランチ（seed 無しで Phase 2 を
        # 続行＋警告）へ委ねるため送出する。`_run_with_time_window_monitor` は
        # `operation_task.result()` で再送出し、caller の except へ伝播する。
        if outcome["status"] == "failed" and not budget_stopped:
            if self.monitor:
                await self.monitor.emit_status(
                    outcome["label"], "warning"
                )
            raise RuntimeError(f"Agent recon failed: {outcome['reason']}")

        findings = _convert_agent_findings(result.findings)

        action = getattr(self.config_snapshot, "on_llm_exhausted", "continue")
        budget_stop = budget_stopped and (action == "stop" or (
            action == "pause" and (self.monitor is None or not self.monitor.has_operator())))
        if budget_stopped and scanner._harness is not None:
            scanner._harness._atomic_write_json(self.output_dir / "evidence.json", {
                "target": self.url, "success": False, "error": result.error,
                "status": "incomplete", "coverage_gaps": result.coverage_gaps,
                "findings": [finding.to_dict() for finding in findings],
                "observability": _agent_observability(self.wave_errors),
            })
        # URL リストを生成: ターゲット URL を先頭に、重複を除去
        all_urls = [self.url]
        for u in result.memory.visited_urls:
            if u not in all_urls:
                all_urls.append(u)

        # 例外を投げずに step 上限/失敗で終わり（error=None・success=False・findings 無し）、
        # かつ新規 URL も得られなかった場合は INCOMPLETE。AgentBrowserScanner はこの状態を
        # 明示的に INCOMPLETE と分類するため、target-only handoff を「偵察完了」と誤表示せず
        # 送出し、呼び出し側の Hybrid 失敗ブランチ（seed 無しで Phase 2 続行＋警告）へ委ねる
        # （run() の incomplete_empty と同型）。ただし URL を1つでも発見していれば
        # partial recon として有効なので、到達性の価値を捨てず handoff を返す。
        if (
            not budget_stopped
            and outcome["status"] in {"incomplete", "aborted"}
            and not findings
            and len(all_urls) <= 1
        ):
            if self.monitor:
                await self.monitor.emit_status(
                    outcome["label"], "warning",
                )
            raise RuntimeError(outcome["message"] or "Agent recon incomplete: no URLs or findings")

        console.print(
            f"\n[bold cyan]Agent偵察完了:[/bold cyan] "
            f"[cyan]{len(all_urls)}[/cyan] URL 発見 / "
            f"[magenta]{len(findings)}[/magenta] Agent Finding"
        )

        return AgentHandoffData(
            discovered_urls=all_urls,
            findings=findings,
            auth_user=self.auth_user,
            auth_pass=self.auth_pass,
            login_url=self.login_url,
            summary=result.final_summary,
            cookies=list(getattr(scanner, "captured_cookies", []) or getattr(result, "cookies", []) or []),
            storage_state=dict(getattr(scanner, "captured_storage_state", {}) or getattr(result, "storage_state", {}) or {}),
            coverage_complete=bool(
                outcome["is_success"] and not getattr(result, "coverage_gaps", [])
            ),
            coverage_gaps=list(getattr(result, "coverage_gaps", []) or []),
            network_guard_errors=list(
                getattr(result, "network_guard_errors", []) or []
            ),
            llm_stop=bool(budget_stop),
            incomplete_reason=(
                result.error if budget_stopped else outcome["reason"] or "agent_recon_incomplete"
                if budget_stopped or outcome["status"] in {"incomplete", "aborted"}
                else ""
            ),
        )
