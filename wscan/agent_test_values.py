"""Agent/Hybrid 向けの正常入力値提案・文脈拘束入力・開始時スナップショット管理。

秘密の環境変数値はツール結果・プロンプト・チェックポイントへ一切出さず、
実行中メモリ内の文脈拘束参照（URL origin+path、欄名・型、form action/method、
再解決した規則一致）を満たす実入力境界でのみ展開する。
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
from typing import Any, Callable, Mapping, Optional, Sequence
from urllib.parse import urljoin, urlsplit

from wscan import output_masks
from wscan.runtime_scope_guard import ScopePolicy, evaluate_scope
from wscan.test_values import (
    SecretValue,
    ValueContext,
    ValueErrorConfig,
    legacy_value,
    secret_field,
)

SNAPSHOT_FILENAME = "test_values_snapshot.json"
_MAX_BINDINGS = 512
_MAX_SUMMARY_ENV_NAMES = 20


def _url_key(url: str) -> tuple[str, str, str]:
    """scheme・host(:port)・path を正規化した比較鍵。query/fragment は含めない。"""
    parts = urlsplit(str(url or "").strip())
    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    path = parts.path or "/"
    return (scheme, netloc, path)


def _atomic_write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    payload = output_masks.mask(json.dumps(data, ensure_ascii=False, indent=2))
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    mode = 0o600
    fd = os.open(str(tmp), flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "posix":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def save_test_values_snapshot(output_dir: Path, runtime: Any) -> bool:
    """ValueRuntime の伏字済み象徴スナップショットを送信前に原子的保存する。"""
    if runtime is None or output_dir is None:
        return True
    try:
        runtime.register_secrets()
        snap = runtime.snapshot()
        _atomic_write_json(Path(output_dir) / SNAPSHOT_FILENAME, snap)
        _atomic_write_json(Path(output_dir) / "effective_values.json", snap)
        return True
    except Exception:
        return False


def load_test_values_snapshot(scan_dir: Path) -> Optional[dict]:
    """保存済みスナップショットがあれば返す（無い・読めなければ None）。"""
    path = Path(scan_dir) / SNAPSHOT_FILENAME
    try:
        if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def summarize_snapshot_for_ui(snapshot: Optional[Mapping[str, Any]]) -> dict[str, Any]:
    """Resume 表示用の読み取り専用サマリ。生の個別値・秘密値は一切含めない。"""
    if not isinstance(snapshot, Mapping):
        return {
            "frozen": True,
            "legacy": True,
            "active_profile": "",
            "active_profile_name": "",
            "rule_count": 0,
            "default_count": 0,
            "override_count": 0,
        }
    cfg = snapshot.get("config") if isinstance(snapshot.get("config"), Mapping) else {}
    active_id = str(cfg.get("active_profile") or "")
    profiles = cfg.get("profiles") if isinstance(cfg.get("profiles"), list) else []
    active_name = ""
    profile_rules = 0
    for prof in profiles:
        if isinstance(prof, Mapping) and prof.get("id") == active_id:
            active_name = str(prof.get("name") or "")
            profile_rules = len(prof.get("rules") or [])
            break
    overrides = snapshot.get("overrides") if isinstance(snapshot.get("overrides"), Mapping) else {}
    rules = cfg.get("rules") if isinstance(cfg.get("rules"), list) else []
    defaults = cfg.get("defaults") if isinstance(cfg.get("defaults"), Mapping) else {}
    return {
        "frozen": True,
        "legacy": False,
        "active_profile": active_id,
        "active_profile_name": active_name,
        "rule_count": len(rules) + profile_rules,
        "default_count": len(defaults),
        "override_count": len(overrides),
    }


def summarize_test_values_for_prompt(runtime: Any) -> str:
    """Agent プロンプト用の簡潔な要約。秘密値や全規則のダンプは絶対に含めない。"""
    if runtime is None:
        return ""
    state = getattr(runtime, "state", None)
    if not isinstance(state, Mapping):
        return ""
    cfg = state.get("config") if isinstance(state.get("config"), Mapping) else {}
    active_id = str(cfg.get("active_profile") or "")
    profiles = cfg.get("profiles") if isinstance(cfg.get("profiles"), list) else []
    active_prof = next(
        (p for p in profiles if isinstance(p, Mapping) and p.get("id") == active_id),
        None,
    )
    active_name = str(active_prof.get("name") or "") if active_prof else ""
    global_rules = cfg.get("rules") if isinstance(cfg.get("rules"), list) else []
    prof_rules = active_prof.get("rules") if isinstance(active_prof, Mapping) and isinstance(active_prof.get("rules"), list) else []
    enabled_rules = [r for r in (*prof_rules, *global_rules) if isinstance(r, Mapping) and r.get("enabled", True)]
    defaults_count = len(cfg.get("defaults") or {}) + len((active_prof or {}).get("defaults") or {})
    overrides_count = len(state.get("overrides") or {})
    env_names = sorted({
        str(r.get("value", {}).get("name") or "")
        for r in enabled_rules
        if isinstance(r.get("value"), Mapping) and r["value"].get("generator") == "env"
        and str(r["value"].get("name") or "").startswith("WSCAN_TV_")
    })

    lines = [
        "## Normal Test Value Suggestions (Optional)",
        "You may call `suggest_test_value(field_name, field_type, url, method?, carrier?, operation?)` "
        "to get an optional normal input suggestion for in-scope form fields.",
        "Suggestions are advisory only — you remain free to choose different values or attack payloads.",
        f"- Active profile: {active_name or '(none)'}" + (f" ({active_id})" if active_id else ""),
        f"- Configured scope summary: {len(enabled_rules)} enabled rule(s), "
        f"{defaults_count} default override(s), {overrides_count} per-scan override(s).",
    ]
    if env_names:
        shown = ", ".join(env_names[:_MAX_SUMMARY_ENV_NAMES])
        extra = f" (+{len(env_names) - _MAX_SUMMARY_ENV_NAMES} more)" if len(env_names) > _MAX_SUMMARY_ENV_NAMES else ""
        lines.append(f"- Environment-backed symbolic references: {shown}{extra}")
        lines.append(
            "- Raw environment values are never shown. When `suggest_test_value` returns "
            "`{kind: \"environment\", name, binding_id}` with `trusted_input_available: true`, "
            "use `input_bound_test_value(index, binding_id)` on that exact matching field. "
            "Never type placeholder names or redacted markers as literal values."
        )
    return "\n".join(lines)


@dataclass(frozen=True)
class BoundTestValue:
    """メモリ内のみに保持する文脈拘束済みの秘密テスト値参照。"""

    binding_id: str
    url_key: tuple[str, str, str]
    field: str
    field_type: str | None
    method: str | None
    carrier: str | None
    operation: str | None
    form_action_key: tuple[str, str, str] | None
    purpose: str
    rule_id: str
    env_name: str
    secret: SecretValue


class AgentTestValueAdvisor:
    """Agent の共有解決器アクセスと文脈拘束済み入力を司る境界オブジェクト。"""

    def __init__(
        self,
        *,
        runtime: Any,
        scope_policy: ScopePolicy,
        target_urls: Sequence[str],
        access_urls: Sequence[str] = (),
        exclude_urls: Sequence[str] = (),
        exclude_fields: Sequence[str] = (),
        permission_boundary: Any = None,
        runtime_profile: str = "standard",
        execution_profile: str = "agent",
        audit_hook: Optional[Callable[[dict[str, Any]], None]] = None,
        phase_owner: Any = None,
    ) -> None:
        self.runtime = runtime
        self.scope_policy = scope_policy
        self.target_urls = list(target_urls)
        self.access_urls = list(access_urls)
        self.exclude_urls = list(exclude_urls)
        self.exclude_fields = [str(f).strip() for f in exclude_fields if str(f).strip()]
        self._excluded_fields_lower = {f.lower() for f in self.exclude_fields}
        self.permission_boundary = permission_boundary
        self.runtime_profile = str(runtime_profile or "standard")
        self.execution_profile = str(execution_profile or "agent")
        self.audit_hook = audit_hook
        self.phase_owner = phase_owner
        self._bindings: dict[str, BoundTestValue] = {}

    def _emit_audit(self, event: dict[str, Any]) -> None:
        if self.audit_hook is not None:
            try:
                self.audit_hook(event)
            except Exception:
                pass

    def can_suggest(self) -> tuple[bool, str]:
        if self.runtime is None:
            return False, "test_values_runtime_unavailable"
        if self.runtime_profile == "minimal":
            return False, "runtime_profile_minimal_disallows_optional_tools"
        if self.permission_boundary is not None:
            perms = getattr(self.permission_boundary, "permissions", None)
            if perms is None:
                return False, "permission_boundary_unconfigured"
            if "suggest_test_value" not in perms.allowed_agent_actions:
                return False, f"execution_profile_unsupported:{self.execution_profile}"
        elif self.execution_profile not in ("agent", "hybrid"):
            return False, f"execution_profile_unsupported:{self.execution_profile}"
        return True, ""

    def can_trusted_input(self) -> tuple[bool, str]:
        if self.phase_owner is not None and callable(getattr(self.phase_owner, "fence_active", None)) and self.phase_owner.fence_active():
            return False, "phase_fence_active"
        ok, reason = self.can_suggest()
        if not ok:
            return False, reason
        if self.permission_boundary is not None:
            perms = getattr(self.permission_boundary, "permissions", None)
            if perms is None:
                return False, "permission_boundary_unconfigured"
            if not perms.allow_state_changing_network:
                return False, f"trusted_input_unsupported_for_profile:{self.execution_profile}"
            if "input_bound_test_value" not in perms.allowed_agent_actions:
                return False, f"trusted_input_unsupported_for_profile:{self.execution_profile}"
        elif self.execution_profile not in ("agent", "hybrid"):
            return False, f"trusted_input_unsupported_for_profile:{self.execution_profile}"
        return True, ""

    def _url_allowed(self, url: str) -> bool:
        from wscan.llm_agent_browser import security_probe_allowed

        clean = str(url or "").strip()
        if not clean or output_masks.is_unresolved(clean):
            return False
        parsed = urlsplit(clean)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return False
        if not self.scope_policy.is_configured:
            return False
        if not evaluate_scope(clean, self.scope_policy).allowed:
            return False
        return security_probe_allowed(
            clean,
            self.target_urls,
            self.exclude_urls,
            access_urls=self.access_urls,
        )

    def _env_name_for_rule(self, rule_id: str) -> str:
        if not rule_id or self.runtime is None:
            return ""
        for _src, rule in self.runtime.resolver.rules():
            if rule.get("id") == rule_id and isinstance(rule.get("value"), Mapping):
                if rule["value"].get("generator") == "env":
                    name = str(rule["value"].get("name") or "")
                    if name.startswith("WSCAN_TV_"):
                        return name
        return ""

    def _mint_binding(self, bound: BoundTestValue) -> None:
        if len(self._bindings) >= _MAX_BINDINGS:
            oldest = next(iter(self._bindings))
            self._bindings.pop(oldest, None)
        self._bindings[bound.binding_id] = bound

    def suggest(
        self,
        field_name: str,
        field_type: str = "text",
        url: str = "",
        *,
        method: Optional[str] = None,
        carrier: Optional[str] = None,
        operation: Optional[str] = None,
        form_action: Optional[str] = None,
        purpose: str = "baseline",
    ) -> dict[str, Any]:
        """共有 Resolver を使って象徴的な候補を返す（通信・設定変更はしない）。"""
        ok, unsupported_reason = self.can_suggest()
        if not ok:
            res = {"status": "unsupported", "reason": unsupported_reason, "advisory": True}
            self._emit_audit({"tool": "suggest_test_value", "status": "unsupported", "reason": unsupported_reason})
            return res

        clean_url = str(url or "").strip()
        if not self._url_allowed(clean_url):
            res = {"status": "denied", "reason": "out_of_scope_or_excluded", "advisory": True}
            self._emit_audit({"tool": "suggest_test_value", "status": "denied", "reason": "out_of_scope_or_excluded"})
            return res

        clean_field = str(field_name or "").strip()
        if not clean_field or len(clean_field) > 256:
            return {"status": "denied", "reason": "invalid_field_name", "advisory": True}
        if clean_field.lower() in self._excluded_fields_lower:
            res = {"status": "denied", "reason": "excluded_field", "advisory": True}
            self._emit_audit({"tool": "suggest_test_value", "status": "denied", "reason": "excluded_field"})
            return res

        norm_type = str(field_type or "text").strip().lower() or "text"
        if norm_type in {"password", "hidden", "file"} or secret_field(clean_field):
            res = {
                "status": "protected",
                "reason": "protected",
                "value": None,
                "source": "protected",
                "advisory": True,
            }
            self._emit_audit({"tool": "suggest_test_value", "status": "protected", "field": clean_field})
            return res

        norm_method = str(method).strip().upper() if isinstance(method, str) and method.strip() else None
        norm_carrier = str(carrier).strip().lower() if isinstance(carrier, str) and carrier.strip() else None
        norm_operation = str(operation).strip() if isinstance(operation, str) and operation.strip() else None
        norm_purpose = "crawl" if str(purpose or "").strip().lower() == "crawl" else "baseline"

        form_action_key = None
        if isinstance(form_action, str) and form_action.strip():
            resolved_action = urljoin(clean_url, form_action.strip())
            if not self._url_allowed(resolved_action):
                return {"status": "denied", "reason": "form_action_out_of_scope", "advisory": True}
            form_action_key = _url_key(resolved_action)

        ctx = ValueContext(
            url=clean_url,
            field=clean_field,
            method=norm_method,
            carrier=norm_carrier,
            type=norm_type,
            operation=norm_operation,
            purpose=norm_purpose,
            protected=False,
        )
        kind, builtin = legacy_value(ctx)
        self.runtime.register_secrets()
        try:
            resolved = self.runtime.resolver.resolve(ctx, builtin, kind)
        except ValueErrorConfig as exc:
            return {"status": "denied", "reason": str(exc), "advisory": True}

        if resolved.get("rule_id"):
            self.runtime.state.setdefault("selected", {})[ctx.key()] = resolved["rule_id"]
        # 連番や採用規則の状態更新があれば送信前に保存する（失敗時は例外を送出して fail-closed）。
        self.runtime.save()

        raw_val = resolved["value"]
        if isinstance(raw_val, SecretValue):
            env_name = self._env_name_for_rule(resolved.get("rule_id", ""))
            if not env_name:
                return {
                    "status": "unsupported",
                    "reason": "unrecognized_environment_rule",
                    "trusted_input_available": False,
                    "advisory": True,
                }
            trusted_ok, trusted_reason = self.can_trusted_input()
            if not trusted_ok:
                res = {
                    "status": "unsupported",
                    "value": {"kind": "environment", "name": env_name},
                    "trusted_input_available": False,
                    "reason": trusted_reason,
                    "source": resolved["source"],
                    "rule_id": resolved["rule_id"],
                    "matched": list(resolved["matched"]),
                    "ignored": list(resolved["ignored"]),
                    "advisory": True,
                }
                self._emit_audit({
                    "tool": "suggest_test_value",
                    "status": "unsupported",
                    "env_name": env_name,
                    "reason": trusted_reason,
                })
                return res
            binding_id = "tvb_" + secrets.token_hex(12)
            self._mint_binding(BoundTestValue(
                binding_id=binding_id,
                url_key=_url_key(clean_url),
                field=clean_field,
                field_type=norm_type,
                method=norm_method,
                carrier=norm_carrier,
                operation=norm_operation,
                form_action_key=form_action_key,
                purpose=norm_purpose,
                rule_id=resolved["rule_id"],
                env_name=env_name,
                secret=raw_val,
            ))
            res = {
                "status": "suggested",
                "value": {
                    "kind": "environment",
                    "name": env_name,
                    "binding_id": binding_id,
                },
                "trusted_input_available": True,
                "source": resolved["source"],
                "rule_id": resolved["rule_id"],
                "matched": list(resolved["matched"]),
                "ignored": list(resolved["ignored"]),
                "overwrite": bool(resolved["overwrite"]),
                "advisory": True,
            }
            self._emit_audit({
                "tool": "suggest_test_value",
                "status": "suggested",
                "kind": "environment",
                "env_name": env_name,
                "rule_id": resolved["rule_id"],
            })
            return res

        res = {
            "status": "suggested",
            "value": raw_val,
            "source": resolved["source"],
            "rule_id": resolved["rule_id"],
            "matched": list(resolved["matched"]),
            "ignored": list(resolved["ignored"]),
            "overwrite": bool(resolved["overwrite"]),
            "advisory": True,
        }
        if resolved.get("reason"):
            res["reason"] = resolved["reason"]
        self._emit_audit({
            "tool": "suggest_test_value",
            "status": "suggested",
            "source": resolved["source"],
            "rule_id": resolved["rule_id"],
        })
        return res

    async def _inspect_live_context(self, browser_session: Any, index: int) -> tuple[Optional[dict[str, Any]], str]:
        """ブラウザの実状態から URL・要素・所属 form のメタデータを取得する。"""
        if browser_session is None:
            return None, "missing_browser_context"

        from wscan.agent_page_bridge import (
            decode_evaluate_result,
            get_current_page,
            get_current_page_url,
        )

        page, _ = await get_current_page(browser_session)
        current_url, url_err = await get_current_page_url(browser_session, page=page)
        if not current_url:
            return None, url_err or "missing_current_url"

        if not callable(getattr(browser_session, "get_element_by_index", None)):
            return None, "element_lookup_unavailable"
        node = await browser_session.get_element_by_index(index)
        if node is None:
            return None, "element_not_found"

        attrs = dict(getattr(node, "attributes", None) or {})
        tag_name = str(getattr(node, "tag_name", "") or "").lower()
        actual_name = str(attrs.get("name") or attrs.get("id") or "").strip()
        raw_type = str(attrs.get("type") or "").strip().lower()
        actual_type = raw_type or ("textarea" if tag_name == "textarea" else "select" if tag_name == "select" else "text")

        form_action = ""
        form_method = ""
        # テスト用の構造化メタデータまたは実際の DOM フォームから所属 form の action/method を確認する。
        if callable(getattr(browser_session, "get_form_context_for_index", None)):
            try:
                fc = browser_session.get_form_context_for_index(index)
                fc = await fc if hasattr(fc, "__await__") else fc
                if isinstance(fc, Mapping):
                    form_action = str(fc.get("action") or "")
                    form_method = str(fc.get("method") or "")
            except Exception:
                pass
        elif page is not None and callable(getattr(page, "evaluate", None)) and actual_name:
            try:
                raw_fc = await page.evaluate(
                    """(targetName) => {
                      const nodes = [...document.querySelectorAll('input,textarea,select')].filter(
                        (el) => (el.name || el.id) === targetName
                      );
                      if (nodes.length !== 1) return { ambiguous: nodes.length > 1 };
                      const form = nodes[0].form;
                      if (!form) return { in_form: false };
                      return {
                        in_form: true,
                        action: form.getAttribute('action') || location.href,
                        method: (form.getAttribute('method') || 'GET').toUpperCase(),
                      };
                    }""",
                    actual_name,
                )
            except Exception as exc:
                return None, f"form_context_inspect_failed:{type(exc).__name__}"
            fc, eval_err = decode_evaluate_result(raw_fc, expected="dict")
            if eval_err or fc is None:
                return None, f"form_context_inspect_failed:{eval_err}"
            if isinstance(fc.get("ambiguous"), bool):
                if fc["ambiguous"]:
                    return None, "ambiguous_target_element"
                return None, "target_element_not_found"
            if not isinstance(fc.get("in_form"), bool):
                return None, "form_context_inspect_failed:invalid_shape"
            if fc["in_form"]:
                raw_action = fc.get("action", "")
                raw_method = fc.get("method", "")
                if (raw_action is not None and not isinstance(raw_action, str)) or (
                    raw_method is not None and not isinstance(raw_method, str)
                ):
                    return None, "form_context_inspect_failed:invalid_form_metadata"
                form_action = str(raw_action or "")
                form_method = str(raw_method or "")

        return {
            "url": current_url,
            "node": node,
            "field": actual_name,
            "field_type": actual_type,
            "form_action": urljoin(current_url, form_action) if form_action else "",
            "form_method": form_method.upper() if form_method else "",
        }, ""

    async def input_bound(
        self,
        index: int,
        binding_id: str,
        *,
        browser_session: Any,
        clear: bool = True,
    ) -> dict[str, Any]:
        """文脈拘束済み参照を検証し、一致する要素へだけ秘密値を入力する。"""
        trusted_ok, trusted_reason = self.can_trusted_input()
        if not trusted_ok:
            res = {"status": "denied", "reason": trusted_reason}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": trusted_reason})
            return res

        if not isinstance(binding_id, str) or not binding_id.startswith("tvb_"):
            res = {"status": "denied", "reason": "unknown_or_unbound_reference"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": "unknown_or_unbound_reference"})
            return res
        binding = self._bindings.get(binding_id)
        if binding is None:
            res = {"status": "denied", "reason": "unknown_or_unbound_reference"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": "unknown_or_unbound_reference"})
            return res

        live, err = await self._inspect_live_context(browser_session, index)
        if err or live is None:
            res = {"status": "denied", "reason": err or "missing_browser_context"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res

        current_url = live["url"]
        if not self._url_allowed(current_url):
            res = {"status": "denied", "reason": "out_of_scope_or_excluded"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res
        # host のみ一致するリダイレクト先や別パスへの転送を拒否する。
        if _url_key(current_url) != binding.url_key:
            res = {"status": "denied", "reason": "url_context_mismatch"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res

        actual_field = live["field"]
        actual_type = live["field_type"]
        if (not actual_field or actual_field.lower() in self._excluded_fields_lower
                or actual_type in {"password", "hidden", "file"} or secret_field(actual_field)):
            res = {"status": "denied", "reason": "protected_element"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res
        if actual_field != binding.field:
            res = {"status": "denied", "reason": "field_mismatch"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res
        if binding.field_type and actual_type != binding.field_type:
            res = {"status": "denied", "reason": "field_type_mismatch"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res

        actual_action = live["form_action"]
        actual_method = live["form_method"]
        if actual_action:
            if not self._url_allowed(actual_action):
                res = {"status": "denied", "reason": "form_action_out_of_scope"}
                self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
                return res
            if binding.form_action_key is not None and _url_key(actual_action) != binding.form_action_key:
                res = {"status": "denied", "reason": "form_action_mismatch"}
                self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
                return res
        elif binding.form_action_key is not None:
            res = {"status": "denied", "reason": "form_action_mismatch"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res

        if actual_method and binding.method and actual_method != binding.method:
            res = {"status": "denied", "reason": "method_mismatch"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res

        # 後から取得できた form の method/action を含めて再解決し、別の規則・env へ暗黙置換しない。
        live_method = actual_method or binding.method
        live_carrier = "form" if (actual_action or actual_method) else binding.carrier
        live_operation = (
            f"{live_method} {urlsplit(actual_action).path or '/'}"
            if live_method and actual_action else binding.operation
        )
        live_ctx = ValueContext(
            url=current_url,
            field=actual_field,
            method=live_method,
            carrier=live_carrier,
            type=actual_type,
            operation=live_operation,
            purpose=binding.purpose,
            protected=False,
        )
        kind, builtin = legacy_value(live_ctx)
        self.runtime.register_secrets()
        try:
            rechecked = self.runtime.resolver.resolve(live_ctx, builtin, kind)
        except ValueErrorConfig:
            return {"status": "denied", "reason": "context_mismatch_rule_changed"}

        rechecked_env = self._env_name_for_rule(rechecked.get("rule_id", ""))
        if (rechecked.get("rule_id") != binding.rule_id
                or not isinstance(rechecked.get("value"), SecretValue)
                or rechecked_env != binding.env_name):
            res = {"status": "denied", "reason": "context_mismatch_rule_changed"}
            self._emit_audit({"tool": "input_bound_test_value", "status": "denied", "reason": res["reason"]})
            return res

        # 検証通過後の信頼された入力シンクでのみ実値を展開する。
        raw_secret = binding.secret.reveal()
        node = live["node"]
        try:
            if callable(getattr(browser_session, "type_bound_secret", None)):
                await browser_session.type_bound_secret(
                    node=node,
                    text=raw_secret,
                    clear=bool(clear),
                    env_name=binding.env_name,
                )
            else:
                from browser_use.browser.events import TypeTextEvent

                event = browser_session.event_bus.dispatch(
                    TypeTextEvent(
                        node=node,
                        text=raw_secret,
                        clear=bool(clear),
                        is_sensitive=True,
                        sensitive_key_name=binding.env_name,
                    )
                )
                await event
                await event.event_result(raise_if_any=True, raise_if_none=False)
        except Exception as exc:
            return {"status": "error", "reason": f"input_failed:{type(exc).__name__}"}

        res = {
            "status": "typed",
            "kind": "environment",
            "name": binding.env_name,
            "field": binding.field,
        }
        self._emit_audit({
            "tool": "input_bound_test_value",
            "status": "typed",
            "env_name": binding.env_name,
            "field": binding.field,
            "rule_id": binding.rule_id,
        })
        return res

    def register_controller_actions(self, controller: Any) -> tuple[str, ...]:
        """許可されたプロファイル範囲でのみ browser-use Controller へ登録する。"""
        registered: list[str] = []
        suggest_ok, _ = self.can_suggest()
        if not suggest_ok:
            return ()

        def _action_result(payload: dict[str, Any]):
            text = output_masks.mask(json.dumps(payload, ensure_ascii=False))
            try:
                from browser_use import ActionResult
                return ActionResult(extracted_content=text, long_term_memory=text)
            except Exception:
                return text

        def suggest_test_value(
            field_name: str,
            field_type: str = "text",
            url: str = "",
            method: Optional[str] = None,
            carrier: Optional[str] = None,
            operation: Optional[str] = None,
        ):
            res = self.suggest(
                field_name=field_name,
                field_type=field_type,
                url=url,
                method=method,
                carrier=carrier,
                operation=operation,
            )
            return _action_result(res)

        controller.action(
            "Suggest an optional normal test value for an in-scope field. "
            "Environment-backed suggestions return a symbolic descriptor and binding_id, never raw secret values."
        )(suggest_test_value)
        registered.append("suggest_test_value")

        trusted_ok, _ = self.can_trusted_input()
        if trusted_ok:
            # browser_session は browser-use 0.12 の特別注入引数。注釈を付けると
            # 既定型（BrowserSession）との一致検証が走り Any 等で登録失敗するため無注釈にする。
            async def input_bound_test_value(
                index: int,
                binding_id: str,
                browser_session,
                clear: bool = True,
            ):
                res = await self.input_bound(
                    index=index,
                    binding_id=binding_id,
                    browser_session=browser_session,
                    clear=clear,
                )
                return _action_result(res)

            controller.action(
                "Type an environment-backed suggested test value into an element using a binding_id "
                "from suggest_test_value after verifying URL, field, and form context."
            )(input_bound_test_value)
            registered.append("input_bound_test_value")

        return tuple(registered)
