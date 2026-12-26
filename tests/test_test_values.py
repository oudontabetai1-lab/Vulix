"""規則と生成の境界。値の出所・制限・再開を外部通信なしで検証する。"""
from dataclasses import replace
import json
import time

import pytest

from wscan.test_values import (
    BUILTINS, READONLY, Resolver, SecretValue, ValueContext, ValueErrorConfig, describe,
    legacy_value, parse_overrides, safe_regex, select_config, validate,
)
from wscan.test_values_runtime import ValueRuntime


def rule(rid="one", value="custom", **extra):
    return {"id": rid, "match": {"field": {"mode": "exact", "value": "q"}},
            "value": {"generator": "fixed", "value": value}, **extra}


def resolver(config=None, **kwargs):
    return Resolver(config or {}, {"seed": "01" * 32, "started_at": "2000-01-01T00:00:00+00:00"}, **kwargs)


CTX = ValueContext(url="http://127.0.0.1/items", field="q", method="POST", carrier="form", type="text")


def test_precedence_and_first_match_and_preview():
    cfg = {"defaults": {"fallback": "global"}, "rules": [rule("global")],
           "active_profile": "p", "profiles": [{"id": "p", "name": "Profile",
              "defaults": {"fallback": "profile"}, "rules": [rule("first", "profile-rule"), rule("second")]}]}
    result = resolver(cfg).resolve(CTX, "test")
    assert result["value"] == "profile-rule"
    assert result["rule_id"] == "first"
    assert result["matched"] == ["first", "second", "global"]
    assert resolver(cfg, overrides={"q": "runtime"}).resolve(CTX, "test")["value"] == "runtime"
    cfg["profiles"][0]["rules"] = []
    assert resolver(cfg).resolve(CTX, "test")["source"] == "rule"
    cfg["rules"] = []
    assert resolver(cfg).resolve(CTX, "test")["value"] == "profile"
    cfg["active_profile"] = ""
    assert resolver(cfg).resolve(CTX, "test")["value"] == "global"
    assert resolver().resolve(CTX, "test")["source"] == "builtin"


@pytest.mark.parametrize("protected,typ", [(True, "text"), (False, "hidden"), (False, "password"), (False, "file")])
def test_protected_values_ignore_rules_and_explicit_override(protected, typ):
    result = resolver({"rules": [rule()]}, overrides={"q": "override"}).resolve(
        replace(CTX, protected=protected, type=typ), "original")
    assert result["value"] == "original" and result["reason"] == "protected"


@pytest.mark.parametrize("pattern", ["(a|aa)+$", "(a+)+", "(?:a)+", "a*?", "a++", "a*a*a*",
                                    "(?=a)a", "(a)\\1", "(?i)a", "((a))", "(a)(b)(c)"])
def test_regex_rejects_unbounded_work(pattern):
    with pytest.raises(ValueErrorConfig):
        safe_regex(pattern)


def test_regex_work_limit_and_match_cache():
    with pytest.raises(ValueErrorConfig):
        safe_regex("|".join("abcdefghijklmnopqrstu"))
    start = time.perf_counter()
    pattern = safe_regex(".*.*Z")
    assert pattern.fullmatch("a" * 100) is None
    assert time.perf_counter() - start < 1
    rules = [rule(str(i), match={"field": {"mode": "regex", "value": "a.*Z"}}) for i in range(500)]
    r = resolver({"rules": rules})
    context = replace(CTX, field="a" * 100)
    r.resolve(context, "test")
    cache = dict(r.cache)
    r.resolve(context, "test")
    assert r.cache == cache and len(r.cache) == 500
    assert len(r.patterns) == 1


def test_unknown_conditions_and_long_regex_target_do_not_match():
    r = resolver({"rules": [rule(match={"method": "POST"}), rule("url", match={
        "url": {"mode": "regex", "value": ".*"}})]})
    result = r.resolve(replace(CTX, url="http://127.0.0.1/" + "a" * 101, method=None), "test")
    assert result["value"] == "test"
    assert {x["reason"] for x in result["ignored"]} == {"unknown:method", "regex_target_too_long:url"}
    r = resolver({"rules": [rule(match={"url": {"mode": "regex", "value": r"http://127\.0\.0\.1/items"}})]})
    assert r.resolve(replace(CTX, url=CTX.url + "?different=1"), "test")["value"] == "custom"


@pytest.mark.parametrize("generator", ["uuid", "random", "datetime", "sequence", "boundary_min", "boundary_max"])
def test_generation_is_stable_across_resume(generator):
    cfg = {"rules": [rule(value={})]}
    cfg["rules"][0]["value"] = {"generator": generator}
    runtime = ValueRuntime(cfg)
    ctx = replace(CTX, constraints={"min": "2", "max": "9"})
    first = runtime.resolver.resolve(ctx, "test")["value"]
    assert runtime.resolver.resolve(ctx, "test")["value"] == first
    resumed = ValueRuntime({"defaults": {"fallback": "changed"}}, snapshot=runtime.snapshot())
    assert resumed.resolver.resolve(ctx, "test")["value"] == first
    assert resumed.state["started_at"] == runtime.state["started_at"]


def test_sequence_cap_returns_builtin_and_never_reuses_number():
    r = resolver({"rules": [{**rule(), "value": {"generator": "sequence"}}]})
    r.state["numbers"] = {str(i): i for i in range(10000)}
    result = r.resolve(CTX, "test")
    assert result["value"] == "test" and result["reason"] == "test_value_sequence_limit"


def test_env_is_symbolic_masked_and_bound_to_resume():
    cfg = {"rules": [{**rule(), "value": {"generator": "env", "name": "WSCAN_TV_FIXTURE"}}]}
    runtime = ValueRuntime(cfg, environ={"WSCAN_TV_FIXTURE": "fixture-secret"})
    value = runtime.resolver.resolve(CTX, "test")["value"]
    assert isinstance(value, SecretValue) and value.reveal() == "fixture-secret"
    assert "fixture-secret" not in json.dumps({"value": value}) + str(value) + repr(value)
    saved = runtime.snapshot()
    assert "fixture-secret" not in json.dumps(saved)
    ValueRuntime(snapshot=saved, environ={"WSCAN_TV_FIXTURE": "fixture-secret"})
    for env in ({}, {"WSCAN_TV_FIXTURE": "different-secret"}):
        with pytest.raises(ValueErrorConfig):
            ValueRuntime(snapshot=saved, environ=env)
    for value in (None, "", "abc"):
        with pytest.raises(ValueErrorConfig):
            ValueRuntime(cfg, environ={"WSCAN_TV_FIXTURE": value})


def test_validation_rejects_readonly_secret_regex_and_limits():
    invalid = [
        {"defaults": {"control.nosql": "changed"}}, {"defaults": {"hint.password": "changed"}},
        {"rules": [rule(match={"field": {"mode": "exact", "value": "api_key"}})]},
        {"rules": [{**rule(), "value": {"generator": "env", "name": "OPENAI_API_KEY"}}]},
        {"rules": [{**rule(), "per_submission": True}]},
        {"rules": [rule(match={"field": {"mode": "regex", "value": "(a|aa)+"}})]},
        {"rules": [rule(str(i)) for i in range(501)]}, {"profiles": [{}] * 51},
        {"defaults": {"fallback": "x" * 4097}}, {"revision": True},
    ]
    for cfg in invalid:
        with pytest.raises(ValueErrorConfig):
            validate(cfg)
    with pytest.raises(ValueErrorConfig):
        parse_overrides(["password=plain"])
    assert parse_overrides(["q=a=b"]) == {"q": "a=b"}


def test_type_guard_and_operation_and_stable_input_identity():
    cfg = {"rules": [rule(match={"operation": {"mode": "exact", "value": "POST /items"}}, value="2")]}
    r = resolver(cfg)
    assert r.resolve(CTX, 1)["value"] == 1
    context = replace(CTX, operation="POST /items", carrier="json", json_type="integer", pointer="/a/q")
    assert r.resolve(context, 1)["value"] == 1
    cfg["rules"][0]["value"]["value"] = 2
    assert resolver(cfg).resolve(context, 1)["value"] == 2
    assert context.key() != replace(context, pointer="/b/q").key()
    assert context.key() != replace(context, method="GET").key()
    assert context.key() != replace(context, carrier="query").key()


def test_config_precedence_profiles_and_readonly_inventory():
    a, b, c = [{"defaults": {"fallback": v}} for v in ("saved", "yaml", "request")]
    assert select_config(a, b, c)["defaults"]["fallback"] == "request"
    assert select_config(a, b)["defaults"]["fallback"] == "yaml"
    assert select_config(a)["defaults"]["fallback"] == "saved"
    assert select_config(a, {})["defaults"] == {}
    config = validate({"profiles": [{"id": "p", "name": "Profile"}]})
    assert select_config(request=config, profile="Profile")["active_profile"] == "p"
    shown = {v["id"]: v for v in describe(config)["builtins"]}
    assert all(not shown[k]["editable"] for k in READONLY)
    assert BUILTINS["fallback"] == "test"


def test_originals_are_not_captured_on_resume_and_changed_value_is_replaced():
    runtime = ValueRuntime()
    control = {"index": 0, "name": "q", "id": "", "tag": "INPUT", "type": "text", "value": "valid",
               "valid": True, "constraints": {}}
    meta = {"index": 0, "action": CTX.url, "method": "POST", "controls": [control]}
    runtime.recording = True
    runtime.capture(CTX.url, meta)
    assert runtime.form_values(CTX.url, meta)[0]["keep"]
    changed = {**meta, "controls": [{**control, "value": "prior_attack"}]}
    assert runtime.form_values(CTX.url, changed)[0]["value"] == "test"
    resumed = ValueRuntime(snapshot=runtime.snapshot())
    resumed.recording = True
    resumed.capture(CTX.url, changed)
    assert resumed.form_values(CTX.url, changed)[0]["value"] == "test"
    legacy = ValueRuntime({"defaults": {"fallback": "new"}}, legacy_resume=True)
    assert legacy.form_values(CTX.url, meta)[0]["value"] == "test"
