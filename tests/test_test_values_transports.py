"""API 仕様の明示値と合成値、JSON の型と兄弟欄を固定する。"""
from wscan.api_spec_importer import parse_openapi, _sample_for_name, _example_from_schema
from wscan.injection_point import InjectionPoint
from wscan.test_values_runtime import ValueRuntime
from wscan.scanners.xss import _TYPED_BASELINE_VALUES, _HANDLER_BASELINE_VALUE
from wscan.scanners.privesc import PrivEscScanner
from tests.test_test_values import rule


def test_spec_query_path_and_json_use_resolver_without_overwriting_examples():
    cfg = {"defaults": {"api.number": 7, "api.string": "configured"}}
    runtime = ValueRuntime(cfg)
    spec = {"openapi": "3.0.0", "servers": [{"url": "http://127.0.0.1"}], "paths": {
        "/items/{id}": {"post": {"parameters": [
            {"in": "path", "name": "id", "schema": {"type": "integer"}},
            {"in": "query", "name": "q", "schema": {"type": "string"}},
            {"in": "query", "name": "given", "schema": {"type": "string", "example": "original"}}],
            "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
                "fresh": {"type": "string"}, "number": {"type": "integer"},
                "given": {"type": "string", "default": "original"}}}}}}}}}}
    data = parse_openapi(spec, value_resolver=runtime.spec_value)
    assert data.urls == ["http://127.0.0.1/items/7?q=configured&given=original"]
    assert data.requests[0].json_body == {"fresh": "configured", "number": 7, "given": "original"}


def test_json_siblings_use_typed_rules_and_leave_selected_pointer_for_attack():
    cfg = {"rules": [rule(match={"field": {"mode": "exact", "value": "number"}}, value=9, overwrite=True)]}
    runtime = ValueRuntime(cfg)
    ip = InjectionPoint.for_json_body("POST", "http://127.0.0.1/items", "/probe")
    assert runtime.json_body({"probe": "unchanged", "number": 1}, ip) == {"probe": "unchanged", "number": 9}
    cfg["rules"][0]["value"]["value"] = "wrong type"
    assert ValueRuntime(cfg).json_body({"probe": "unchanged", "number": 1}, ip)["number"] == 1


def test_existing_control_privesc_and_api_samples_remain_unchanged():
    assert _HANDLER_BASELINE_VALUE == "wscanxssbaseline"
    assert _TYPED_BASELINE_VALUES["email"] == "wscanbaseline@example.com"
    assert _TYPED_BASELINE_VALUES["number"] == "1"
    scanner = object.__new__(PrivEscScanner)
    assert scanner._form_payload({"inputs": [{"name": "email"}, {"name": "name"}, {"name": "amount"}, {"name": "other"}]}) == {
        "email": "wscan-action@example.test", "name": "wscan-action", "amount": "1", "other": "wscan-action-probe", "_wscan_probe": "1"}
    assert _sample_for_name("q", {"enum": ["original"]}) == "original"
    assert _example_from_schema({"type": "object", "properties": {"q": {"type": "string"}, "n": {"type": "integer"}}}) == {"q": "test", "n": 1}


def test_postman_keeps_explicit_values_unless_overwrite_is_requested():
    from wscan.api_spec_importer import _detect_and_parse
    collection = {"item": [{"request": {"method": "POST", "url": "http://127.0.0.1/items?q=original%20value",
                  "body": {"mode": "raw", "raw": '{"q":"original"}', "options": {"raw": {"language": "json"}}}}}]}
    normal = ValueRuntime({"defaults": {"api.string": "unused"}})
    seed = _detect_and_parse(collection, value_resolver=normal.spec_value)
    assert seed.urls == ["http://127.0.0.1/items?q=original%20value"]
    assert seed.requests[0].json_body == {"q": "original"}
    overwrite = ValueRuntime({"rules": [rule(value="changed", purpose="crawl", overwrite=True)]})
    seed = _detect_and_parse(collection, value_resolver=overwrite.spec_value)
    assert seed.urls == ["http://127.0.0.1/items?q=changed"]
    assert seed.requests[0].json_body == {"q": "changed"}
