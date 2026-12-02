"""先行パスの契約と、複数ヘッダに対する追加パスの単調性。"""
import base64
import random

import pytest
from tests.fixtures.auth_redaction_stress import auth_redaction_stress_cases

from tests.fixtures import main_auth_redaction as baseline
from wscan import request_logger as logger


@pytest.fixture(autouse=True)
def sensitive_headers():
    logger.clear_sensitive_headers()
    logger.register_sensitive_headers(["X-Custom-Auth"])
    yield
    logger.clear_sensitive_headers()


@pytest.mark.parametrize("first", ["Basic S1abc", "Bearer tok1"])
@pytest.mark.parametrize("joiner", [" ", "\t", ", "])
@pytest.mark.parametrize("quote", ['"', "'"])
def test_quoted_adjacent_sensitive_headers(first, joiner, quote):
    text = f"Authorization: {first}{joiner}{quote}X-Api-Key{quote}: {quote}SECRETKEY9{quote}"
    assert "SECRETKEY9" not in baseline.redact_text(text)
    assert "SECRETKEY9" not in logger.redact_text(text)


@pytest.mark.parametrize("text", [
    'Authorization: Basic S1abc "X-Api-Key": "SECRETKEY9"',
    'Authorization: Digest username="lab_user", nonce="lab_nonce"',
    'Digest api_key="Token" lab_trailing_secret',
    'Authorization: AWS4-HMAC-SHA256 Credential=lab_id, Signature=lab_signature',
    '{"token": "Bearer lab_value", "other": "visible"}',
    'Cookie: session=lab_value',
])
def test_additional_pass_receives_the_unchanged_main_result(monkeypatch, text):
    seen = []

    def observe(value):
        seen.append(value)
        return value

    monkeypatch.setattr(logger, "_redact_additional_auth_text", observe)
    assert logger._HEADER_LINE_AUTH_PATTERN.pattern == baseline._HEADER_LINE_AUTH_PATTERN.pattern
    assert logger._QUOTED_AUTH_SCHEME_PATTERN.pattern == baseline._QUOTED_AUTH_SCHEME_PATTERN.pattern
    assert logger.redact_text(text) == baseline.redact_text(text)
    assert seen[-1] == baseline.redact_text(text)


@pytest.mark.parametrize("value", [
    "<redacted>", "<redacted>, lab_value", "lab_value<redacted>",
    "<redacted>lab_value<redacted>", "<redacted>" * 1000,
])
def test_additional_value_keeps_every_existing_marker(value):
    expected = "<redacted>" * value.count("<redacted>")
    assert logger._mask_additional_value(value) == expected


@pytest.mark.parametrize("scheme", ["Basic", "Bearer"])
@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("separator", [" ", "\t"])
def test_quoted_sensitive_headers_after_sensitive_headers(scheme, quote, separator):
    text = f"Authorization: {scheme} LABFIRST9{separator}{quote}X-Api-Key{quote}: {quote}LABSECOND9{quote}"
    old, new = baseline.redact_text(text), logger.redact_text(text)
    assert "LABFIRST9" not in new
    assert "LABSECOND9" not in old
    assert "LABSECOND9" not in new
    assert new.count("<redacted>") >= old.count("<redacted>")


def test_main_header_code_is_unchanged():
    import ast
    import inspect

    assert ast.dump(ast.parse(inspect.getsource(logger._redact_auth_text))) == ast.dump(
        ast.parse(inspect.getsource(baseline._redact_auth_text)))
    assert logger._HEADER_LINE_AUTH_PATTERN.flags == baseline._HEADER_LINE_AUTH_PATTERN.flags


@pytest.mark.parametrize("case", list(auth_redaction_stress_cases(20000)))
@pytest.mark.parametrize("phase", ["full", "additional"])
def test_auth_stress_shapes_remain_linear(case, phase):
    import statistics
    import time
    from tests.fixtures.auth_redaction_stress import auth_redaction_stress_cases

    function = logger.redact_text if phase == "full" else logger._redact_additional_auth_text
    timings = []
    for size in (20000, 80000):
        value = auth_redaction_stress_cases(size)[case]
        samples = []
        for _ in range(3):
            started = time.perf_counter()
            function(value)
            samples.append(time.perf_counter() - started)
        timings.append(statistics.median(samples))
    assert timings[1] < 0.5
    assert timings[1] < timings[0] * 7 + 0.02


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_multiple_mixed_headers_never_redact_less_than_main(seed):
    rng = random.Random(seed)
    weaker, checked = 0, 0
    for index in range(40000):
        headers, secrets = [], []
        for field in range(rng.randint(2, 5)):
            secret = f"LABSECRET_{seed}_{index}_{field}_{rng.getrandbits(40)}"
            second = secret + "_SECOND"
            mode = rng.choice(["Basic", "Bearer", "Digest", "SigV4"])
            if mode == "Basic":
                secret = base64.b64encode(secret.encode()).decode()
                value = f"Basic {secret}"
            elif mode == "Bearer":
                value = f"Bearer {secret}"
            elif mode == "Digest":
                value = f'Digest username="{secret}", nonce="{second}"'
                secrets.append(second)
            else:
                value = f"AWS4-HMAC-SHA256 Credential={secret}, SignedHeaders=host;x-amz-date, Signature={second}"
                secrets.append(second)
            secrets.append(secret)
            key = rng.choice(["Authorization", "Proxy-Authorization", "X-Api-Key", "X-Custom-Auth"])
            key_quote, value_quote = rng.choice(["", "'", '"']), rng.choice(["", "'", '"'])
            headers.append(f"{key_quote}{key}{key_quote}{rng.choice([': ', '=', ':'])}{value_quote}{value}{value_quote}")
        text = rng.choice([" ", "\t", ", "]).join(headers)
        old, new = baseline.redact_text(text), logger.redact_text(text)
        for secret in secrets:
            if secret not in old:
                checked += 1
                weaker += secret in new
        assert new.count("<redacted>") >= old.count("<redacted>")
    assert checked > 40000
    assert weaker == 0, f"{weaker} values hidden by main survived additional passes"
