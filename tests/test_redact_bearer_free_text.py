"""自由テキスト中の Authorization / Bearer 等の認証情報の伏せ字化テスト。

通常層と Agent 層で共有している redact_text が、自由テキスト中の
Authorization ヘッダ行、JSON 値、認証スキーム（Bearer / Basic / Token 等）の
値を適切に伏せ、スキーム名とキー名を保持しつつ、非機密の普通文を伏せすぎない
ことを検証する。
"""
import pytest

from wscan.request_logger import redact_text, register_sensitive_headers, clear_sensitive_headers


@pytest.fixture(autouse=True)
def _clean_headers():
    clear_sensitive_headers()
    yield
    clear_sensitive_headers()


# --- 1. ヘッダ行形式のテスト ---

@pytest.mark.parametrize(
    "text,expected",
    [
        ("Authorization: Bearer secret-token-123", "Authorization: Bearer <redacted>"),
        ("authorization:bearer secret-token-123", "authorization:bearer <redacted>"),
        ("AUTHORIZATION: BEARER secret-token-123", "AUTHORIZATION: BEARER <redacted>"),
        ("Proxy-Authorization: Basic dXNlcjpwYXNz", "Proxy-Authorization: Basic <redacted>"),
        ("proxy-authorization: basic dXNlcjpwYXNz", "proxy-authorization: basic <redacted>"),
        ("Authorization: Token 9944b09199c62bcf", "Authorization: Token <redacted>"),
        ("Authentication: Bearer secret-token-123", "Authentication: Bearer <redacted>"),
        ("Authentication: Token gh_token_12345", "Authentication: Token <redacted>"),
        ("Authorization:Bearer secret-token-123", "Authorization:Bearer <redacted>"),
        ("Authorization : Bearer secret-token-123", "Authorization : Bearer <redacted>"),
        ("Authorization = Bearer secret-token-123", "Authorization = Bearer <redacted>"),
        ("Authorization:\tBearer\tsecret-token-123", "Authorization:\tBearer\t<redacted>"),
        ("Authorization: Bearer secret-token-123\r\nNext: val", "Authorization: Bearer <redacted>\r\nNext: val"),
        ("Authorization: Bearer secret-token-123\nNext: val", "Authorization: Bearer <redacted>\nNext: val"),
        ("Authorization: secret-no-scheme-value", "Authorization: <redacted>"),
        ("\"Authorization\": \"secret-no-scheme-value\"", "\"Authorization\": \"<redacted>\""),
        ("\"authorization\": \"secret-no-scheme-value\"", "\"authorization\": \"<redacted>\""),
        ("\"Proxy-Authorization\": \"secret-proxy-value\"", "\"Proxy-Authorization\": \"<redacted>\""),
        ("\"X-Api-Key\": \"my-secret-key-123\"", "\"X-Api-Key\": \"<redacted>\""),
        ("'Authorization': 'secret-no-scheme-value'", "'Authorization': '<redacted>'"),
        ("'X-Api-Key': 'secret-key-456'", "'X-Api-Key': '<redacted>'"),
        ("curl -H \"Authorization: Bearer secret-token-123\" https://api.example.com",
         "curl -H \"Authorization: Bearer <redacted>\" https://api.example.com"),
        ("curl -H 'Authorization: Bearer secret-token-123' https://api.example.com",
         "curl -H 'Authorization: Bearer <redacted>' https://api.example.com"),
        ("curl -H 'authorization:bearer secret-token-123' https://api.example.com",
         "curl -H 'authorization:bearer <redacted>' https://api.example.com"),
        # カンマ区切り・複数資格情報を含む Authorization / Proxy-Authorization ヘッダ
        ("Authorization: Bearer eyJsecret1, extra_secret", "Authorization: Bearer <redacted>"),
        ("Authorization: Bearer tok1, Basic dXNlcjpwYXNz", "Authorization: Bearer <redacted>"),
        ("Proxy-Authorization: Bearer secretA, tokenB", "Proxy-Authorization: Bearer <redacted>"),
        ("Authorization: secret1, secret2", "Authorization: <redacted>"),
        ('"Authorization": "Bearer eyJsecret1, extra_secret"', '"Authorization": "Bearer <redacted>"'),
        ("'Proxy-Authorization': 'Bearer secretA, Basic dXNlcjpwYXNz'", "'Proxy-Authorization': 'Bearer <redacted>'"),
        # Digest 認証ヘッダおよび自由文
        (
            'Authorization: Digest username="alice", realm="api", nonce="abc", uri="/", response="9f86d081884c7d659a2feaa0c55ad015"',
            "Authorization: Digest <redacted>",
        ),
        (
            'Proxy-Authorization: Digest username="bob", realm="proxy", nonce="xyz", uri="/path", response="098f6bcd4621d373cade4e832627b4f6", opaque="5ccc069c403ebaf9f0171e9517f40e41"',
            "Proxy-Authorization: Digest <redacted>",
        ),
        (
            'Digest username="alice", realm="api", nonce="abc", uri="/", response="9f86d081884c7d659a2feaa0c55ad015"',
            "Digest <redacted>",
        ),
        # AWS SigV4 Authorization ヘッダおよび自由文
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261127/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024",
            "Authorization: <redacted>, SignedHeaders=<redacted>, Signature=<redacted>",
        ),
        (
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261127/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024",
            "AWS4-HMAC-SHA256 <redacted>",
        ),
        # URL エンコードされた Authorization / API-key ヘッダ
        ("Authorization%3A%20Bearer%20secret_tok_123", "Authorization%3A%20Bearer%20<redacted>"),
        ("Authorization%3ABearer%20secret_tok_123", "Authorization%3ABearer%20<redacted>"),
        ("X-Api-Key%3A%20sk_live_secret", "X-Api-Key%3A%20<redacted>"),
        ("authorization%3a%20bearer%20secret_tok_123", "authorization%3a%20bearer%20<redacted>"),
        ("Proxy-Authorization%3A%20Basic%20dXNlcjpwYXNz", "Proxy-Authorization%3A%20Basic%20<redacted>"),
        ("x-api-key%3a+sk_test_99887766", "x-api-key%3a+<redacted>"),
    ],
)
def test_header_line_redaction(text, expected):
    assert redact_text(text) == expected


# --- 2. JSON 値形式のテスト ---

@pytest.mark.parametrize(
    "text,expected",
    [
        ('{"Authorization": "Bearer eyJhbGciOi..."}', '{"Authorization": "Bearer <redacted>"}'),
        ('{"authorization":"bearer secret-token-123"}', '{"authorization":"bearer <redacted>"}'),
        ('{"token": "Bearer secret-token-123"}', '{"token": "Bearer <redacted>"}'),
        ('{"token": "bearer secret-token-123"}', '{"token": "bearer <redacted>"}'),
        ('{"access_token": "Bearer secret-token-123"}', '{"access_token": "Bearer <redacted>"}'),
        ('{"auth": "Bearer secret-token-123"}', '{"auth": "Bearer <redacted>"}'),
        ('{"custom_header": "Bearer secret-token-123"}', '{"custom_header": "Bearer <redacted>"}'),
        ('{"Authorization": "Basic dXNlcjpwYXNz"}', '{"Authorization": "Basic <redacted>"}'),
        ('{"Authorization": "Token 9944b09199c62bcf"}', '{"Authorization": "Token <redacted>"}'),
        ('{"token": "Basic dXNlcjpwYXNz"}', '{"token": "Basic <redacted>"}'),
        ('{"token": "Bearer secret-token-123", "limit": 10}',
         '{"token": "Bearer <redacted>", "limit": 10}'),
        ('{"Authorization": "secret-no-scheme-value"}', '{"Authorization": "<redacted>"}'),
        ('{"X-Api-Key": "my-secret-key-123"}', '{"X-Api-Key": "<redacted>"}'),
        ('{"Authorization": "secret-no-scheme-value", "page": 1}',
         '{"Authorization": "<redacted>", "page": 1}'),
        ('{"Authorization": "Bearer tok1", "other": "visible"}',
         '{"Authorization": "Bearer <redacted>", "other": "visible"}'),
        ('{"Authorization": "Bearer tok1, extra_secret", "other": "visible"}',
         '{"Authorization": "Bearer <redacted>", "other": "visible"}'),
        ('{"Authorization": "Digest username=\\"alice\\", response=\\"9f86d081884c7d659a2feaa0c55ad015\\"", "other": "visible"}',
         '{"Authorization": "Digest <redacted>", "other": "visible"}'),
        ('{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261127/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024", "other": "visible"}',
         '{"Authorization": "<redacted>, SignedHeaders=<redacted>, Signature=<redacted>", "other": "visible"}'),
        ("{'Authorization': 'Bearer secret-token-123'}", "{'Authorization': 'Bearer <redacted>'}"),
        ("{'token': 'Bearer secret-token-123'}", "{'token': 'Bearer <redacted>'}"),
    ],
)
def test_json_value_redaction(text, expected):
    assert redact_text(text) == expected


# --- 3. 自由テキスト中の単体 Bearer トークンのテスト ---

@pytest.mark.parametrize(
    "text,expected",
    [
        ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "Bearer <redacted>"),
        ("bearer secret-value-xyz", "bearer <redacted>"),
        ("BEARER tok-abcdef-12345", "BEARER <redacted>"),
        ("The server returned Bearer eyJhbGciOi... in the body.",
         "The server returned Bearer <redacted>... in the body."),
        ("Token was Bearer secret123;", "Token was Bearer <redacted>;"),
        ("Bearer x", "Bearer <redacted>"),
        ("Use the Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 token.",
         "Use the Bearer <redacted> token."),
        ("Send a valid Bearer secret-token-12345", "Send a valid Bearer <redacted>"),
        ("the Bearer secret123", "the Bearer <redacted>"),
        ("valid Bearer dXNlcjpwYXNz", "valid Bearer <redacted>"),
        ("The server returned valid Bearer tok_9944b09199c62bcf in header.",
         "The server returned valid Bearer <redacted> in header."),
    ],
)
def test_raw_bearer_redaction(text, expected):
    assert redact_text(text) == expected


# --- 4. 非機密の普通文（伏せすぎてはならない例）のテスト ---

@pytest.mark.parametrize(
    "prose",
    [
        "He was the bearer of bad news.",
        "The bearer of this ticket gets a discount.",
        "The bearer shall present valid identification upon entry.",
        "Bearer bonds are financial instruments.",
        "A bearer token is used for authentication.",
        "Bearer authentication is standard in OAuth2.",
        "The passport bearer signed the document.",
        "The standard bearer led the ceremony.",
        "Basic knowledge of python is required.",
        "This is a basic tutorial.",
        "A token of appreciation was given.",
        "The token represents the user entity in the conceptual model.",
        "passport bearer confirmed identity.",
        "A valid bearer token is required.",
        "The bearer of bad news arrived.",
        "He is a rightful bearer of this heritage.",
        '"Content-Type": "application/json"',
        '"Accept": "text/html"',
        '"User-Agent": "Mozilla/5.0"',
        "https://example.com/search?q=hello%3A%20world&sort=asc",
        "filter=status%3A%20active&page=1",
        "Digest of today's news: everything is fine.",
    ],
)
def test_non_secret_prose_is_preserved(prose):
    assert redact_text(prose) == prose


# --- 5. 冪等性（繰り返し適用しても壊れない）のテスト ---

@pytest.mark.parametrize(
    "text",
    [
        "Authorization: Bearer secret123",
        "authorization:bearer secret123",
        "Authorization: Basic dXNlcjpwYXNz",
        "Authorization: Token secret123",
        '{"Authorization": "Bearer eyJhbGciOi..."}',
        '{"token": "Bearer secret123"}',
        "The server returned Bearer secret123;",
        "He was the bearer of bad news.",
        "curl -H 'Authorization: Bearer secret123' https://example.test",
    ],
)
def test_redact_text_idempotence(text):
    first = redact_text(text)
    second = redact_text(first)
    assert first == second


# --- 6. 既存のキー名・形による判定や攻撃ペイロードを壊さないこと ---

def test_custom_runtime_sensitive_header():
    register_sensitive_headers(["X-Company-Auth"])
    text = "X-Company-Auth: Bearer my-company-secret"
    assert redact_text(text) == "X-Company-Auth: Bearer <redacted>"


def test_attack_payload_and_ordinary_query_not_broken():
    # SQLi や XSS などの通常層ペイロードは壊さない
    sqli = "' OR '1'='1"
    xss = "<script>alert(1)</script>"
    ordinary_json = '{"q": "search words", "page": 2}'
    assert redact_text(sqli) == sqli
    assert redact_text(xss) == xss
    assert redact_text(ordinary_json) == ordinary_json


# --- 7. 代入形式・環境変数等のキーの伏せ字化テスト ---

@pytest.mark.parametrize(
    "text,expected",
    [
        ("token = secret-val", "token =<redacted>"),
        ("password = secret-val", "password =<redacted>"),
        ("password =secret-val", "password =<redacted>"),
        ("password= secret-val", "password=<redacted>"),
        ("api_key = secret-key-xyz", "api_key =<redacted>"),
        ("access_token =secret-tok", "access_token =<redacted>"),
        ("client_secret\t=\tsecret-client-xyz", "client_secret\t=<redacted>"),
        ("export API_TOKEN = secret-tok-123", "export API_TOKEN =<redacted>"),
        ("const USER_PASSWORD = 'secret-val'", "const USER_PASSWORD =<redacted>"),
        ("let session_id\t=\t12345678", "let session_id\t=<redacted>"),
        ("secret key=X", "secret key=<redacted>"),
        ("Client Secret ID=X", "Client Secret ID=<redacted>"),
        ("token value=X", "token value=<redacted>"),
        ("password\n= X", "password\n=<redacted>"),
        ("token?x=X", "token?x=<redacted>"),
        ("password hash = X", "password hash =<redacted>"),
        ("my token here=X", "my token here=<redacted>"),
    ],
)
def test_assignment_style_key_redaction(text, expected):
    assert redact_text(text) == expected


# --- 8. 性能回帰テスト（計算量・二乗走査防止の検証） ---

def test_header_line_auth_no_catastrophic_backtracking():
    """ヘッダ区切り文字に続く空白でバックトラック爆発が起きず、高速に完了すること。

    所有格数量子がない場合（修正前）は n=50000 で約 23 秒以上を要するが、
    修正後は数ミリ秒（0.5 秒以下、上限 2.0 秒）で完了する。
    """
    import time

    n = 50000
    start = time.perf_counter()
    res = redact_text("a:" + "\n" * n + "}")
    elapsed = time.perf_counter() - start

    assert res == "a:" + "\n" * n + "}"
    assert elapsed < 2.0, f"header line backtracking took too long: {elapsed:.2f}s"


def test_linear_performance_with_mass_bearer_tokens():
    """敵性サイトが数 MB で数千回の Bearer を含む応答を返しても、局所窓により高速に完了すること。

    全文走査のままの場合（修正前）は n=5000 で約 110 秒以上を要するが、
    64 文字の局所窓により通常 0.5 秒以下、高負荷時でも 2 秒以下（上限 10.0 秒、
    修正前の 1/11 以下）で完了する。
    """
    import time

    chunk = ("payload_data " * 10) + "Bearer x_secret_token_12345 "
    n = 5000

    start = time.perf_counter()
    res = redact_text(chunk * n)
    elapsed = time.perf_counter() - start

    assert "x_secret_token_12345" not in res
    assert "Bearer <redacted>" in res
    assert elapsed < 10.0, f"mass bearer redaction took too long: {elapsed:.2f}s"


def test_urlencoded_no_catastrophic_scanning():
    """urlencoded のキー走査で二乗走査が発生せず、高速に完了すること。

    先頭境界条件や所有格数量子がない場合（修正前）は n=20000 で約 12〜16 秒以上を要するが、
    修正後は数ミリ秒（0.5 秒以下、上限 2.0 秒）で完了する。
    """
    import time
    from wscan.url_scope import redact_kv_values

    # 正しい伏せ字化が行われることの検証
    assert (
        redact_kv_values("user_password=secret&other=safe")
        == "user_password=<redacted>&other=safe"
    )

    n = 20000
    # ケース1: キー境界のない単一文字の繰り返し
    start = time.perf_counter()
    res = redact_kv_values("x" * n)
    elapsed = time.perf_counter() - start
    assert res == "x" * n
    assert elapsed < 2.0, f"urlencoded scanning (x) took too long: {elapsed:.2f}s"

    # ケース2: 機微キー語の連続（区切りなし）
    start = time.perf_counter()
    res_token = redact_kv_values("token" * n)
    elapsed_token = time.perf_counter() - start
    assert res_token == "token" * n
    assert elapsed_token < 2.0, f"urlencoded scanning (token) took too long: {elapsed_token:.2f}s"

    # ケース3: 機微キー語＋空白の連続（未境界・空白スキップ時の二乗走査防止）
    start = time.perf_counter()
    res_sp = redact_kv_values("token " * n)
    elapsed_sp = time.perf_counter() - start
    assert res_sp == "token " * n
    assert elapsed_sp < 2.0, f"urlencoded scanning (token space) took too long: {elapsed_sp:.2f}s"

    # ケース4: 代入形式の連続（所有格数量子の境界と上限256の検証）
    start = time.perf_counter()
    res_assign = redact_kv_values("token = " * n)
    elapsed_assign = time.perf_counter() - start
    assert elapsed_assign < 2.0, f"urlencoded scanning (token assign) took too long: {elapsed_assign:.2f}s"


def test_url_userinfo_no_catastrophic_scanning():
    """URL の userinfo 走査で二乗走査が発生せず、高速に完了すること。

    先頭境界条件や所有格数量子がない場合（修正前）は n=50000 で約 18 秒以上を要するが、
    修正後は数ミリ秒（0.5 秒以下、上限 2.0 秒）で完了する。
    """
    import time

    # 正しい伏せ字化が行われることの検証
    assert (
        redact_text("http://user:pass@example.com/api")
        == "http://<redacted>@example.com/api"
    )

    n = 50000
    start = time.perf_counter()
    res = redact_text("x" * n)
    elapsed = time.perf_counter() - start

    assert res == "x" * n
    assert elapsed < 2.0, f"url userinfo scanning took too long: {elapsed:.2f}s"


def test_urlencoded_property_no_regression_against_main():
    """多数のランダムなパラメータ・代入形式で、main 以上の伏せ字量を維持すること。

    キーに複数語、空白、タブ、改行、?、大文字小文字の混在を含め、
    main の実装と比較して伏せる量が少ないケースが 0 件であることを検証する。
    """
    import random
    import string
    import re
    from wscan import url_scope
    from wscan.url_scope import SENSITIVE_KEY_TOKENS, KEYS_ALT, REDACTED

    # main (38753de) の正規表現パターン
    p_main = re.compile(
        rf"(?i)(?<![^&=?\s])([^&=?\s]*(?:{KEYS_ALT})[^&=]*)=[^&\r\n]*"
    )

    tokens = list(SENSITIVE_KEY_TOKENS)
    key_chars = string.ascii_letters + string.digits + "_-."
    val_chars = string.ascii_letters + string.digits + "._~+/=-@:;,!$"
    separators = [" ", "  ", "\t", "\n", "?x", " - ", " ID ", " hash = ", "?/="]
    prefixes = [
        "", "export ", "const ", "let ", "var ", "set ", "?", "&", " ",
        "Client ", "The ", "admin ", "app.", "my ",
    ]

    rng = random.Random(42)  # 固定シードで再現性を確保

    less_redacted_cases = []

    for _ in range(5000):
        pfx = rng.choice(prefixes)
        k = rng.choice(tokens)
        if rng.random() < 0.5:
            # 大文字・小文字の混在
            k = "".join(c.upper() if rng.random() < 0.5 else c.lower() for c in k)
        if rng.random() < 0.5:
            # 複数語・空白・タブ・改行・? を含むキーサフィックス
            k = k + rng.choice(separators) + rng.choice(["key", "value", "token", "id", "123", ""])
        if rng.random() < 0.3:
            k = rng.choice(["my ", "app.", "auth_"]) + k

        sp_before = rng.choice(["", " ", "  ", "\t", "\n", " \t "])
        sp_after = rng.choice(["", " ", "  ", "\t"])
        val = "".join(rng.choices(val_chars, k=rng.randint(1, 16)))

        s = f"{pfx}{k}{sp_before}={sp_after}{val}"
        if rng.random() < 0.5:
            rand_k = "".join(rng.choices(key_chars, k=5))
            s += f"&other={rand_k}"

        rm = p_main.sub(lambda m: f"{m.group(1)}={REDACTED}", s)
        rc = url_scope._RE_URLENCODED.sub(lambda m: f"{m.group(1)}={REDACTED}", s)

        if rc.count(REDACTED) < rm.count(REDACTED):
            less_redacted_cases.append((s, rm, rc))

    assert not less_redacted_cases, (
        f"Found {len(less_redacted_cases)} cases where new pattern redacted less than main:\n"
        f"  Sample: {less_redacted_cases[:5]}"
    )


def test_linear_time_worst_case_comma_digest_sigv4_and_urlencoded():
    """n=50,000 文字級の悪意ある反復入力（カンマ多数、Digest キー多数、AWS4-HMAC-SHA256、%3A%20 反復等）
    でもバックトラック爆発を起こさず線形時間で高速に完了すること。"""
    import time

    cases = [
        ("comma_auth", "Authorization: Bearer " + "tok," * 12500 + "end"),
        ("comma_non_sensitive", "Accept: " + "text/html," * 5000 + "end"),
        ("digest_keys", "Authorization: Digest " + 'username="a", ' * 3500 + 'response="deadbeef"'),
        ("sigv4_repeat", "AWS4-HMAC-SHA256 " + "Credential=AKIA1234/s3, " * 2500 + "Signature=abcd"),
        ("urlencoded_repeat", "Authorization%3A%20Bearer%20tok " * 1600),
        ("urlencoded_non_sensitive", "normal_param%3A%20value " * 2000),
    ]

    for label, payload in cases:
        assert len(payload) >= 45000, f"{label} payload too short: {len(payload)}"
        start = time.perf_counter()
        res = redact_text(payload)
        elapsed = time.perf_counter() - start
        # 実測は ~5-15ms。5倍以上の余裕を持たせつつ 0.5s 未満を保証する。
        assert elapsed < 0.5, f"{label} redaction took too long: {elapsed:.3f}s"
        if label in ("comma_auth", "digest_keys", "sigv4_repeat", "urlencoded_repeat"):
            assert "<redacted>" in res
        else:
            assert res == payload


def test_auth_header_property_preserves_main_secret_removal():
    """main のヘッダ認証パターンで消える値を、固定 seed の生成入力でも残さない。"""
    import random
    import re
    import string

    # main 3420358 のヘッダ matcher を固定し、伏せ字の個数ではなく元の値を比較する。
    baseline = re.compile(
        r'''(?<![\w-])(["']?[A-Za-z0-9_-]+["']?)'''
        r'''(\s*+[:=]\s*+)'''
        r'''(["']?)((?:bearer|basic|token|digest|oauth)\b)?(\s*)([^\r\n"'\],;}]+)(["']?)''',
        re.VERBOSE | re.IGNORECASE,
    )
    rng = random.Random(73)
    register_sensitive_headers(["X-Custom-Auth"])
    sensitive = {"authorization", "proxy-authorization", "authentication", "x-api-key", "x-custom-auth"}
    checked = 0
    for _ in range(2500):
        key = rng.choice(sorted(sensitive))
        key = "".join(c.upper() if rng.random() < 0.5 else c for c in key)
        quote = rng.choice(["", '"', "'"])
        secret = "lab_" + "".join(rng.choices(string.ascii_letters + string.digits, k=24))
        scheme = rng.choice(["", "Bearer ", "Basic ", "Token ", "Digest ", "OAuth "])
        prefix = rng.choice(["", "%", "!", "curl -H ", "{", "\n"])
        separator = rng.choice([":", ": ", " = ", ":\t"])
        text = f"{prefix}{quote}{key}{quote}{separator}{quote}{scheme}{secret}{quote}"
        old = baseline.sub(
            lambda m: m.group(0).replace(m.group(6).rstrip(), "<redacted>")
            if m.group(1).strip("\"'").lower() in sensitive else m.group(0), text)
        if secret not in old:
            checked += 1
            assert secret not in redact_text(text)
    assert checked == 2500


@pytest.mark.parametrize("payload", [
    "Authorization: Bearer " + "\n" * 100000 + "}",
    "x" * 100000 + "%3B",
    "Authorization" + "%20" * 40000 + "%3B",
    "Digest " + "a" * 100000,
    "Digest username=" + '"' + "a" * 100000,
    "AWS4-HMAC-SHA256 Credential=" + "a" * 100000 + ",",
    "Accept: " + "a," * 50000 + "a=",
    "X-Forwarded-For: a, b X-Api-Key: lab_value, " * 3000,
    "Accept: x, y " * 10000,
])
def test_auth_redaction_failed_matches_have_bounded_runtime(payload):
    """成功例に加え、末尾の不一致・未閉じ引用符でも絶対時間の上限を守る。"""
    import time

    started = time.perf_counter()
    redact_text(payload)
    assert time.perf_counter() - started < 0.5


@pytest.mark.parametrize("value", [
    r'''Digest username="lab_first\"quoted", nonce="lab_second", response="lab_third"''',
    r'''Digest username='lab_first\'quoted', nonce='lab_second', response='lab_third' ''',
])
def test_digest_escaped_quotes_do_not_leave_later_credentials(value):
    for prefix in ("", "Authorization: ", "Proxy-Authorization: "):
        safe = redact_text(prefix + value)
        assert all(secret not in safe for secret in ("lab_first", "lab_second", "lab_third"))
        assert "Digest <redacted>" in safe


@pytest.mark.parametrize("prefix", [
    "X-Forwarded-For: 1.2.3.4, 5.6.7.8 ",
    "Accept-Language: en, ja ",
    "via: a, b | ",
    "Digest api_key=Token ",
])
@pytest.mark.parametrize("credential", [
    "X-Api-Key: lab_secret_123", "Authorization: Basic bGFiX3NlY3JldF8xMjM=",
    "Proxy-Authorization: Basic bGFiX3NlY3JldF8xMjM=", "authorization=lab_secret_123",
])
def test_adjacent_headers_preserve_main_redaction(prefix, credential):
    from tests.fixtures.main_auth_redaction import redact_text as main_redact_text

    text = prefix + credential
    old, new = main_redact_text(text), redact_text(text)
    for secret in ("lab_secret_123", "bGFiX3NlY3JldF8xMjM="):
        if secret not in old:
            assert secret not in new


@pytest.mark.parametrize("text", [
    "Digest api_key=Token lab_secret_123",
    "Digest api_key=Basic lab_secret_123",
    "Digest authorization=Token lab_secret_123",
])
def test_digest_preprocessing_preserves_main_sensitive_value_extent(text):
    from tests.fixtures.main_auth_redaction import redact_text as main_redact_text

    assert "lab_secret_123" not in main_redact_text(text)
    assert "lab_secret_123" not in redact_text(text)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_adjacent_headers_and_basic_property_never_redact_less_than_main(seed):
    import base64
    import random
    from tests.fixtures.main_auth_redaction import redact_text as main_redact_text

    rng = random.Random(seed)
    register_sensitive_headers(["X-Custom-Auth"])
    weaker, checked = 0, 0
    for index in range(40000):
        secret = f"lab_secret_{seed}_{index}_" + str(rng.getrandbits(64))
        scheme = rng.choice(["", "Basic ", "Bearer ", "Token "])
        if scheme == "Basic ":
            secret = base64.b64encode(secret.encode()).decode()
        key = rng.choice(["Authorization", "Proxy-Authorization", "X-Api-Key", "X-Custom-Auth"])
        key = "".join(c.upper() if rng.random() < 0.5 else c.lower() for c in key)
        joiner = rng.choice([" ", " | ", "\n", "\r\n", "\t", ", "])
        prefix = rng.choice(["X-Forwarded-For: 1.2.3.4, 5.6.7.8", "Accept-Language: en, ja",
                             "via: a, b", "Digest api_key=Token", "Digest api_key=Basic",
                             'Digest api_key="Token"', "Digest api_key='Basic'"])
        quote = rng.choice(["", "'", '"'])
        text = f"{prefix}{joiner}{quote}{key}{quote}{rng.choice([': ', '=', ':'])}{quote}{scheme}{secret}{quote}"
        old, new = main_redact_text(text), redact_text(text)
        if secret not in old:
            checked += 1
            weaker += secret in new
    assert checked > 30000
    assert weaker == 0, f"{weaker} generated inputs redacted less than main"


@pytest.mark.parametrize("value", ["Token", "Basic", '"Token"', "'Basic'"])
def test_structured_auth_preserves_sensitive_key_for_trailing_values(value):
    from tests.fixtures.main_auth_redaction import redact_text as main_redact_text

    text = f"Digest api_key={value} lab_trailing_secret_123"
    assert "lab_trailing_secret_123" not in main_redact_text(text)
    assert "lab_trailing_secret_123" not in redact_text(text)
    assert redact_text(redact_text(text)) == redact_text(text)
