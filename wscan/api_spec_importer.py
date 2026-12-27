"""
API スペック取り込み（OpenAPI / Swagger / Postman）
===================================================
API ファースト検査のための入口。OpenAPI 2.0(Swagger) / 3.x と Postman
Collection v2 を読み込み、:class:`HarSeedData` と同形の
:class:`ApiSeedData` を返す。``engine`` はこれをクロールシード（URL・Cookie・
共通ヘッダ）に流し込み、フォームを辿らずとも API エンドポイントを攻撃面に
できる。

設計方針:
  - 解析は純粋関数（``parse_openapi`` / ``parse_postman``）に切り出し、ネット/
    ブラウザ非依存でテストする。``load`` は薄い IO（ファイル読込＋形式判定）。
  - パスパラメータ（``/users/{id}``）はサンプル値で具体化する（``id`` 系は ``1``、
    それ以外は ``test``）。クエリパラメータはスキーマから既定値を補って、
    既存の URL パラメータ攻撃ループ（``test_url_param``）に乗るようにする。
  - JSON ボディを持つ操作は ``RequestTemplate`` として別途返し、Mass Assignment /
    NoSQL / Prototype Pollution など JSON ボディ系スキャナが利用できるようにする。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlencode, urljoin, urlparse


@dataclass
class RequestTemplate:
    """JSON ボディ等を持つ API 操作のひな型。"""
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    json_body: Optional[dict] = None
    content_type: str = "application/json"


@dataclass
class ApiSeedData:
    """API スペックから抽出したスキャンシード（HarSeedData と同形＋ボディ）。"""
    urls: list[str] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    requests: list[RequestTemplate] = field(default_factory=list)
    scoped_headers: list[tuple[str, str, str]] = field(default_factory=list)
    rejected_scope_count: int = 0
    rejected_scope_reasons: dict[str, int] = field(default_factory=dict)

    def __repr__(self) -> str:
        return (
            f"ApiSeedData(urls={len(self.urls)}, requests={len(self.requests)}, "
            f"headers={list(self.headers.keys())})"
        )


@dataclass
class FilteredApiSeed:
    """対象範囲で絞り込んだ API 仕様シードと除外件数（秘密値は含めない）。"""
    urls: list[str] = field(default_factory=list)
    requests: list[RequestTemplate] = field(default_factory=list)
    api_seed_urls: set[str] = field(default_factory=set)
    headers: dict[str, str] = field(default_factory=dict)
    dropped_urls: int = 0
    dropped_requests: int = 0
    dropped_headers: int = 0
    skipped_existing_headers: int = 0
    had_input_headers: bool = False


def filter_api_seed_for_scope(
    seed: ApiSeedData,
    *,
    is_access_allowed: Callable[[str], bool],
    is_attack_allowed: Callable[[str], bool],
    attack_origins: set[tuple[str, str, int | None]],
    has_existing_header: Callable[[str], bool] = lambda _name: False,
) -> FilteredApiSeed:
    """API 仕様シードを対象範囲内だけに絞る（純粋）。値はログ用結果に含めない。

    - URL / JSON 操作: 対象範囲＋除外 URL。
    - 認証ヘッダ: 出どころの origin が ``attack_origins``（攻撃対象のみ）に一致するものだけ。
      訪問だけのホストや出どころ不明の値は採らずに除外件数へ数える。
    """
    from .har_importer import seed_source_origin_in

    out = FilteredApiSeed()

    for url in seed.urls or []:
        if is_access_allowed(url):
            out.urls.append(url)
        else:
            out.dropped_urls += 1

    for req in seed.requests or []:
        if is_attack_allowed(req.url):
            out.requests.append(req)
        else:
            out.dropped_requests += 1

    out.api_seed_urls = set(out.urls) | {r.url for r in out.requests}

    skip_names = {"cookie", "content-length", "host"}
    if seed.scoped_headers:
        for source_url, name, value in seed.scoped_headers:
            if not name or name.lower() in skip_names:
                continue
            out.had_input_headers = True
            if not seed_source_origin_in(source_url, attack_origins):
                out.dropped_headers += 1
                continue
            if has_existing_header(name):
                out.skipped_existing_headers += 1
                continue
            out.headers[name] = value
    elif seed.headers:
        unknown = [k for k in seed.headers if k and k.lower() not in skip_names]
        if unknown:
            out.had_input_headers = True
            out.dropped_headers += len(unknown)

    return out


# ──────────────────────────────────────────────────────────────────────────
# サンプル値生成
# ──────────────────────────────────────────────────────────────────────────

def _sample_for_name(name: str, schema: Optional[dict] = None) -> Any:
    """パラメータ名/スキーマから無害なサンプル値を作る（純粋）。"""
    schema = schema or {}
    if "default" in schema:
        return schema["default"]
    if "example" in schema:
        return schema["example"]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    typ = schema.get("type", "")
    low = (name or "").lower()
    if typ in ("integer", "number") or low.endswith("id") or low == "id":
        return 1
    if typ == "boolean":
        return True
    if typ == "array":
        return ["test"]
    if typ == "object":
        return {}
    return "test"


def _query_scalar(v: Any) -> str:
    """クエリ用にスカラ値を OpenAPI 慣習へシリアライズする（純粋）。

    boolean は ``True``/``False``（Python 表現）ではなく ``true``/``false`` に。
    その他は ``str()``。
    """
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _serialize_query_pairs(name: str, schema: Optional[dict] = None, value_resolver=None) -> list[tuple[str, str]]:
    """OpenAPI query パラメータをサンプル値からシリアライズする（純粋）。

    ``str(_sample_for_name(...))`` を直接使うと array/boolean が ``['test']`` /
    ``True`` のような Python 表現になり、``tags=%5B%27test%27%5D`` / ``active=True``
    という不正なクエリをシードして厳格な API で 400 になる。array は form/explode
    相当（``name=a&name=b``）で各要素を別ペアに、boolean は ``true``/``false`` に整える。
    object はクエリに載せない（deepObject 等のスタイルは未対応）。
    """
    sample = _sample_for_name(name, schema)
    if value_resolver is not None:
        sample = value_resolver(name, schema or {}, sample)
    # bool は int のサブクラスなので list/dict より先に判定する
    if isinstance(sample, bool):
        return [(name, _query_scalar(sample))]
    if isinstance(sample, list):
        return [(name, _query_scalar(item)) for item in sample]
    if isinstance(sample, dict):
        return []
    return [(name, _query_scalar(sample))]


def _fill_path(path: str, params: dict, value_resolver=None) -> str:
    """``/users/{id}`` の ``{id}`` をサンプル値で埋める（純粋）。"""
    out = path
    # パスパラメータ名を収集（{id} 形式）
    import re

    for m in re.findall(r"\{([^}]+)\}", path):
        schema = params.get(m, {})
        val = _sample_for_name(m, schema)
        if value_resolver is not None:
            val = value_resolver(m, schema, val)
        out = out.replace("{" + m + "}", str(val))
    return out


# ──────────────────────────────────────────────────────────────────────────
# OpenAPI / Swagger
# ──────────────────────────────────────────────────────────────────────────

def _openapi_base_urls(spec: dict, fallback_base: str = "") -> list[str]:
    """servers(3.x) / host+basePath+schemes(2.0) から基底 URL 群を作る（純粋）。"""
    bases: list[str] = []
    # OpenAPI 3.x
    for srv in spec.get("servers", []) or []:
        url = (srv or {}).get("url", "")
        if not url:
            continue
        # サーバ変数（{host} 等）を default で展開。展開しないと netloc が "{host}" の
        # まま生成され、スコープ照合で全て弾かれて API が 1 件も拾えなくなる。
        variables = (srv or {}).get("variables", {}) or {}
        for vname, vdef in variables.items():
            default = (vdef or {}).get("default")
            if default is not None:
                url = url.replace("{" + str(vname) + "}", str(default))
        bases.append(url.rstrip("/"))
    # Swagger 2.0
    if not bases and spec.get("host"):
        schemes = spec.get("schemes") or ["https"]
        base_path = spec.get("basePath", "") or ""
        for scheme in schemes:
            bases.append(f"{scheme}://{spec['host']}{base_path}".rstrip("/"))
    if not bases and fallback_base:
        bases.append(fallback_base.rstrip("/"))
    if not bases:
        bases.append("")
    # 相対 server URL（"/api/v1" 等）は fallback の origin に解決する
    resolved: list[str] = []
    for b in bases:
        if b.startswith(("http://", "https://")) or not b:
            resolved.append(b)
        elif fallback_base:
            origin = "{u.scheme}://{u.netloc}".format(u=urlparse(fallback_base))
            # 相対 server URL が "/" で始まらない場合（"api/v1" 等）でも
            # "https://example.comapi/v1" のような不正ホストにならないよう
            # 区切りスラッシュを補う。
            rel = b if b.startswith("/") else "/" + b
            resolved.append((origin + rel).rstrip("/"))
        else:
            resolved.append(b)
    # 重複除去（順序保持）
    seen: set[str] = set()
    out: list[str] = []
    for b in resolved:
        if b not in seen:
            seen.add(b)
            out.append(b)
    return out


def _resolve_params(params: list, spec: Optional[dict]) -> list:
    """parameters リスト中の ``$ref``（``#/components/parameters/X``）を解決する（純粋）。"""
    out: list = []
    for p in params or []:
        if isinstance(p, dict) and "$ref" in p:
            resolved = _resolve_ref(spec, p["$ref"])
            if isinstance(resolved, dict):
                out.append(resolved)
        elif isinstance(p, dict):
            out.append(p)
    return out


def _dedup_params(params: list) -> list:
    """同一 ``(in, name)`` の parameter を後勝ち（op が path を上書き）で重複排除する（純粋）。

    OpenAPI 仕様では operation-level parameter が同名・同 location の path-level
    parameter を上書きする。``common_params + op_params`` の連結後に呼ぶと、後者
    （op）が前者（path）を置き換える。``in``/``name`` が無いものは識別できないので
    そのまま残す（URL 構築側で name 無しは無視される）。順序は概ね維持する。
    """
    by_key: dict[tuple, dict] = {}
    order: list = []  # (key or unique sentinel) で出現順を保つ
    extras: list = []  # in/name を持たないもの
    for p in params or []:
        if not isinstance(p, dict):
            continue
        loc, name = p.get("in"), p.get("name")
        if loc and name:
            key = (loc, name)
            if key not in by_key:
                order.append(key)
            by_key[key] = p  # 後勝ち
        else:
            extras.append(p)
    return [by_key[k] for k in order] + extras


_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")

# 認証情報ヘッダ（小文字）。default/example が無いとき "test" 等のダミーを合成しない。
# ダミーを seed.headers に入れると HeaderManager が利用者の --header を上書きし得るため。
_AUTH_HEADER_NAMES = frozenset({
    "authorization", "x-api-key", "x-auth-token", "x-access-token",
    "proxy-authorization",
})


def parse_openapi(spec: dict, fallback_base: str = "", value_resolver=None) -> ApiSeedData:
    """OpenAPI/Swagger dict をシードへ（純粋関数）。

    ``servers``/scheme が複数あるときは **全ベース URL** に対して URL・操作を
    展開する。先頭サーバがスコープ外でも後続にスコープ内サーバがあれば、engine
    のスコープフィルタが拾えるようにする（先頭固定だと API が丸ごと落ちる）。
    """
    seed = ApiSeedData()
    bases = _openapi_base_urls(spec, fallback_base) or [""]
    paths = spec.get("paths", {}) or {}
    seen_urls: set[str] = set()

    for raw_path, item in paths.items():
        if not isinstance(item, dict):
            continue
        # path-level な共通パラメータ
        common_params = item.get("parameters", []) or []
        for method in _HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = list(common_params) + list(op.get("parameters", []) or [])
            # parameters が component 参照（{"$ref": "#/components/parameters/X"}）の
            # 場合は解決してから扱う。未解決だと in/name が読めず必須クエリ
            # （api-version/tenant/locale 等）が URL から落ちて 400/404 になる。
            params = _resolve_params(params, spec)
            # OpenAPI 仕様: operation の parameter は同一 (in, name) の path-level
            # parameter を上書きする。解決後に (in, name) で重複排除（後勝ち=op 優先）
            # しないと、?api-version=v1&api-version=v2 のように両値を出力してしまい、
            # 重複キーを拒否する/先頭値を使う API では誤ったシードURLで検査される。
            params = _dedup_params(params)

            # path パラメータのスキーマ表を作る
            path_schemas = {
                p.get("name"): (p.get("schema") or p)
                for p in params
                if p.get("in") == "path" and p.get("name")
            }
            concrete_path = _fill_path(raw_path, path_schemas)

            # query パラメータを集める
            query_pairs: list[tuple[str, str]] = []
            # header パラメータ（X-API-Version/tenant/API-key 等）をサンプル値で集める。
            # 落とすと必須ヘッダ欠落で 400/401/404 になり API-first 検査が空振りする。
            header_params: dict[str, str] = {}
            for p in params:
                loc = p.get("in")
                name = p.get("name")
                if not name:
                    continue
                schema = p.get("schema") or p
                if loc == "query":
                    query_pairs.extend(_serialize_query_pairs(name, schema))
                elif loc == "header" and name.lower() not in (
                    # 転送制御/ネゴシエーション系は param として絶対にシードしない。
                    "cookie", "content-length", "host", "content-type", "accept",
                ):
                    is_cred = name.lower() in _AUTH_HEADER_NAMES
                    has_value = "default" in schema or "example" in schema
                    required = bool(p.get("required"))
                    # 認証系（authorization/x-api-key 等）: スペックが明示した default/
                    #   example があるときだけ実値として採用（API キーをスペックに書く運用の
                    #   救済）。値が無ければ "test" 等のダミー合成を避けて採らない。利用者の
                    #   --header は engine 側で seed より優先される（上書きしない）。
                    # 非認証系（X-Tenant/X-API-Version 等）: default/example があれば採用。
                    #   無くても required なら _sample_for_name で安全なサンプルを合成する
                    #   （必須ヘッダ欠落で 400/401/404 になり API-first 検査が空振りするのを防ぐ）。
                    if has_value or (not is_cred and required):
                        header_params[name] = str(_sample_for_name(name, schema))
            # クロール/全リクエストに効くよう共通ヘッダへ反映（後勝ち）
            if header_params:
                seed.headers.update(header_params)

            body_schema, body_ctype = _openapi_request_body_schema(op, spec, params)
            is_body_op = body_schema is not None and method in ("post", "put", "patch")
            example = _example_from_schema(body_schema, spec) if is_body_op else None

            # 全ベース URL に展開（スコープ外は engine 側で除外される）
            for base in bases:
                body_value = example
                if value_resolver is not None:
                    from wscan.test_values import reveal
                    def sample_value(carrier):
                        return lambda name, schema, builtin: reveal(value_resolver(
                            name=name, schema=schema, builtin=builtin, url=base + raw_path,
                            method=method.upper(), carrier=carrier,
                            operation=op.get("operationId") or method.upper() + " " + raw_path,
                            original=any(k in schema for k in ("default", "example", "enum"))))
                    concrete_path = _fill_path(raw_path, path_schemas, sample_value("path"))
                    query_pairs = [pair for p in params if p.get("in") == "query" and p.get("name")
                                   for pair in _serialize_query_pairs(p["name"], p.get("schema") or p, sample_value("query"))]
                    if is_body_op:
                        body_value = _resolve_body_values(
                            example, body_schema, spec, value_resolver, base + concrete_path,
                            method.upper(), op.get("operationId") or method.upper() + " " + raw_path)
                full = (base + concrete_path) if base else concrete_path
                if query_pairs:
                    full = f"{full}?{urlencode(query_pairs)}"
                # GET 系はクロール URL シードに（URL パラメータ攻撃ループへ）
                if full and full not in seen_urls:
                    seen_urls.add(full)
                    seed.urls.append(full)
                if full and header_params:
                    for hk, hv in header_params.items():
                        seed.scoped_headers.append((full, hk, hv))
                # requestBody(JSON) を持つ操作は RequestTemplate に。
                # 必須クエリパラメータ（api-version/tenant/locale 等）を落とすと
                # 別エンドポイント扱いで 400/404 になり mass_assignment が空振りするため、
                # クエリ込みの URL（full）をそのまま使う。
                if is_body_op:
                    seed.requests.append(
                        RequestTemplate(
                            method=method.upper(),
                            url=full,
                            json_body=body_value,
                            headers=dict(header_params),
                            content_type=body_ctype or "application/json",
                        )
                    )

    return seed


def _openapi_request_body_schema(
    op: dict, spec: Optional[dict] = None, params: Optional[list] = None
) -> tuple[Optional[dict], str]:
    """操作の JSON requestBody スキーマと Content-Type を返す（OpenAPI3 / Swagger2 両対応）。

    ``requestBody`` 自体が ``$ref``（``#/components/requestBodies/X``）の component
    参照のことがあるため、先に解決してから ``content`` を見る。解決しないと
    component ベースの spec で RequestTemplate が作られず mass_assignment が
    JSON エンドポイントを取りこぼす。

    戻り値は ``(schema, content_type)``。``application/merge-patch+json`` 等の
    ベンダ/patch JSON メディアタイプはその名前をそのまま返す（既定で
    application/json に潰すと 415 になる API があるため）。スキーマ無しは ``(None, "")``。
    """
    # OpenAPI 3.x
    rb = op.get("requestBody")
    if isinstance(rb, dict):
        if "$ref" in rb:
            rb = _resolve_ref(spec, rb["$ref"]) or {}
        content = rb.get("content", {}) or {}
        for ctype, media in content.items():
            if "json" in (ctype or "").lower():
                return ((media or {}).get("schema") or {}), (ctype or "application/json")
    # Swagger 2.0: parameters[in=body].schema（param 自体が $ref のことがある）。
    # body param は path-item レベル（common_params）に置かれることがあるため、呼び出し
    # 側が path+op をマージ済みの ``params`` を渡したらそれを使う（op.parameters だけ
    # 見ると path-level body を取りこぼし RequestTemplate が作られない）。
    body_params = params if params is not None else (op.get("parameters", []) or [])
    for p in _resolve_params(body_params, spec):
        if p.get("in") == "body":
            return (p.get("schema") or {}), "application/json"
    return None, ""


def _resolve_ref(spec: Optional[dict], ref: str) -> Optional[dict]:
    """ローカル ``$ref``（``#/components/schemas/X`` / ``#/definitions/X``）を解決する（純粋）。

    外部参照（別ファイル/URL）や解決不能なものは None。
    """
    if not spec or not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node: Any = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")  # JSON Pointer エスケープ
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node if isinstance(node, dict) else None


def _example_from_schema(
    schema: dict,
    spec: Optional[dict] = None,
    _depth: int = 0,
    _seen: Optional[frozenset] = None,
) -> Any:
    """JSON スキーマからサンプルボディを構築する（純粋・浅い再帰）。

    ``$ref``（ローカル component 参照）と ``allOf`` を解決してから組み立てる。
    解決しないと component ベースの spec で本文が ``{}`` になり、mass_assignment が
    必須フィールドを欠いたボディを送って弾かれ、検査を取りこぼす。
    """
    if not isinstance(schema, dict) or _depth > 6:
        return {}
    _seen = _seen or frozenset()

    # $ref を解決（循環参照は打ち切り）
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in _seen:
            return {}
        resolved = _resolve_ref(spec, ref)
        if resolved is None:
            return {}
        return _example_from_schema(resolved, spec, _depth + 1, _seen | {ref})

    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]

    # allOf: 合成スキーマ → プロパティをマージ
    if "allOf" in schema and isinstance(schema["allOf"], list):
        merged: dict = {}
        for sub in schema["allOf"]:
            if isinstance(sub, dict):
                part = _example_from_schema(sub, spec, _depth + 1, _seen)
                if isinstance(part, dict):
                    merged.update(part)
        # allOf 直下に properties があれば併合
        for name, sub in (schema.get("properties", {}) or {}).items():
            merged[name] = (
                _example_from_schema(sub, spec, _depth + 1, _seen)
                if isinstance(sub, dict) else "test"
            )
        return merged

    typ = schema.get("type")
    if typ == "object" or "properties" in schema:
        out: dict = {}
        for name, sub in (schema.get("properties", {}) or {}).items():
            out[name] = (
                _example_from_schema(sub, spec, _depth + 1, _seen)
                if isinstance(sub, dict) else "test"
            )
        return out
    if typ == "array":
        item = schema.get("items", {})
        return [_example_from_schema(item, spec, _depth + 1, _seen)] if isinstance(item, dict) else []
    if typ in ("integer", "number"):
        return 1
    if typ == "boolean":
        return True
    if typ == "string":
        return "test"
    # 型不明 → 空オブジェクト
    return {}


# ──────────────────────────────────────────────────────────────────────────
# Postman Collection v2
# ──────────────────────────────────────────────────────────────────────────

def parse_postman(collection: dict, fallback_base: str = "") -> ApiSeedData:
    """Postman Collection v2 dict をシードへ（純粋関数）。

    ``{{baseUrl}}`` 等のコレクション変数を解決してから URL を組む。未解決のまま
    だとスコープ判定で非 HTTP として落ち、``--api-spec`` が無言で取りこぼす。
    """
    seed = ApiSeedData()
    seen: set[str] = set()
    varmap = _collection_var_map(collection)

    def _walk(items: list, inherited_auth=None):
        for it in items or []:
            if not isinstance(it, dict):
                continue
            if "item" in it:  # フォルダ → 再帰（フォルダ auth を継承）
                _walk(it.get("item", []), it.get("auth") or inherited_auth)
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            url = _postman_url(req.get("url"), varmap, fallback_base)
            method = (req.get("method") or "GET").upper()
            # apikey 認証が in:query の場合は URL にキーを付与する（ヘッダ展開だけだと
            # クエリ型 API キーが落ちて未認証になるため）。
            auth_q = _postman_auth_query(req.get("auth") or inherited_auth, varmap)
            if url and auth_q:
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}{urlencode(auth_q)}"
            if url and url not in seen:
                seen.add(url)
                seed.urls.append(url)
            # リクエストヘッダを収集（値中の {{token}} 等も解決）。auth 系は共通
            # ヘッダ（seed.headers）に、安全な必須ヘッダ（X-API-Version/tenant/routing 等）は
            # RequestTemplate に載せる。欠落すると 400/401/404 で API 検査が空振りする。
            req_headers: dict[str, str] = {}
            body_ctype = "application/json"  # raw JSON body の既定 Content-Type
            # Postman ネイティブ auth ブロック（request → folder/collection 継承）を
            # Authorization/API-key ヘッダへ展開する（明示ヘッダがあれば後段で上書き）。
            auth_block = req.get("auth") or inherited_auth
            for hk, hv in _postman_auth_headers(auth_block, varmap).items():
                req_headers[hk] = hv
                seed.headers[hk] = hv
                if url:
                    seed.scoped_headers.append((url, hk, hv))
            for h in req.get("header", []) or []:
                name = (h.get("key") or "").strip()
                if not name or h.get("disabled"):
                    continue
                value = _resolve_postman_vars(h.get("value", ""), varmap, "")
                # 未解決の {{...}}（環境変数など collection 外の値）は採用しない。
                # "Bearer {{token}}" を seed.headers に入れると HeaderManager.update が
                # 利用者の --header の Authorization をリテラル値で上書きしてしまうため。
                if "{{" in value:
                    continue
                low = name.lower()
                if low == "content-type":
                    # raw JSON の宣言メディアタイプ（vendor/patch JSON 含む）を保持し、
                    # RequestTemplate に伝える（application/json 固定で 415 になるのを防ぐ）。
                    if value and "json" in value.lower():
                        body_ctype = value
                    continue
                if low in ("authorization", "x-api-key", "x-auth-token"):
                    seed.headers[name] = value
                    req_headers[name] = value
                    if url:
                        seed.scoped_headers.append((url, name, value))
                elif low not in ("cookie", "content-length", "host",
                                 "content-type", "accept"):
                    req_headers[name] = value
                    # URL-only(GET 等, body 無し)の必須ヘッダ（X-Tenant/X-API-Version 等)も
                    # クロール/全リクエストへ効くよう共通ヘッダに反映する。RequestTemplate は
                    # body 操作にしか作られないため、ここで seed.headers にも載せないと
                    # GET シードが必須ヘッダ無しで叩かれて 400/401/404 になる。
                    seed.headers[name] = value
                    if url:
                        seed.scoped_headers.append((url, name, value))
            # JSON ボディ。collection 変数を json.loads 前に解決する
            # （`{"id": {{userId}}}` は未解決だと不正 JSON で落ち、`{{userEmail}}`
            # はリテラルのまま送られてしまうため）。ボディに origin は補わない。
            body = req.get("body") or {}
            if body.get("mode") == "raw" and url:
                raw = _resolve_postman_vars(body.get("raw", ""), varmap, "")
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        seed.requests.append(
                            RequestTemplate(method=method, url=url, json_body=parsed,
                                            headers=dict(req_headers),
                                            content_type=body_ctype)
                        )
                except (json.JSONDecodeError, TypeError):
                    pass

    _walk(collection.get("item", []), collection.get("auth"))
    return seed


def _postman_auth_headers(auth: Any, varmap: dict) -> dict[str, str]:
    """Postman の auth ブロックを Authorization/API-key ヘッダへ展開する（純粋）。

    bearer / apikey(header) / basic に対応。値の ``{{var}}`` は解決し、未解決のまま
    なら採用しない（利用者の --header を壊さない）。
    """
    if not isinstance(auth, dict):
        return {}
    atype = auth.get("type")
    items = auth.get(atype) if isinstance(auth.get(atype), list) else []
    kv: dict[str, str] = {}
    for it in items:
        if isinstance(it, dict) and it.get("key") is not None:
            kv[str(it["key"])] = _resolve_postman_vars(str(it.get("value", "")), varmap, "")

    def _ok(*vals: str) -> bool:
        return all(v and "{{" not in v for v in vals)

    if atype == "bearer":
        tok = kv.get("token", "")
        if _ok(tok):
            return {"Authorization": f"Bearer {tok}"}
    elif atype == "apikey":
        loc = (kv.get("in") or "header").lower()
        keyname = kv.get("key") or "X-API-Key"
        val = kv.get("value", "")
        if loc == "header" and _ok(keyname, val):
            return {keyname: val}
    elif atype == "basic":
        import base64
        user = kv.get("username", "")
        pw = kv.get("password", "")
        if _ok(user) or _ok(pw):
            if "{{" not in user and "{{" not in pw:
                token = base64.b64encode(f"{user}:{pw}".encode()).decode()
                return {"Authorization": f"Basic {token}"}
    return {}


def _postman_auth_query(auth: Any, varmap: dict) -> dict[str, str]:
    """Postman の apikey(in:query) 認証をクエリ {key: value} へ展開する（純粋）。

    header 型や bearer/basic は ``_postman_auth_headers`` 側で扱う。未解決変数は除外。
    """
    if not isinstance(auth, dict) or auth.get("type") != "apikey":
        return {}
    items = auth.get("apikey") if isinstance(auth.get("apikey"), list) else []
    kv: dict[str, str] = {}
    for it in items:
        if isinstance(it, dict) and it.get("key") is not None:
            kv[str(it["key"])] = _resolve_postman_vars(str(it.get("value", "")), varmap, "")
    if (kv.get("in") or "header").lower() != "query":
        return {}
    keyname = kv.get("key") or "api_key"
    val = kv.get("value", "")
    if keyname and val and "{{" not in keyname and "{{" not in val:
        return {keyname: val}
    return {}


def _collection_var_map(collection: dict) -> dict[str, str]:
    """Postman コレクションの ``variable`` 定義を {key: value} に（純粋）。"""
    out: dict[str, str] = {}
    for v in collection.get("variable", []) or []:
        if isinstance(v, dict) and v.get("key"):
            out[str(v["key"])] = str(v.get("value", ""))
    return out


def _resolve_postman_vars(raw: str, varmap: dict, fallback_base: str) -> str:
    """``{{var}}`` をコレクション変数→fallback の順で解決する（純粋）。"""
    if not raw:
        return raw
    for key, val in (varmap or {}).items():
        if val:
            raw = raw.replace("{{" + key + "}}", val)
    if "{{" in raw and fallback_base:
        origin = "{u.scheme}://{u.netloc}".format(u=urlparse(fallback_base))
        # (A) scheme://<authority に変数を含む>（例: https://{{host}}/users、
        #     {{baseUrl}} を host list で組んだ https://{{baseUrl}}/path）。
        #     authority ごと fallback origin に置換し、"https:///users" 化を防ぐ。
        m = re.match(r"^[a-zA-Z][\w+.\-]*://[^/]*", raw)
        if m and "{{" in m.group(0):
            raw = origin + raw[m.end():]
        # (B) 先頭の変数のみ（scheme 無し。例: {{baseUrl}}/users）→ origin に置換
        raw = re.sub(r"^\{\{[^}]+\}\}", origin, raw)
        # 残るパス中の未解決変数は除去（パス断片のみ残す）
        raw = re.sub(r"\{\{[^}]+\}\}", "", raw)
    return raw


def _postman_url(url_field: Any, varmap: Optional[dict] = None, fallback_base: str = "") -> str:
    """Postman の url（文字列 or {raw,host,path}）を URL 文字列に（純粋）。

    ``{{var}}`` はコレクション変数／fallback_base で解決してから返す。
    """
    varmap = varmap or {}

    def _finalize(u: str) -> str:
        u = _resolve_postman_vars(u, varmap, fallback_base)
        if u and not u.startswith(("http://", "https://")) and fallback_base:
            # ホストの無い相対 URL は scan 対象の origin を補う
            origin = "{u.scheme}://{u.netloc}".format(u=urlparse(fallback_base))
            u = origin.rstrip("/") + "/" + u.lstrip("/")
        return u if u.startswith(("http://", "https://")) else ""

    if isinstance(url_field, str):
        return _finalize(url_field)
    if isinstance(url_field, dict):
        raw = url_field.get("raw")
        if raw:
            resolved = _finalize(raw)
            if resolved:
                return resolved
        host = url_field.get("host")
        path = url_field.get("path")
        if host:
            host_s = ".".join(host) if isinstance(host, list) else str(host)
            path_s = "/".join(str(p) for p in path) if isinstance(path, list) else str(path or "")
            # host 変数を先に解決する。``{{baseUrl}}`` が絶対 URL（https://...）に
            # 解決される場合、``scheme://`` を前置すると "https://https://..." と
            # 壊れてスコープ外になるため、絶対値ならそのまま基底にする。
            host_resolved = _resolve_postman_vars(host_s, varmap, "")
            if host_resolved.startswith(("http://", "https://")):
                base = host_resolved.rstrip("/")
            else:
                scheme = url_field.get("protocol") or "https"
                base = f"{scheme}://{host_resolved}"
            built = f"{base}/{path_s}".rstrip("/")
            # query 配列があれば付与する（raw が無い URL オブジェクトで必須クエリ
            # — api-version/tenant/filter 等 — を落とさない）。
            query = url_field.get("query")
            if isinstance(query, list):
                # 変数は urlencode の前に解決する。先に encode すると {{apiVersion}} が
                # %7B%7B...%7D%7D になり _resolve_postman_vars が見つけられず未解決の
                # まま送られて 400/404 になる。
                pairs = [
                    (
                        _resolve_postman_vars(str(q.get("key")), varmap, ""),
                        _resolve_postman_vars(str(q.get("value", "")), varmap, ""),
                    )
                    for q in query
                    if isinstance(q, dict) and q.get("key") and not q.get("disabled")
                ]
                if pairs:
                    built = f"{built}?{urlencode(pairs)}"
            # 残るパス変数や未解決 authority 変数を fallback origin 等で解決
            built = _resolve_postman_vars(built, varmap, fallback_base)
            if "{{" not in built:
                return built
    return ""


# ──────────────────────────────────────────────────────────────────────────
# 入口
# ──────────────────────────────────────────────────────────────────────────

def _detect_and_parse(data: dict, fallback_base: str = "", value_resolver=None) -> ApiSeedData:
    """dict の中身から OpenAPI か Postman かを判定して解析する（純粋）。"""
    if "swagger" in data or "openapi" in data or "paths" in data:
        return parse_openapi(data, fallback_base, value_resolver)
    if "item" in data and isinstance(data.get("item"), list):
        return _resolve_postman_values(parse_postman(data, fallback_base), value_resolver)
    # info.schema が Postman のことがある
    info = data.get("info", {})
    if isinstance(info, dict) and "postman" in str(info.get("schema", "")).lower():
        return _resolve_postman_values(parse_postman(data, fallback_base), value_resolver)
    # 既定は OpenAPI として試す
    return parse_openapi(data, fallback_base, value_resolver)


def _resolve_postman_values(seed, resolver):
    if resolver is None:
        return seed
    from urllib.parse import unquote_plus, quote_plus, urlsplit, urlunsplit
    from wscan.test_values import reveal
    mapped = {}
    for url in seed.urls:
        parts = urlsplit(url)
        method = next((t.method for t in seed.requests if t.url == url), "GET")
        operation = method + " " + parts.path
        items = []
        for pair in parts.query.split("&") if parts.query else []:
            key, _, encoded = pair.partition("=")
            name, value = unquote_plus(key), unquote_plus(encoded)
            replacement = reveal(resolver(name=name, schema={"type": "string"}, builtin=value,
                                          url=url, method=method, carrier="query", operation=operation, original=True))
            items.append(pair if replacement == value else key + "=" + quote_plus(str(replacement)))
        mapped[url] = urlunsplit(parts._replace(query="&".join(items)))
    seed.urls = [mapped.get(url, url) for url in seed.urls]
    for template in seed.requests:
        template.url = mapped.get(template.url, template.url)
        template.json_body = _resolve_body_values(template.json_body, {}, {}, resolver,
            template.url, template.method, template.method + " " + urlsplit(template.url).path, original=True)
    seed.scoped_headers = [(mapped.get(url, url), key, value) for url, key, value in seed.scoped_headers]
    return seed


class ApiSpecImporter:
    """OpenAPI/Swagger/Postman ファイルを解析してシードを生成する。"""

    def load(self, spec_path: str, fallback_base: str = "", value_resolver=None) -> ApiSeedData:
        p = Path(spec_path)
        if not p.exists():
            raise FileNotFoundError(f"API スペックが見つかりません: {spec_path}")
        # cp932/Shift-JIS 保存や gzip 圧縮の spec でも落ちないよう耐性デコード。
        from .textio import read_text_resilient

        text = read_text_resilient(p)
        data = _load_structured(text, p.suffix.lower())
        if not isinstance(data, dict):
            raise ValueError("API スペックの形式を解釈できません（dict ではありません）")
        return _detect_and_parse(data, fallback_base, value_resolver)


def _body_value_properties(schema, spec, depth=0):
    """allOf の上書き順に、値と明示値の出所を同時に合成する。"""
    if not isinstance(schema, dict) or depth > 6:
        return {}
    if "$ref" in schema:
        schema = _resolve_ref(spec, schema["$ref"]) or {}
    if any(k in schema for k in ("example", "default", "enum")):
        explicit = _example_from_schema(schema, spec)
        if isinstance(explicit, dict):
            return {key: {"example": value} for key, value in explicit.items()}
    properties = {}
    for part in schema.get("allOf", []):
        properties.update(_body_value_properties(part, spec, depth + 1))
    properties.update(schema.get("properties") or {})
    return properties


def _resolve_body_values(body, schema, spec, resolver, url, method, operation, pointer="", original=False):
    """仕様の明示値と合成値を区別したまま、葉の通常値を解決する。"""
    schema = schema if isinstance(schema, dict) else {}
    if "$ref" in schema:
        schema = _resolve_ref(spec, schema["$ref"]) or {}
    original = original or any(k in schema for k in ("default", "example", "enum"))
    if isinstance(body, dict):
        properties = _body_value_properties(schema, spec)
        return {k: _resolve_body_values(v, properties.get(k, {}), spec, resolver, url, method, operation,
                                       pointer + "/" + k.replace("~", "~0").replace("/", "~1"), original)
                for k, v in body.items()}
    if isinstance(body, list):
        return [_resolve_body_values(v, schema.get("items", {}), spec, resolver, url, method, operation,
                                     pointer + "/" + str(i), original) for i, v in enumerate(body)]
    return resolver(name=pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~"),
                    schema=schema, builtin=body, url=url, method=method, carrier="json",
                    operation=operation, pointer=pointer, original=original)


def _load_structured(text: str, suffix: str) -> Any:
    """JSON / YAML どちらかとして読み込む（YAML 未導入なら JSON のみ）。"""
    if suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore

            return yaml.safe_load(text)
        except ImportError as exc:  # pragma: no cover
            raise ValueError("YAML スペックの読込には PyYAML が必要です") from exc
    # まず JSON、失敗したら YAML を試す
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml  # type: ignore

            return yaml.safe_load(text)
        except Exception as exc:
            raise ValueError(f"API スペックの解析に失敗しました: {exc}") from exc
