"""console と成果物ファイルから、設定した URL の秘密を消す。

伏せる対象は「URL を設定・入力した場所」で決まる。

- userinfo はすべての URL
- proxy・login_url・LLM の接続先・許可エンドポイント・Webhook は query と fragment の値も
- 対象・巡回・除外の URL は、サーバー設定から復元したものは全引数、利用者が入れたものは
  秘密らしい名前の引数だけ

規則はスキャンの実行範囲（``scope``）の間だけ有効で、``ContextVar`` に持つので、並行する
スキャンや次のスキャンには残らない。

伏せた値は元へ戻さない。resume の照合は伏せた形どうし（``mask_key``）で行い、要求を送る URL は
今回の実行が実値で知っている URL からだけ取る（``real_url``）。
"""
from __future__ import annotations

import contextlib
import html
import json
import logging
import re
import secrets
import sys
import threading
import time
import traceback
from contextvars import ContextVar
from dataclasses import dataclass
from html.entities import codepoint2name
from pathlib import Path
from urllib.parse import quote, quote_plus, unquote, unquote_plus

# import 時に本物を掴む（後から ``rich.console.Console`` を差し替えられても、本物へ当てる）。
from rich.console import Console

from . import url_scope

MARK = url_scope.CONFIG_REDACTED
# query・fragment の値を、入力元によらず伏せる設定キー。
_ALWAYS_KEYS = frozenset((
    "proxy", "login_url", "llm_base_url", "openai_base_url", "ollama_url",
    "allowed_llm_endpoints", "webhook_url",
))
# 標準の encoder が必ずそのまま出す文字の並び。探す手掛かりはここから取るので、英数字は書き方を増やさない。
_RE_RUN = re.compile(r"[A-Za-z0-9]+")
# 値の続きがある場合は別の値（``page=1`` と ``page=12``）。encode された ``& # ;`` は区切り。
_SHORT_END = r"(?!(?!%(?:25)*(?:26|23|3[Bb]))[A-Za-z0-9_\-/%=+~])"
# 手掛かりの前後で見る、1 byte あたりの文字数（``%`` + ``25`` × 8 + 2 桁）。広げると走査が遅くなる。
# 値そのものの多重 encode は何重でも読む。手掛かりより前の文字が 9 重を超える形だけは残る。
_PER_BYTE = 19
# ``--output`` が既存のディレクトリ（カレント等）のときに、掃き出しで書き換えてよい出力の名前。
_ARTIFACT = re.compile(
    r"(?:agent_\w+|advisor_reviews|ai_\w+|batch_summary|checkpoint|evidence(?:_manifest)?"
    r"|http_requests|llm_calls|passive_alerts|payloads|preflight|probe_attempts(?:_manifest)?"
    r"|remediation_\w+|report(?:_\w+)?|reproduc\w+|scan_config|scope_blocks|verification_results|effective_values)"
    r"\.(?:json|jsonl|md|html|sarif|sh)|scanner-actions")
# 再現手順で環境変数の参照にする場所の印。対象が返した ``${VULIX_SECRET_1}`` を展開させないよう、
# 自分が入れた参照は process ごとに推測できない文字列で見分ける。
_ENV_KEY = secrets.token_hex(8)
ENV_TOKEN = re.compile(rf"(__vsec{_ENV_KEY}_(\d+)__)")


@dataclass
class _Session:
    rules: tuple = ()    # (_Rule, 置換関数)。apply_url_masks と同じ形
    keys: tuple = ()     # 永続キー用の (_Rule, 種類, 名前, 値)
    single: dict = None  # (origin, 種類, 名前) → そこに設定した値の集合
    env: tuple = ()      # 再現手順用の (_Rule, 置換関数)
    names: tuple = ()    # 環境変数の番号 → 何の値か
    inputs: tuple = ()   # (urls, restored)。入れ子では合わせて番号を振り直す
    values: tuple = ()   # 伏せる生の秘密値（4 文字以上）
    dirs: set = None     # 範囲を抜けるときに掃く出力ディレクトリ（入れ子で共有）
    tags: dict = None    # 一意に決まらない値 → この実行だけの番号（入れ子で共有）
    nonce: str = ""      # 次の実行のキーと一致しないようにする乱数
    started: float = 0.0


_SESSION: ContextVar = ContextVar("wscan_output_masks", default=None)


def _lines(value) -> list:
    if isinstance(value, str):
        value = re.split(r"\n|,\s*(?=https?://)", value)
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(item).strip() for item in value if str(item or "").strip()]


def restored_urls(submitted: dict, resolved: dict) -> set:
    """画面が伏せて送り返し、サーバー設定から実値へ戻した URL の集合。"""
    out: set = set()
    for key in url_scope.CONFIG_URL_KEYS:
        sent = set(_lines((submitted or {}).get(key)))
        out.update(url for url in _lines((resolved or {}).get(key)) if url not in sent)
    return out


def _char(char: str) -> str:
    """1 文字の書き方: そのまま・percent（多重の ``%25``、16 進の大小）・HTML 実体参照・JSON の ``\\u00XX``。

    atomic group なので、長い値でも後戻りが掛け算にならない。
    """
    if _RE_RUN.fullmatch(char):
        return re.escape(char)
    code = ord(char)
    name = f"|{codepoint2name[code]}" if code in codepoint2name else ""
    forms = [
        "".join(f"%(?:25)*(?i:{byte:02x})" for byte in char.encode("utf-8", "surrogatepass")),
        rf"&(?:amp;){{0,2}}(?:#0{{0,4}}{code}|#[xX]0{{0,4}}(?i:{code:x}){name});",
        rf"\\{{1,4}}u(?i:{code:04x})",
    ]
    if char == "\\":
        # JSON の逆斜線は 1・2・4 個。次の引用符をエスケープする分までは食べない。
        forms.append(r"\\{4}|\\{2}|\\")
    else:
        forms.append(r"\\{0,4}" + re.escape(char))
    if char == "'":
        forms.insert(0, re.escape("'\"'\"'"))  # shell の単一引用符の中
    if char == " ":
        forms.append(r"\+")
    # ``%`` だけは後戻りを許す。``%(?:25)*25`` が、値に続く ``25`` まで食べるため。
    return f"({'?:' if char == '%' else '?>'}{'|'.join(forms)})"


def _literals(value: str) -> list:
    """標準の encoder がそのまま作る形。1 文字ごとの規則は、``%25`` や重なった逆斜線を含む値を読み切れない。"""
    quoted = [quote(value, safe=""), quote_plus(value)]
    quoted += [quote(form, safe="") for form in quoted]
    quoted += [re.sub(r"%[0-9A-F]{2}", lambda m: m[0].lower(), form) for form in quoted]
    encoded = [json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]]
    encoded += [json.dumps(form)[1:-1] for form in encoded]
    escaped = html.escape(value)
    return [value, *quoted, *encoded, escaped, html.escape(escaped), repr(value)[1:-1]]


def _flex(text: str) -> str:
    """*text* の書き方すべてに当たる正規表現（1 文字ごとの形、設定どおりの形、decode した値を encode した形）。"""
    decoded = dict.fromkeys((unquote(text), unquote_plus(text)))
    # 1 文字ごとの形を先に当てる（多重の encode を最後まで読む）。そのままの形は長い順。
    literals = sorted(dict.fromkeys([text, *(f for value in decoded for f in _literals(value))]),
                      key=len, reverse=True)
    forms = [*("".join(map(_char, value)) for value in decoded), *map(re.escape, literals)]
    return f"(?:{'|'.join(forms)})"


def _run(text: str) -> str:
    """どの書き方にも必ず現れる手掛かり。無ければ空。"""
    run = max(_RE_RUN.findall(unquote_plus(text)), key=len, default="")
    return run if run in text else ""


class _Rule:
    """``pattern.sub`` と同じ結果を、手掛かりがある所の周りだけ試して得る。

    先頭が後読みの正規表現は全位置を試すので、checkpoint の全文へ検査単位ごとに当てると、欄ごとの
    時間予算を超えて残りの検査が打ち切られる。*first* は一致に必ず含まれる文字列、*after* はその直後から
    読める形（正規表現）。短い値でも、この組なら候補が絞れる。
    """

    def __init__(self, compiled, first: str = "", after: str = "", lead: int = 0):
        self.compiled, self.pattern, self.first = compiled, compiled.pattern, first
        self.lead = lead  # 手掛かりより前で一致が始まる最大の文字数
        self.anchor = re.compile(re.escape(first) + (f"(?={after})" if after else "")) if first else None

    def sub(self, replace, text: str) -> str:
        if not self.anchor:
            return self.compiled.sub(replace, text)
        if self.first not in text:
            return text
        out, done, pos = [], 0, 0
        while found := self.anchor.search(text, pos):
            at = found.start()
            pos = at + 1
            for start in range(max(done, at - self.lead), at + 1):
                if match := self.compiled.match(text, start):
                    out += (text[done:start], replace(match))
                    pos = done = match.end()
                    break
        return "".join((*out, text[done:])) if out else text


def _userinfos(url: str, strict: bool) -> list:
    """userinfo の候補。区切り方が一意でなければ両方返し、両方伏せる。"""
    rest = re.sub(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//", "", url)
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    userinfo, _at, host = authority.rpartition("@")
    # パスワードに生の ``/?#`` があると authority が途中で切れる（``user:123/x@host``）。
    # *strict*（path に ``@`` を書かない接続先）か、残りが host:port でなければ、最後の ``@``
    # までも userinfo の候補にする（伏せ過ぎる側に倒す）。
    longer = ""
    if "@" in rest[len(authority):] and (strict or not url_scope._RE_HOST_PORT.match(host)):
        longer = rest.rpartition("@")[0]
    return [value for value in (userinfo, longer) if value]


def _origin(url: str) -> str:
    """``scheme://host[:port]``（userinfo なし・既定 port は省く）。読めなければ空。"""
    match = re.match(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)", url)
    if not match:
        return ""
    scheme = match[1].lower()
    port = {"http": ":80", "https": ":443", "ws": ":80", "wss": ":443"}.get(scheme, "")
    return f"{scheme}://{match[2].rpartition('@')[2].lower().removesuffix(port)}"


def _atoms(inputs: tuple) -> list:
    """``(種類, 名前, 値, 伏せるか, 値を設定した origin)``。"""
    found: dict = {}

    def add(kind, name, value, selected):
        entry = found.setdefault((kind, name, value), [False, set()])
        entry[0] = entry[0] or selected
        if origin:
            entry[1].add(origin)

    for key, raw, restored in ((k, v, r) for urls, r in inputs for k, v in urls.items()):
        for url in _lines(raw):
            if url_scope.has_config_mark(url):
                continue
            userinfos = _userinfos(url, key in _ALWAYS_KEYS)
            # userinfo の中の ``/?#`` で接続先を取り違えないよう、外してから読む。
            origin = _origin(url.replace(f"{max(userinfos, key=len)}@", "", 1) if userinfos else url)
            for userinfo in userinfos:
                add("userinfo", "", userinfo, True)
            every = key in _ALWAYS_KEYS or url in restored
            tail = re.sub(r"^[^?#]*", "", url)
            for name, value in url_scope._url_params(tail):
                add("param", name, value,
                    every or url_scope.is_sensitive_query_key(unquote_plus(name)))
            query, _, fragment = tail.partition("#")
            for lead, body in (("?", query[1:]), ("#", fragment)):
                # 名前の無い部分（``#token`` 等）は引数単位では消せないので丸ごと扱う。
                if body and not all("=" in piece for piece in body.split("&")):
                    add("part", lead, body, every)
    # 長い値から当てる（短い値が長い値の一部を先に置き換えないように）。
    order = {"userinfo": 0, "part": 1, "param": 2}
    return sorted(((*key, selected, frozenset(origins))
                   for key, (selected, origins) in sorted(found.items())),
                  key=lambda a: (order[a[0]], -len(a[2])))


def _rule(kind: str, name: str, value: str) -> _Rule:
    """1 つの値の規則。group は 1 が値の前、2 が値、3 があれば値の後ろ。"""
    body, run = _flex(value), _run(value)
    # 手掛かりの後ろ、*gap* 文字以内に必ずある文字列を *then* に置く。
    gap = f"[^\n]{{0,{_PER_BYTE * (len(f'{name}={value}'.encode('utf-8', 'surrogatepass')) + 1)}}}?"
    suffix, end, first, after = "", "", run, ""
    before = unquote_plus(value)
    before = before[:before.find(run)]  # 手掛かりより前に書かれる文字
    if kind == "userinfo":
        # ``2F`` は encode された ``/``（``%2F``・``%252F``・``\u002f``）。
        prefix = r"(?:(?<![A-Za-z0-9._+-])|(?<=2[Ff]))()"
        suffix = f"({_char('@')})"
        after = _char("@") if run == value else f"{gap}(?:@|40|64;|commat)"
    elif kind == "part":
        prefix, end, before = f"({_char(name)})", _SHORT_END, name + before
    else:
        # ``3F``・``26``・``23``・``3B`` は encode された区切り。
        prefix = rf"(?:(?<![^?&;#])|(?<=3[FfBb])|(?<=2[36]))({_flex(name)}{_char('=')})"
        if len(unquote_plus(value)) < url_scope._MASK_PREFIX_MIN:
            end = _SHORT_END
        if label := _run(name):
            decoded = unquote_plus(name)
            first, before = label, decoded[:decoded.find(label)]
            # 名前が英数字だけなら、直後は ``=``。1 文字の名前でも候補はそこだけになる。
            after = (_char("=") if label == name else "") + (gap + re.escape(run) if run else "")
        else:
            before = f"{unquote_plus(name)}={before}"
    compiled = re.compile(f"{prefix}({body}){suffix}{end}")
    return _Rule(compiled, first, after, _PER_BYTE * len(before.encode("utf-8", "surrogatepass")))


def _around(match, mark: str) -> str:
    """値の部分だけを *mark* にする。"""
    return match[1] + mark + (match[3] if match.re.groups > 2 else "")


def _value_rule(value: str) -> _Rule:
    """任意の秘密値 1 件の規則（生・URL エンコード・JSON エスケープ・HTML エスケープに一致）。"""
    body, run = _flex(value), _run(value)
    decoded = unquote_plus(value)
    before = decoded[:decoded.find(run)] if run else ""
    compiled = re.compile(f"()({body})")
    return _Rule(compiled, run, "", _PER_BYTE * len(before.encode("utf-8", "surrogatepass")) if run else 0)


def _clean_values(values) -> tuple:
    seen: dict = {}
    for value in values or ():
        if not isinstance(value, str) or len(value) < url_scope.MIN_SECRET_LEN:
            continue
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            continue  # 孤立サロゲート等は quote() できないため伏せ登録から外し、入力検証側で 400 にする
        seen[value] = None
    return tuple(sorted(seen, key=len, reverse=True))


def _build(inputs: tuple, values: tuple = ()) -> dict:
    single: dict = {}
    rules, keys, env, names = [], [], [], []
    atoms = _atoms(inputs)
    for kind, name, value, _selected, origins in atoms:
        for origin in origins:
            single.setdefault((origin, kind, unquote_plus(name)), set()).add(value)
    for kind, name, value, selected, _origins in atoms:
        if not selected:
            continue
        rule = _rule(kind, name, value)
        rules.append((rule, lambda m: _around(m, MARK)))
        keys.append((rule, kind, unquote_plus(name), value))
        names.append({"userinfo": "userinfo", "part": "query" if name == "?" else "fragment"}.get(kind, name))
        env.append((rule, lambda m, number=len(names): _around(m, f"__vsec{_ENV_KEY}_{number}__")))
    clean = _clean_values(values)
    for value in clean:
        rule = _value_rule(value)
        rules.append((rule, lambda m: _around(m, MARK)))
    return {"rules": tuple(rules), "keys": tuple(keys), "single": single,
            "env": tuple(env), "names": tuple(names), "inputs": inputs, "values": clean}


def current_rules() -> tuple:
    session = _SESSION.get()
    return session.rules if session else ()


def mask(text):
    """文字列から設定 URL の秘密を伏せる。範囲の外・対象が無ければそのまま返す。"""
    if not isinstance(text, str):
        return text
    return url_scope.apply_url_masks(text, current_rules())


def mask_identity(text: str) -> str:
    """飛ばした欄の照合・保存に使う形。``mask`` が隠す値は隠し、何度掛けても変わらない。"""
    def outside_marks(replace):   # 既にある伏せ字の内側に収まる一致は、置き換えない
        return lambda m: (m[0] if m.string.find(MARK, max(m.end(2) - len(MARK), 0), m.start(2) + len(MARK)) >= 0
                          else replace(m))

    rules = tuple((rule, outside_marks(replace)) for rule, replace in current_rules())
    once = url_scope.apply_url_masks(text, rules)
    # 置き換えが新しい一致を作る（値が伏せ字の端と重なる）など形が定まらないときは、全体を伏せる。
    return once if url_scope.apply_url_masks(once, rules) == once else MARK


# 未確証の印がある場所を示す欄名。欄名の一部が秘密と重なって伏せると、読み戻した検出が確証になる。
_MARK_KEYS = frozenset({"evidence_details", "payload_catalog"})


def _mask_tree(value, *, tuples=False):
    if isinstance(value, dict):
        return {k if k in _MARK_KEYS else mask(k): _mask_tree(v, tuples=tuples) for k, v in value.items()}
    if isinstance(value, list) or (tuples and isinstance(value, tuple)):
        return [_mask_tree(v, tuples=tuples) for v in value]
    return mask(value)


def _authority_record(data) -> bool:
    execution = data.get("execution") if isinstance(data, dict) else None
    return isinstance(execution, dict) and not execution.get("recording_only")


# checkpoint は全文ではなく文字列を 1 つずつ伏せる（全文置換は数値・真偽値・欄名・指紋まで壊す）。
# スキーマを親からたどる。dict は固定欄、[item] は配列、str は生成文字列、None は自由データ。
# 型が違う枝は全体を自由データとして伏せ、子孫でスキーマへ戻さない。
@dataclass(frozen=True)
class _CheckpointScalar:
    valid: object


@dataclass(frozen=True)
class _CheckpointMap:
    item: object
    key: object = None
    hide: object = mask


@dataclass(frozen=True)
class _CheckpointSlots:
    fields: dict


@dataclass(frozen=True)
class _CheckpointFinding:
    fields: dict
    agent_checks: object


def _checkpoint_enum(values):
    return _CheckpointScalar(lambda value: isinstance(value, str) and value in values)


def _checkpoint_pattern(pattern):
    return _CheckpointScalar(lambda value: isinstance(value, str) and re.fullmatch(pattern, value) is not None)


_CHECKPOINT_HASH = _checkpoint_pattern(r"[0-9a-f]{64}")
_CHECKPOINT_METHOD = _checkpoint_enum(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"))
_CHECKPOINT_UNIT = object()
_CHECKPOINT_SKIP = object()
_UNIT_KEY_LISTS = ("completed_units", "exhausted_truncations", "unrecovered_baseline", "legacy_candidate_unknown")
_SKIP_CODED = {kind: {0: _checkpoint_enum((kind,))} for kind in ("page", "url_param", "api", "form", "allow")}
_SKIP_CODED["form"].update({2: _CHECKPOINT_METHOD, 4: _checkpoint_pattern(r"[0-9a-f]{16}")})
_SKIP_CODED["allow"].update({1: _checkpoint_enum(("form",)), 3: _CHECKPOINT_METHOD,
                           5: _checkpoint_pattern(r"[0-9a-f]{16}"), 8: _checkpoint_pattern(r"[0-9a-f]{16}")})


def _mask_unit_key(key: str) -> str:
    """``checkpoint.unit_key`` の URL・欄名・pointer だけ伏せる。番号・場所・check は残す。"""
    if not isinstance(key, str):
        return key
    parts = key.split("\x1f")
    if len(parts) < 5 or not parts[2].isdigit():
        return mask(key)
    return "\x1f".join(part if 2 <= i <= 4 else mask(part) for i, part in enumerate(parts))


def _mask_checkpoint(value, schema):
    if isinstance(schema, _CheckpointFinding) and isinstance(value, dict):
        source = value.get("source", "scanner")
        if source not in ("scanner", "agent"):
            return _mask_tree(value, tuples=True)
        schema = {**schema.fields, "check_type": schema.agent_checks if source == "agent" else str}
    if schema is _CHECKPOINT_SKIP and isinstance(value, (list, tuple)):
        kind = value[0] if value and isinstance(value[0], str) else None
        coded = _SKIP_CODED.get(kind, {})
        return [mask_identity(item) if i not in coded and isinstance(item, str)
                else _mask_checkpoint(item, coded.get(i)) for i, item in enumerate(value)]
    if isinstance(schema, _CheckpointSlots) and isinstance(value, (list, tuple)):
        return [_mask_checkpoint(item, schema.fields.get(i)) for i, item in enumerate(value)]
    if isinstance(schema, dict) and isinstance(value, dict):
        return {key if key in schema else mask(key): _mask_checkpoint(item, schema.get(key))
                for key, item in value.items()}
    if isinstance(schema, list) and isinstance(value, (list, tuple)):
        return [_mask_checkpoint(item, schema[0]) for item in value]
    if isinstance(schema, _CheckpointMap) and isinstance(value, dict):
        return {key if _checkpoint_scalar_matches(key, schema.key) else schema.hide(key):
                _mask_checkpoint(item, schema.item) for key, item in value.items()}
    if schema is _CHECKPOINT_UNIT and isinstance(value, str):
        return _mask_unit_key(value)
    if _checkpoint_scalar_matches(value, schema):
        return value
    return _mask_tree(value, tuples=True)


def _checkpoint_scalar_matches(value, schema):
    if schema is str:
        return isinstance(value, str)
    return isinstance(schema, _CheckpointScalar) and schema.valid(value)


def _checkpoint_schema(scanners, builtins):
    def fields(names):
        return dict.fromkeys(names.split())

    finding = fields("""
        check_type severity url field_name payload evidence request response response_body_excerpt
        screenshot_b64 dialog_confirmed dialog_message timestamp cvss_vector cvss_score verified
        verification_note verification_state confidence evidence_type evidence_details reproduction_steps
        source agent_verified injection_location injection_pointer injection_method injection_template_id
        injection_form_index injection_dom_index injection_source compliance_refs
    """)
    finding.update(dict.fromkeys("""confidence verification_state evidence_type cvss_vector
        injection_location injection_template_id""".split(), str))
    from .compliance_map import COMPLIANCE_REFS

    refs = {}
    for groups in COMPLIANCE_REFS.values():
        for name, values in groups.items():
            refs.setdefault(name, set()).update(values)
    finding.update({
        "severity": _checkpoint_enum(("critical", "high", "medium", "low", "info")),
        "source": _checkpoint_enum(("scanner", "agent")), "injection_method": _CHECKPOINT_METHOD,
        "compliance_refs": {name: [_checkpoint_enum(values)] for name, values in refs.items()},
        "request": fields("method url headers body post_data resource_type"),
        "response": fields("url status headers body"),
    })
    match_text = {"mode": _checkpoint_enum(("exact", "partial", "regex")), "value": None}
    rule = {**fields("id name enabled overwrite"), "purpose": _checkpoint_enum(("baseline", "crawl")),
            "match": {**fields("method type json_type"), **dict.fromkeys(("field", "url", "operation"), match_text),
                      "carrier": _checkpoint_enum(("form", "query", "json", "path"))},
            "value": {**fields("value name start step length alphabet offset_seconds format"),
                      "generator": _checkpoint_enum(("fixed", "sequence", "uuid", "random", "datetime",
                                                      "boundary_min", "boundary_max", "env"))}}
    layer = {"defaults": dict.fromkeys(builtins), "rules": [rule]}
    fingerprints = {"fingerprints": [_CHECKPOINT_HASH], "complete": None, "truncated": None}
    usage = fields("requests input_tokens output_tokens cost_usd")
    unit_map = lambda item: _CheckpointMap(item, hide=_mask_unit_key)
    # payload_catalog の中身は自由データ（欄名だけ残す）。
    root = fields("version target_url created_at updated_at execution adapter_state payload_catalog")
    root.update({
        "checks": [_checkpoint_enum(scanners)],
        "findings": [_CheckpointFinding(finding, _checkpoint_enum(scanners))],
        "scan_matrix": [{**fields("url field_name note finding_count"),
                         **dict.fromkeys(("check", "status", "location", "severity"), str)}],
        "reached_urls": [None], "http_status_counts": _CheckpointMap(None, _checkpoint_pattern(r"\d{3}")),
        "attempt_ledger": {"max_per_key": None, "records": [{"check": str,
            "key": _CheckpointSlots({2: _checkpoint_pattern(r"\d+"), 3: str}),
            "attempts": [fields("payload status body_len reflected error elapsed")]}]},
        "truncation_counts": unit_map(None),
        "candidate_snapshots": unit_map(_CheckpointMap({"version": None, "source": str,
                                                       "candidates": [None], "secret_redacted": None}, str)),
        "payload_fingerprints": unit_map({**fingerprints, "version": None,
                                          "routes": _CheckpointMap(fingerprints, str)}),
        "user_skipped": [_CHECKPOINT_SKIP], "llm_usage": {**usage, "pending": usage},
        "test_values": {**fields("version numbers selected originals overrides"),
            "seed": _CHECKPOINT_HASH, "salt": _checkpoint_pattern(r"[0-9a-f]{32}"),
            "started_at": _checkpoint_pattern(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:\d\d|Z)?"),
            "env": _CheckpointMap(_CHECKPOINT_HASH, _checkpoint_pattern(r"WSCAN_TV_[A-Za-z0-9_]+")),
            "choices": _CheckpointMap(_CheckpointMap({"members": _CheckpointMap(None, _CHECKPOINT_HASH),
                            "ambiguous": None, "form": _CHECKPOINT_HASH}, _CHECKPOINT_HASH), _CHECKPOINT_HASH),
            "config": {**layer, "revision": None, "active_profile": None,
                       "profiles": [{**layer, "id": None, "name": None}]}},
    })
    root.update(dict.fromkeys(_UNIT_KEY_LISTS, [_CHECKPOINT_UNIT]))
    return root


# 指定 1 行のうち URL が入る位置。
_SKIP_URL_SLOTS = {"page": (1,), "url_param": (1,), "api": (1,), "form": (1, 3), "allow": (2, 4, 7)}
_HIDDEN_PART = re.compile(rf"({re.escape(MARK)}|\[REDACTED:[^\]]*\])")


def mask_skip_row(row) -> tuple:
    """飛ばした欄の指定 1 行を、今の照合キーと同じ形にそろえる。

    照合キーの URL には ``url_scope`` の伏せ字が先に当たる（試験値の秘密はそちらにも登録される）。
    既にある伏せ字の中は伏せ直さない。
    """
    urls = _SKIP_URL_SLOTS.get(row[0] if row else "", ())
    row = ["".join(piece if odd % 2 else url_scope.redact_secret_values(piece)
                   for odd, piece in enumerate(_HIDDEN_PART.split(part)))
           if index in urls and isinstance(part, str) else part for index, part in enumerate(row)]
    return tuple(_mask_checkpoint(row, _CHECKPOINT_SKIP))


def masked_json(data: dict) -> str:
    """checkpoint の書き出し。どの経路も JSON の構造は変えない。"""
    if not _authority_record(data):
        if not current_rules():
            return json.dumps(data, ensure_ascii=False)
        from .phase_runtime import sanitize_execution_metadata
        from .test_values import BUILTINS

        from .scanners import SCANNERS

        masked = _mask_checkpoint(data, _checkpoint_schema(SCANNERS, BUILTINS))
        if isinstance(data.get("execution"), dict):  # 記録専用。digest・ID・列挙値は残す
            masked["execution"] = sanitize_execution_metadata(data["execution"], record=True)
        return json.dumps(masked, ensure_ascii=False)
    # execution は作る時点で伏せてある。全文置換は digest・ID・数値を壊すので、ほかの欄を文字列ごとに伏せる。
    return json.dumps({k: v if k == "execution" else _mask_tree(v) for k, v in data.items()}, ensure_ascii=False)


def _masked_file(path: Path, text: str) -> str:
    """掃き出し用。checkpoint は JSON の構造を壊さない。"""
    if ".phase_lineages" in path.parts:  # head pointer は書く時点で欄ごとに伏せてある
        return text
    if path.name == "checkpoint.json":
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            masked = masked_json(data)
            return text if json.loads(masked) == data else masked
    return mask(text)


def clip(text, limit: int):
    """伏せてから切る（*limit* が負なら末尾側）。切った後では規則が当たらないので、出力する文字列はこれで切る。"""
    masked = mask(text)
    return masked[limit:] if limit < 0 else masked[:limit]


def window(text: str, start: int, end: int) -> str:
    """*text* の ``start:end`` を伏せて返す。端が秘密の途中なら、秘密の全体を含むまで広げる。

    中ほどの抜粋は、前後を分けて伏せると、切れ目に掛かった秘密が残る。
    """
    spans: list = []
    for rule, _replace in current_rules():
        rule.sub(lambda m: spans.append(m.span()) or m[0], text)
    start, end = max(start, 0), min(end, len(text))
    for low, high in sorted(spans, reverse=True):
        start = low if low < start < high else start
    for low, high in sorted(spans):
        end = high if low < end < high else end
    return mask(text[start:end])


def mask_key(url: str) -> str:
    """永続キー用の伏せ方。別の URL が同じキーになって、未検査のまま飛ばされないようにする。

    次の実行とも一致する印（種類と名前入り）にするのは、userinfo と秘密らしい名前の引数のうち、
    その URL の接続先に設定した値が 1 つだけのもの。それ以外は、この実行だけの乱数の印にする
    （次の実行ではやり直しになる。普通の引数や route を変えた URL を「済み」にしない）。
    ``\\x1e`` は URL に生では現れないので、対象が返した文字列とは一致しない。
    """
    session = _SESSION.get()
    if not (session and session.keys):
        return url
    origin = _origin(url)
    text = url.replace("\x1e", "%1E")
    for rule, kind, name, value in session.keys:
        stable = kind == "userinfo" or (kind == "param" and url_scope.is_sensitive_query_key(name))

        def replace(match):
            if stable and match[2] == value and session.single.get((origin, kind, name)) == {value}:
                tag = f"{kind}.{quote(name, safe='')}"
            else:
                tag = f"{session.nonce}.{session.tags.setdefault(match[2], len(session.tags))}"
            return _around(match, f"\x1e{tag}\x1e")

        text = rule.sub(replace, text)
    return text


def is_unresolved(value) -> bool:
    """伏せ字を含むか。伏せた値は戻さないので、このまま要求を送ってはいけない。"""
    return MARK in unquote_plus(str(value))


def real_url(shown: str, known=()) -> str:
    """伏せた形の URL に当たる実 URL。設定 URL と *known* で 1 つに決まらなければ *shown* のまま。"""
    session = _SESSION.get()
    if not (session and is_unresolved(shown)):
        return shown
    configured = (url for urls, _restored in session.inputs for raw in urls.values() for url in _lines(raw))
    found = {url for url in (*known, *configured) if not is_unresolved(url) and mask(url) == shown}
    return found.pop() if len(found) == 1 else shown


def replace_restored(findings: list, finding, key_of) -> bool:
    """読み戻した finding（URL は伏せた形）を見つけ直した場合は、今回のものへ置き換える。

    読み戻した側は再送できないので、残すと今回確認できた検出まで未確証になる。件数は変えない。
    """
    key = key_of(finding)
    masked = (mask(key[0]), *key[1:])
    if masked == key:
        return False
    # 利用者の検査値による未確証の finding で、内蔵の検出を置き換えない。
    held = "payload_catalog" in finding.evidence_details
    matches = [i for i, old in enumerate(findings) if is_unresolved(old.url) and key_of(old) == masked
               and (not held or "payload_catalog" in old.evidence_details)]
    if not matches:
        return False
    # 秘密だけが違う finding は同じ形になる。payload が同じものがあれば、それを置き換える。
    payload = mask(finding.payload)
    findings[next((i for i in matches if mask(findings[i].payload) == payload), matches[0])] = finding
    return True


def drop_reseen(urls) -> set:
    """読み戻した伏せ字の URL のうち、今回実値で到達したものを除く（二重に数えない）。"""
    live = {mask(url) for url in urls if not is_unresolved(url)}
    return {url for url in urls if not (is_unresolved(url) and url in live)}


def placeholders(text: str) -> str:
    """再現手順用。秘密の場所を ``ENV_TOKEN`` の印にする（``env_refs`` で参照にする）。"""
    session = _SESSION.get()
    return url_scope.apply_url_masks(text, session.env) if session else text


def env_refs(text: str) -> str:
    """自分が入れた印だけを、利用者が値を入れる ``${VULIX_SECRET_<n>}`` にする。"""
    return ENV_TOKEN.sub(lambda m: f"${{VULIX_SECRET_{m[2]}}}", text)


def placeholder_name(number: int) -> str:
    session = _SESSION.get()
    return session.names[number - 1] if session and 0 < number <= len(session.names) else ""


def config_urls(*, targets=(), access=(), exclude=(), proxy="", login_url="",
                llm_base_urls=(), llm_connections=None, allowed_llm_endpoints=(), webhook_url="",
                flows=()) -> dict:
    """``scope`` へ渡す URL の一覧を、入口ごとの持ち方の違いを吸収して組み立てる。"""
    connections = llm_connections.values() if isinstance(llm_connections, dict) else llm_connections or []
    return {
        "target_urls": [url for item in targets for url in _lines(item)],
        "access_urls": [*_lines(access), *(
            str(step.get("url", "")) for flow in flows or [] if isinstance(flow, dict)
            for step in flow.get("steps", []) if isinstance(step, dict))],
        "exclude_urls": _lines(exclude),
        "proxy": proxy or "",
        "login_url": login_url or "",
        "llm_base_url": [*(url for url in llm_base_urls if url), *(
            str(c.get("base_url", "")) for c in connections if isinstance(c, dict))],
        "allowed_llm_endpoints": _lines(allowed_llm_endpoints),
        "webhook_url": webhook_url or "",
    }


def add_urls(urls: dict) -> None:
    """範囲の中で後から分かった URL の秘密も伏せる。範囲の外では何もしない。

    session そのものを書き換える（``asyncio.run`` の中で足した分も、呼び出し元の範囲に効かせる）。
    """
    session = _SESSION.get()
    if session:
        vars(session).update(_build(session.inputs + ((urls, frozenset()),), session.values))


def add_values(values) -> None:
    """範囲の中で秘密値（4 文字以上）を伏せ込みへ追加する。範囲の外では何もしない。"""
    session = _SESSION.get()
    if not session:
        return
    # 登録済みの値だけなら規則を作り直さない（Agent は毎 step 同じ token を渡す）。
    new = tuple(set(_clean_values(values)) - set(session.values))
    if new:
        vars(session).update(_build(session.inputs, session.values + new))


def add_output_dir(path) -> None:
    """範囲を抜けるときに、このディレクトリの今回書いたファイルを伏せる。"""
    session = _SESSION.get()
    if session and path:
        session.dirs.add(Path(path))


def _sweep_targets(root: Path, started: float) -> list:
    """今回書いたファイル。前からあるファイルが残るディレクトリでは、出力の名前だけにする。"""
    fresh, older = [], False
    for path in root.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_mtime >= started:
                fresh.append(path)
            else:
                older = True
        except FileNotFoundError:
            continue  # 一覧の後に消えた一時ファイル
        except OSError as exc:
            older = True  # 1 件読めなくても残りは掃く。利用者のファイルかもしれないので名前で絞る。
            print(f"[wscan] 伏せ字の確認ができないファイルがあります: {path.name} ({type(exc).__name__})",
                  file=sys.stderr)
    if older:
        # 利用者のファイル（実行中に保存した設定など）は書き換えない。
        fresh = [p for p in fresh if _ARTIFACT.fullmatch(p.relative_to(root).parts[0])]
    return fresh


def _sweep(session: _Session) -> None:
    """書き出し口ごとの対応に漏れがあっても、ここで消す。前回までのファイルは書き換えない。"""
    for root in list(session.dirs):
        try:
            targets = _sweep_targets(Path(root), session.started)
        except OSError as exc:
            print(f"[wscan] 出力を確認できませんでした ({type(exc).__name__})", file=sys.stderr)
            continue
        for path in targets:
            try:
                text = path.read_bytes().decode("utf-8")
                masked = _masked_file(path, text)
                if masked != text:
                    path.write_bytes(masked.encode("utf-8"))
            except UnicodeDecodeError:
                continue  # 画像などのバイナリ
            except OSError as exc:
                print(f"[wscan] 伏せ字にできなかったファイルがあります: {path.name} ({type(exc).__name__})",
                      file=sys.stderr)


@contextlib.contextmanager
def scope(urls: dict | None = None, *, restored=frozenset(), secret_values=()):
    """``{設定キー: URL（文字列か list）}`` と秘密値（4 文字以上）を、この範囲の console と成果物から伏せる。

    入れ子にすると外側の規則も効く。例外で抜けても解除する。
    """
    parent = _SESSION.get()
    has_urls = bool(urls or restored)
    inputs = ((parent.inputs if parent else ()) + (((urls or {}), frozenset(restored)),)) if (has_urls or not parent) else parent.inputs
    values = (parent.values if parent else ()) + tuple(secret_values or ())
    session = _Session(
        **_build(inputs, values),
        dirs=parent.dirs if parent else set(),
        tags=parent.tags if parent else {},
        nonce=parent.nonce if parent else secrets.token_hex(8),
        # mtime の分解能ぶんの余裕を引く。
        started=parent.started if parent else time.time() - 1,
    )
    token = _SESSION.set(session)
    try:
        _hook_console()
        try:
            yield
        except BaseException as exc:
            # 捕捉されずに抜けた例外は範囲の外で表示されるので、規則を持たせる。
            current = _SESSION.get()
            exc._wscan_mask_rules = current.rules + getattr(exc, "_wscan_mask_rules", ())
            raise
        finally:
            current = _SESSION.get()
            try:
                if current.rules:
                    _sweep(current)
            finally:
                _unhook_console()
    finally:
        current = _SESSION.get()
        _SESSION.reset(token)
        if parent:
            # 親オブジェクトは並行する別タスクと共有され得るため in-place 書き換えしない。
            if not secret_values:
                # 従来の入れ子 scope: 内側で登録した URL をこのタスクの外側範囲へ引き継ぐ。
                _SESSION.set(current)
            elif current.inputs != parent.inputs:
                # values_scope 内で追加された URL だけを引き継ぎ、一時秘密値は落とす。
                _SESSION.set(_Session(
                    **_build(current.inputs, parent.values),
                    dirs=parent.dirs, tags=parent.tags, nonce=parent.nonce, started=parent.started,
                ))


@contextlib.contextmanager
def values_scope(values):
    """秘密値（キー・ヘッダ値など、4 文字以上）だけをこの範囲の間だけ伏せ、抜けたら外す。"""
    with scope({}, secret_values=tuple(values or ())):
        yield


# ── console ──────────────────────────────────────────────────────────────────
# Rich は折り返す前（render_str）で、print と直接の書き込みは stream で、logging は record で伏せる。

_patched = False
_depth = 0
_console_lock = threading.Lock()


class _MaskedStream:
    """URL の途中にならない所までを伏せて出す（分割して書かれた秘密を残さない）。"""

    def __init__(self, stream):
        self._stream = stream
        self._held = ""
        self._rules = ()  # 保持中の文字列に当てる規則（書いた側の文脈のもの）

    def write(self, text):
        rules = current_rules()
        if not rules:
            return self._stream.write(text)  # 別の文脈の書き込み。保持中の分には触れない
        self._rules = tuple(dict.fromkeys(self._rules + rules))
        self._held += text
        cut = max(self._held.rfind(c) for c in " \n\r\t") + 1
        if all(pattern.pattern.isascii() for pattern, _replace in self._rules):
            # 秘密が ASCII だけなら非 ASCII 文字の後ろでも切れる（空白の無い日本語を溜めない）。
            tail = len(re.match(r"[\x00-\x7f]*", self._held[::-1])[0])
            cut = max(cut, len(self._held) - tail)
        if cut:
            self._stream.write(url_scope.apply_url_masks(self._held[:cut], self._rules))
            self._held = self._held[cut:]
            if not self._held:
                self._rules = ()
        return len(text)

    def release(self):
        if self._held:
            held, self._held = self._held, ""
            rules, self._rules = self._rules, ()
            self._stream.write(url_scope.apply_url_masks(held, rules))

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _patch_once() -> None:
    global _patched
    if _patched:
        return
    render_str = Console.render_str

    def masked_render_str(self, text, *args, **kwargs):
        return render_str(self, mask(text), *args, **kwargs)

    Console.render_str = masked_render_str
    factory = logging.getLogRecordFactory()

    def masked_factory(*args, **kwargs):
        record = factory(*args, **kwargs)
        if current_rules():
            try:
                message = record.getMessage()
            except Exception:
                return record
            masked = mask(message)
            if masked != message:
                record.msg, record.args = masked, None
            if record.exc_info:  # Formatter は exc_text があればそれを使う
                record.exc_text = mask("".join(traceback.format_exception(*record.exc_info)).rstrip())
        return record

    logging.setLogRecordFactory(masked_factory)
    excepthook = sys.excepthook

    def masked_excepthook(kind, value, tb):
        rules = getattr(value, "_wscan_mask_rules", ())
        if not rules:
            return excepthook(kind, value, tb)
        sys.stderr.write(url_scope.apply_url_masks(
            "".join(traceback.format_exception(kind, value, tb)), rules))

    sys.excepthook = masked_excepthook
    _patched = True  # 途中で失敗したら、次の範囲でやり直す


def _hook_console() -> None:
    global _depth
    with _console_lock:
        _patch_once()
        if not _depth:
            sys.stdout, sys.stderr = _MaskedStream(sys.stdout), _MaskedStream(sys.stderr)
        _depth += 1


def _unhook_console() -> None:
    global _depth
    with _console_lock:
        _depth -= 1
        if not _depth:
            for stream in (sys.stdout, sys.stderr):
                if isinstance(stream, _MaskedStream):
                    stream.release()
            if isinstance(sys.stdout, _MaskedStream):
                sys.stdout = sys.stdout._stream
            if isinstance(sys.stderr, _MaskedStream):
                sys.stderr = sys.stderr._stream
