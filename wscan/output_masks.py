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


def _mask_tree(value, *, tuples=False):
    if isinstance(value, dict):
        return {mask(k): _mask_tree(v, tuples=tuples) for k, v in value.items()}
    if isinstance(value, list) or (tuples and isinstance(value, tuple)):
        return [_mask_tree(v, tuples=tuples) for v in value]
    return mask(value)


def _authority_record(data) -> bool:
    execution = data.get("execution") if isinstance(data, dict) else None
    return isinstance(execution, dict) and not execution.get("recording_only")


# checkpoint は全文ではなく文字列を 1 つずつ伏せる（全文置換は数値・真偽値・欄名・指紋まで壊す）。
# 欄名は決まった場所だけ残す。headers・body・evidence_details 等の自由キーに同名があっても伏せる。
# checkpoint に欄を足すときは、この表と生成値の場所を確かめる。
_CHECKPOINT_FIELDS = {
    (): frozenset("""
        version target_url checks completed_units findings scan_matrix reached_urls http_status_counts
        attempt_ledger truncation_counts exhausted_truncations candidate_snapshots legacy_candidate_unknown
        unrecovered_baseline payload_fingerprints user_skipped created_at updated_at llm_usage test_values
        execution adapter_state
    """.split()),
    ("findings", "*"): frozenset("""
        check_type severity url field_name payload evidence request response response_body_excerpt
        screenshot_b64 dialog_confirmed dialog_message timestamp cvss_vector cvss_score verified
        verification_note verification_state confidence evidence_type evidence_details reproduction_steps
        source agent_verified injection_location injection_pointer injection_method injection_template_id
        injection_form_index injection_dom_index injection_source compliance_refs
    """.split()),
    ("findings", "*", "request"): frozenset("method url headers body post_data resource_type".split()),
    ("findings", "*", "response"): frozenset("url status headers body".split()),
    ("scan_matrix", "*"): frozenset("url field_name check status location severity note finding_count".split()),
    ("attempt_ledger",): frozenset(("max_per_key", "records")),
    ("attempt_ledger", "records", "*"): frozenset(("key", "check", "attempts")),
    ("attempt_ledger", "records", "*", "attempts", "*"): frozenset(
        "payload status body_len reflected error elapsed".split()),
    ("candidate_snapshots", "*", "*"): frozenset(("version", "source", "candidates", "secret_redacted")),
    ("payload_fingerprints", "*"): frozenset(("version", "routes", "fingerprints", "complete", "truncated")),
    ("payload_fingerprints", "*", "routes", "*"): frozenset(("fingerprints", "complete", "truncated")),
    ("test_values",): frozenset(
        "version seed salt started_at numbers selected originals env choices config overrides".split()),
    ("test_values", "config"): frozenset("revision defaults active_profile rules profiles".split()),
    ("test_values", "config", "profiles", "*"): frozenset("id name defaults rules".split()),
}
for _layer in (("test_values", "config"), ("test_values", "config", "profiles", "*")):
    _CHECKPOINT_FIELDS[(*_layer, "rules", "*")] = frozenset(
        "id name enabled purpose match value overwrite".split())
    _CHECKPOINT_FIELDS[(*_layer, "rules", "*", "match")] = frozenset(
        "field url operation method carrier type json_type".split())
    for _match_field in ("field", "url", "operation"):
        _CHECKPOINT_FIELDS[(*_layer, "rules", "*", "match", _match_field)] = frozenset(("mode", "value"))
    _CHECKPOINT_FIELDS[(*_layer, "rules", "*", "value")] = frozenset(
        "generator value name start step length alphabet offset_seconds format".split())
# この場所より下はコードが作る値だけ（列挙値・指紋・digest・数値）。
_CHECKPOINT_GENERATED = tuple(tuple(place.split(".")) for place in """
    checks llm_usage http_status_counts findings.*.compliance_refs findings.*.check_type findings.*.severity
    findings.*.confidence findings.*.verification_state findings.*.evidence_type findings.*.source
    findings.*.cvss_vector findings.*.injection_location findings.*.injection_method
    findings.*.injection_template_id scan_matrix.*.check scan_matrix.*.status scan_matrix.*.location
    scan_matrix.*.severity attempt_ledger.records.*.check attempt_ledger.records.*.key.2
    attempt_ledger.records.*.key.3 candidate_snapshots.*.*.source payload_fingerprints.*.fingerprints
    payload_fingerprints.*.routes.*.fingerprints test_values.seed test_values.salt test_values.started_at
    test_values.env test_values.choices
""".split())
_UNIT_KEY_LISTS = ("completed_units", "exhausted_truncations", "unrecovered_baseline", "legacy_candidate_unknown")
_UNIT_KEY_DICTS = ("truncation_counts", "candidate_snapshots", "payload_fingerprints")
# 利用者が飛ばした行の種類ごとの、コードが作る要素（種類・method・digest）の位置。
_SKIP_CODED = {"page": (0,), "url_param": (0,), "api": (0,), "form": (0, 2, 4), "allow": (0, 1, 3, 5, 8)}


def _mask_unit_key(key: str) -> str:
    """``checkpoint.unit_key`` の URL・欄名・pointer だけ伏せる。番号・場所・check は残す。"""
    if not isinstance(key, str):
        return key
    parts = key.split("\x1f")
    if len(parts) < 5 or not parts[2].isdigit():
        return mask(key)
    return "\x1f".join(part if 2 <= i <= 4 else mask(part) for i, part in enumerate(parts))


def _checkpoint_path_matches(place, path) -> bool:
    return len(place) == len(path) and all(a in ("*", str(b)) for a, b in zip(place, path))


def _mask_checkpoint(value, path=(), builtins=()):
    if any(_checkpoint_path_matches(place, path) for place in _CHECKPOINT_GENERATED):
        return value
    for layer in (("test_values", "config"), ("test_values", "config", "profiles", "*")):
        if any(_checkpoint_path_matches((*layer, "rules", "*", *tail), path) for tail in (
            ("purpose",), ("value", "generator"), ("match", "carrier"),
            ("match", "field", "mode"), ("match", "url", "mode"), ("match", "operation", "mode"),
        )) and isinstance(value, str):
            return value  # 検証される列挙値。任意の固定値の中の同名キーには適用しない。
    if isinstance(value, dict):
        names = next((fields for place, fields in _CHECKPOINT_FIELDS.items()
                      if _checkpoint_path_matches(place, path)), ())
        if any(_checkpoint_path_matches(place, path) for place in (
            ("test_values", "config", "defaults"), ("test_values", "config", "profiles", "*", "defaults"),
        )):
            names = builtins
        # phase と route の名前は列挙値。
        enum_keys = (len(path) == 2 and path[0] == "candidate_snapshots") or (
            len(path) == 3 and path[0] == "payload_fingerprints" and path[2] == "routes")
        hide = _mask_unit_key if len(path) == 1 and path[0] in _UNIT_KEY_DICTS else mask
        return {k if enum_keys or k in names else hide(k): _mask_checkpoint(v, (*path, k), builtins)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        coded = ()
        if len(path) == 2 and path[0] == "user_skipped" and value and isinstance(value[0], str):
            coded = _SKIP_CODED.get(value[0], ())
        return [v if i in coded else _mask_checkpoint(v, (*path, i), builtins) for i, v in enumerate(value)]
    if isinstance(value, str) and len(path) == 2 and path[0] in _UNIT_KEY_LISTS:
        return _mask_unit_key(value)
    return mask(value)


def masked_json(data: dict) -> str:
    """checkpoint の書き出し。どの経路も JSON の構造は変えない。"""
    if not _authority_record(data):
        if not current_rules():
            return json.dumps(data, ensure_ascii=False)
        from .phase_runtime import sanitize_execution_metadata
        from .test_values import BUILTINS

        from .scanners import SCANNERS

        masked = _mask_checkpoint(data, builtins=BUILTINS)
        findings = data.get("findings")
        if isinstance(findings, (list, tuple)):
            for raw, out in zip(findings, masked["findings"]):
                # 旧データの不正な形状も保持し、Agent の自由記述だけを構造的に伏せる。
                if isinstance(raw, dict) and raw.get("source") == "agent":
                    check = raw.get("check_type")
                    if not isinstance(check, str) or check not in SCANNERS:
                        out["check_type"] = _mask_tree(check, tuples=True)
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
    matches = [i for i, old in enumerate(findings) if is_unresolved(old.url) and key_of(old) == masked]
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
