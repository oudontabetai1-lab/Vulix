"""console と成果物ファイルから、設定した URL の秘密を消す。

伏せる対象は「URL を設定・入力した場所」で決まる。

- userinfo はすべての URL
- proxy・login_url・LLM の接続先・許可エンドポイント・Webhook は query と fragment の値も
- 対象・巡回・除外の URL は、サーバー設定から復元したものは全引数、利用者が入れたものは
  秘密らしい名前の引数だけ

規則はスキャンの実行範囲（``scope``）の間だけ有効で、``ContextVar`` に持つので、並行する
スキャンや次のスキャンには残らない。

resume と前回差分は ``seal`` で書いたファイルを ``loads`` で読み戻す。伏せ字 ``__redacted<n>__`` の
``n`` は書き方の番号だけで、値は伏せ字が入っている URL の接続先（origin）から選ぶ。設定が変わっても、
ある接続先の秘密が別の接続先の URL へ入ることはない。一意に決まらない伏せ字は残る。
ハッシュや値の手がかりはファイルに残さない。
"""
from __future__ import annotations

import contextlib
import html
import json
import logging
import re
import secrets
import sys
import time
import traceback
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, unquote_plus

# import 時に本物を掴む（後から ``rich.console.Console`` を差し替えられても、本物へ当てる）。
from rich.console import Console

from . import url_scope

# query・fragment の値を、入力元によらず伏せる設定キー。
_ALWAYS_KEYS = frozenset((
    "proxy", "login_url", "llm_base_url", "openai_base_url", "ollama_url",
    "allowed_llm_endpoints", "webhook_url",
))
# 値の続きがある場合は別の値（``page=1`` と ``page=12``）なので置換しない。
_SHORT_END = url_scope._MASK_END
# 値を戻してよい入力元。proxy・LLM・Webhook・許可エンドポイントの値は、読み戻しでは使わない。
_RESTORABLE_KEYS = frozenset(("target_urls", "access_urls", "exclude_urls", "login_url"))
# 値を決められなかった伏せ字の memory 上の印（書き出すと元の伏せ字に戻る）。
_KEEP = str(10 ** 11 + secrets.randbelow(9 * 10 ** 11))
_RE_KEPT = re.compile(rf"__redacted{_KEEP}(\d*)__")
KEPT_RULE = (_RE_KEPT, lambda m: f"__redacted{m[1]}__")
_RE_SEALED = re.compile(r"__redacted(\d*)__")
_SEPARATORS = r"[\s\"'<>\\]"
_RE_URL_START = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)(://|%3[Aa]%2[Ff]%2[Ff])")
# 接続先を書ける ``scheme://`` と ``//``。path の途中の ``//``（直前が path の文字）は含めない。
_RE_AUTHORITY = re.compile(r"(?<![\w.~\]/-])(?:([A-Za-z][A-Za-z0-9+.-]*):)?(/{2,})([^/?#\s\"'<>]*)")
# 文字列そのものが絶対 URL。dict の接続先より優先してよいのはこの形だけ。
_RE_URL_LEAD = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_C0_SPACE = "".join(map(chr, range(33)))  # URL 解析が先頭から読み飛ばす文字
_RE_NAME_BEFORE = re.compile(r"([^?&;#=\s\"'<>]*)(?:=|%3[Dd])\Z")
# dict の中で URL の無い文字列は、同じ dict のこれらの URL の接続先を引き継ぐ。
_CONTEXT_KEYS = ("action", "page_url", "request_url", "target", "target_url", "url")
# ``--output`` が既存のディレクトリ（カレント等）のときに、掃き出しで書き換えてよい出力の名前。
_ARTIFACT = re.compile(
    r"(?:agent_\w+|advisor_reviews|ai_\w+|batch_summary|checkpoint|evidence(?:_manifest)?"
    r"|http_requests|llm_calls|passive_alerts|payloads|preflight|probe_attempts(?:_manifest)?"
    r"|remediation_\w+|report(?:_\w+)?|reproduc\w+|scan_config|scope_blocks|verification_results)"
    r"\.(?:json|jsonl|md|html|sarif|sh)|scanner-actions")
# 再現手順で環境変数の参照にする場所の印。対象が返した ``${VULIX_SECRET_1}`` を展開させないよう、
# 自分が入れた参照は process ごとに推測できない文字列で見分ける。
_ENV_KEY = secrets.token_hex(8)
ENV_TOKEN = re.compile(rf"(__vsec{_ENV_KEY}_(\d+)__)")


@dataclass
class _Session:
    rules: tuple = ()    # (正規表現, 置換関数)。apply_url_masks と同じ形
    known: tuple = ()    # 読み戻し用の (種類, 名前の書き方, 値の書き方, 設定された場所)
    env: tuple = ()      # 再現手順用の (正規表現, 置換関数)
    names: tuple = ()    # 環境変数の番号 → 何の値か
    inputs: tuple = ()   # (urls, restored)。入れ子では合わせて番号を振り直す
    dirs: set = None     # 範囲を抜けるときに掃く出力ディレクトリ（入れ子で共有）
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


def _forms(text: str) -> list:
    """出力に現れ得る書き方。先頭は設定どおりの文字列（伏せ字の番号が書き方に対応する）。"""
    decoded = {text, unquote(text), unquote_plus(text)}
    forms = set(url_scope._encoded_forms(text))
    forms |= {html.escape(d) for d in decoded}
    forms |= {json.dumps(d, ensure_ascii=False)[1:-1] for d in decoded}
    return [text, *sorted(forms - {text, ""})]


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


def _place(scheme: str, rest: str) -> tuple:
    """``scheme://`` より後ろの ``(origin, path, query の引数)``。"""
    authority, path, tail = url_scope._RE_CONFIG_URL.match(rest).groups()[1:]
    scheme = scheme.lower()
    host = authority.rpartition("@")[2].lower()  # ``%40`` は区切りではない
    port = {"http": ":80", "https": ":443", "ws": ":80", "wss": ":443"}.get(scheme, "")
    params = frozenset(url_scope._url_params(tail.partition("#")[0]))
    return f"{scheme}://{host.removesuffix(port)}", path or "/", params


def _config_place(url: str) -> tuple:
    """設定 URL の ``(origin, path, 秘密らしくない引数)``。"""
    userinfo = max(_userinfos(url, False), key=len, default="")
    if userinfo:
        url = url.replace(f"{userinfo}@", "", 1)
    start = re.match(r"(?:([A-Za-z][A-Za-z0-9+.-]*):)?//", url)
    origin, path, params = (_place(start[1] or "http", url[start.end():]) if start
                            else _place("http", url))
    return origin, path, frozenset(
        p for p in params if not url_scope.is_sensitive_query_key(unquote_plus(p[0])))


def _atoms(inputs: tuple) -> list:
    """``(種類, 名前, 値, 伏せるか, 値を戻してよい場所)``。"""
    found: dict = {}

    def add(kind, name, value, selected):
        entry = found.setdefault((kind, name, value), [False, set()])
        entry[0] = entry[0] or selected
        if place:
            entry[1].add(place)

    for key, raw, restored in ((k, v, r) for urls, r in inputs for k, v in urls.items()):
        for url in _lines(raw):
            if url_scope.has_config_mark(url):
                continue
            place = _config_place(url) if key in _RESTORABLE_KEYS else None
            for userinfo in _userinfos(url, key in _ALWAYS_KEYS):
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
    return sorted(((*key, selected, tuple(places)) for key, (selected, places) in sorted(found.items())),
                  key=lambda a: (order[a[0]], -len(a[2])))


class _Near:
    """``pattern.sub`` と同じ結果を、値がある場所の周りだけ試して得る。

    先頭が後読みの正規表現は全位置を試すので、検査単位ごとに checkpoint の全文へ当てると、
    検査が遅くなって欄ごとの時間予算を超え、残りの検査が打ち切られる。
    """

    def __init__(self, compiled, needles: list, lead: int):
        self.compiled, self.pattern = compiled, compiled.pattern
        self.needles, self.lead = needles, lead  # lead: 値より前で一致が始まる最大の文字数

    def sub(self, replace, text: str) -> str:
        starts: set = set()
        for needle in self.needles:
            at = text.find(needle)
            while at >= 0:
                starts.update(range(max(0, at - self.lead), at + 1))
                at = text.find(needle, at + 1)
        out, done = [], 0
        for start in sorted(starts):
            match = self.compiled.match(text, start) if start >= done else None
            if match:
                out += (text[done:start], replace(match))
                done = match.end()
        return "".join((*out, text[done:])) if out else text


def _build(inputs: tuple) -> tuple:
    rules, known, env, names = [], [], [], []
    for kind, name, value, selected, places in _atoms(inputs):
        forms = _forms(value)
        # 伏せない値も、前回のスキャンが伏せて保存していれば戻す。
        if places:
            known.append((kind, frozenset(_forms(name)), forms, places))
        if not selected:
            continue
        alternatives = "|".join(map(re.escape, sorted(forms, key=len, reverse=True)))
        suffix = end = ""
        lead = 0
        if kind == "userinfo":
            prefix, suffix = r"(?<![A-Za-z0-9._+-])()", r"(@|%40)"
        elif kind == "part":
            prefix = f"({re.escape(name)})"
            end = _SHORT_END
            lead = len(name)
        else:
            keys = "|".join(map(re.escape, sorted(_forms(name), key=len, reverse=True)))
            lead = max(map(len, _forms(name))) + len("%3D")
            prefix = rf"(?:(?<![^?&;#])|(?<=%3F)|(?<=%26)|(?<=%23)|(?<=u0026))((?:{keys})(?:=|%3[Dd]))"
            if len(unquote_plus(value)) < url_scope._MASK_PREFIX_MIN:
                end = _SHORT_END
        markers = [f"__redacted{number or ''}__" for number in range(len(forms))]
        pattern = re.compile(f"{prefix}({alternatives}){suffix}{end}")
        # 短い値はどこにでも現れて候補が増えるので、そのまま当てる。
        if min(map(len, forms)) >= 4:
            pattern = _Near(pattern, forms, lead)
        rules.append((pattern, lambda m, forms=forms, markers=markers:
                      m[1] + markers[forms.index(m[2])] + (m[3] if m.re.groups > 2 else "")))
        names.append({"userinfo": "userinfo", "part": "query" if name == "?" else "fragment"}.get(kind, name))
        env.append((pattern, lambda m, number=len(names):
                    f"{m[1]}__vsec{_ENV_KEY}_{number}__" + (m[3] if m.re.groups > 2 else "")))
    return tuple(rules), tuple(known), tuple(env), tuple(names)


def _url_places(text: str):
    """文字列中の URL の ``(開始位置, origin, path, 引数)``。エンコードされた URL も含む。"""
    for start in _RE_URL_START.finditer(text):
        rest = text[start.end():]
        if start[2] != "://":
            rest = unquote(rest)
        yield (start.start(), *_place(start[1], re.split(_SEPARATORS, rest, maxsplit=1)[0]))


def _destinations(text: str):
    """*text* に書かれた接続先の origin。読み方が一意でない書き方があれば ``None``。

    書かれたまま、percent・HTML のエスケープを途中まで／全部解いた形、それぞれ URL 解析が読み飛ばす
    tab・改行を除いた形を調べる。``\\``、scheme の無い ``//host``、3 本以上の ``/`` は扱わない。
    """
    unescaped = html.unescape(text)
    forms = {text, unescaped, unquote(text), unquote(unescaped), html.unescape(unquote(text))}
    if any("\\" in form for form in forms):
        return None
    found: set = set()
    for form in forms | {re.sub(r"[\t\r\n]", "", form) for form in forms}:
        for match in _RE_AUTHORITY.finditer(form):
            scheme, slashes, authority = match.groups()
            if not scheme or len(slashes) != 2 or not authority:
                return None
            found.add(_place(scheme, authority)[0])
            # URL 解析は空白や引用符で authority を切らないので、後ろの ``@`` の先も数える。
            wide = re.match(r"[^/?#]*", form[match.start(3):])[0]
            if "@" in wide:
                found.add(_place(scheme, wide)[0])
    return found


def _value_for(text: str, mark, inherited: frozenset, known: tuple):
    """伏せ字 1 つの元の値。接続先と位置から一意に決まらなければ ``None``。"""
    head = text[max(0, mark.start() - 200):mark.start()]
    named = _RE_NAME_BEFORE.search(head)
    if text.startswith(("@", "%40"), mark.end()):
        kind, name = "userinfo", ""
    elif named:
        kind, name = "param", re.split(r"%3F|%26|%23|u0026", named[1], flags=re.IGNORECASE)[-1]
    else:
        kind, name = "part", head[-1:]
    destinations = _destinations(text)
    if destinations is None:
        return None
    before = re.split(_SEPARATORS, text[:mark.start()])[-1]
    word = before + mark[0] + re.split(_SEPARATORS, text[mark.end():], maxsplit=1)[0]
    urls = [url for url in _url_places(word) if url[0] < len(before)]
    # 文字列そのものの URL に入っている伏せ字だけ、その URL で決める。引数に書かれた URL や文中の
    # URL は dict の接続先と合わせ、違う接続先が混ざるときは残す。
    outer = before == text[:mark.start()].lstrip() and _RE_URL_LEAD.match(before)
    origins = destinations if outer else destinations | inherited
    if not (outer or inherited) or len(origins) != 1:
        return None
    (origin,) = origins
    candidates = [(forms, [p for p in places if p[0] == origin])
                  for k, names, forms, places in known if k == kind and name in names]
    candidates = [c for c in candidates if c[1]]
    if urls:
        _start, _origin, path, params = urls[0]
        # 同じ接続先に値が複数あれば、path、次に秘密でない引数が合うものに絞る。
        for fits in (lambda p: p[1] == path, lambda p: p[2] and p[2] <= params):
            if len(candidates) > 1:
                candidates = [c for c in candidates if any(map(fits, c[1]))] or candidates
    number = int(mark[1] or 0)
    values = {forms[number] for forms, _places in candidates if number < len(forms)}
    return values.pop() if len(values) == 1 else None


def _restore(node, inherited: frozenset, known: tuple):
    if isinstance(node, dict):
        own, relative = set(), []
        for key in _CONTEXT_KEYS:
            value = node.get(key)
            if not isinstance(value, str):
                continue
            places = _destinations(value)
            lead = value.lstrip(_C0_SPACE)
            normal = re.sub(r"[\t\r\n]", "", unquote(html.unescape(lead))).lstrip(_C0_SPACE)
            if places is not None and _RE_URL_LEAD.match(lead):
                own |= places
            elif places is None or re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", normal):
                own.add("//")  # 読めない接続先。どの設定とも一致しないので、引き継がずに残す。
            else:
                relative.append(places)  # 相対 URL は接続先を変えない。中に書かれた分だけ足す。
        base = frozenset(own or inherited)
        inherited = base.union(*relative) if base else base  # 基準が無ければ接続先は決めない
        return {_restore(k, inherited, known): _restore(v, inherited, known) for k, v in node.items()}
    if isinstance(node, list):
        return [_restore(v, inherited, known) for v in node]
    if not isinstance(node, str) or "__redacted" not in node:
        return node

    def replace(mark):
        value = _value_for(node, mark, inherited, known)
        return f"__redacted{_KEEP}{mark[1]}__" if value is None else value

    return _RE_SEALED.sub(replace, node).replace("__redacted~", "__redacted")


def current_rules() -> tuple:
    session = _SESSION.get()
    return session.rules if session else ()


def mask(text):
    """文字列から設定 URL の秘密を伏せる。範囲の外・対象が無ければそのまま返す。"""
    if not isinstance(text, str):
        return text
    return url_scope.apply_url_masks(text, (KEPT_RULE, *current_rules()))


def seal(text: str) -> str:
    """後で ``loads`` するファイル用の ``mask``。元からある ``__redacted`` を先に退避し、
    対象が返した文字列が秘密へ戻らないようにする。"""
    # 規則の有無に依らず退避する（設定を変えて resume しても、化けないように）。
    escaped = text.replace("__redacted", "__redacted~")
    return mask(escaped.replace(f"__redacted~{_KEEP}", f"__redacted{_KEEP}"))


def loads(text: str):
    """``seal`` 済みの JSON を読み、伏せ字を元の値へ戻す。

    値は、それを設定した接続先（origin）の URL にだけ戻す。接続先や値が一意に決まらない伏せ字は
    残る（``url_scope.has_config_mark`` が真になるので、その URL へは要求を送らない）。
    """
    data = json.loads(text)
    if "__redacted" not in text:
        return data
    session = _SESSION.get()
    return _restore(data, frozenset(), session.known if session else ())


def is_unresolved(value) -> bool:
    """``loads`` が値を決められなかった伏せ字を含むか（このまま要求を送ってはいけない）。"""
    return _KEEP in str(value)


def placeholders(text: str) -> str:
    """再現手順用。秘密の場所を ``ENV_TOKEN`` の印にする（``env_refs`` で参照にする）。"""
    session = _SESSION.get()
    return url_scope.apply_url_masks(text, session.env) if session else text


def env_refs(text: str) -> str:
    """自分が入れた印だけを、利用者が値を入れる ``${VULIX_SECRET_<n>}`` にする。"""
    return ENV_TOKEN.sub(lambda m: f"${{VULIX_SECRET_{m[2]}}}", _RE_KEPT.sub(r"__redacted\1__", text))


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
        session.inputs += ((urls, frozenset()),)
        session.rules, session.known, session.env, session.names = _build(session.inputs)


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
                masked = mask(text)
                if masked != text:
                    path.write_bytes(masked.encode("utf-8"))
            except UnicodeDecodeError:
                continue  # 画像などのバイナリ
            except OSError as exc:
                print(f"[wscan] 伏せ字にできなかったファイルがあります: {path.name} ({type(exc).__name__})",
                      file=sys.stderr)


@contextlib.contextmanager
def scope(urls: dict, *, restored=frozenset()):
    """``{設定キー: URL（文字列か list）}`` の秘密を、この範囲の console と成果物から伏せる。

    入れ子にすると外側の規則も効く。例外で抜けても解除する。
    """
    parent = _SESSION.get()
    inputs = (parent.inputs if parent else ()) + ((urls, frozenset(restored)),)
    rules, known, env, names = _build(inputs)
    session = _Session(
        rules, known, env, names, inputs,
        parent.dirs if parent else set(),
        # mtime の分解能ぶんの余裕を引く。
        parent.started if parent else time.time() - 1,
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
            # 内側で登録した URL は、外側の範囲（1 コマンド・1 スキャン）が終わるまで効かせる。
            _SESSION.set(current)


# ── console ──────────────────────────────────────────────────────────────────
# Rich は折り返す前（render_str）で、print と直接の書き込みは stream で、logging は record で伏せる。

_patched = False
_depth = 0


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
    _patch_once()
    if not _depth:
        sys.stdout, sys.stderr = _MaskedStream(sys.stdout), _MaskedStream(sys.stderr)
    _depth += 1


def _unhook_console() -> None:
    global _depth
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, _MaskedStream):
            stream.release()
    _depth -= 1
    if not _depth:
        if isinstance(sys.stdout, _MaskedStream):
            sys.stdout = sys.stdout._stream
        if isinstance(sys.stderr, _MaskedStream):
            sys.stderr = sys.stderr._stream
