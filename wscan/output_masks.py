"""console と成果物ファイルから、設定した URL の秘密を消す。

伏せる対象は「URL を設定・入力した場所」で決まる。

- userinfo はすべての URL
- proxy・login_url・LLM の接続先・許可エンドポイント・Webhook は query と fragment の値も
- 対象・巡回・除外の URL は、サーバー設定から復元したものは全引数、利用者が入れたものは
  秘密らしい名前の引数だけ

規則はスキャンの実行範囲（``scope``）の間だけ有効で、``ContextVar`` に持つので、並行する
スキャンや次のスキャンには残らない。伏せ字 ``__redacted<n>__`` は値と書き方ごとに違うので、
``unmask`` で元の文字列に戻せる（resume と前回差分が読み戻すため。ハッシュは残さない）。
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
# 再現手順で環境変数の参照にする場所の印。対象が返した ``${VULIX_SECRET_1}`` を展開させないよう、
# 自分が入れた参照は process ごとに推測できない文字列で見分ける。
_ENV_KEY = secrets.token_hex(8)
ENV_TOKEN = re.compile(rf"(__vsec{_ENV_KEY}_(\d+)__)")


@dataclass(frozen=True)
class _Session:
    rules: tuple = ()    # (正規表現, 置換関数)。apply_url_masks と同じ形
    unmask: tuple = ()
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


def _atoms(inputs: tuple) -> list:
    """``(種類, 名前, 値, 値の番号, 伏せるか)``。番号は伏せるかに依らず安定。"""
    found: dict = {}

    def add(kind, name, value, selected):
        key = (kind, name, value)
        found[key] = found.get(key, False) or selected

    for key, raw, restored in ((k, v, r) for urls, r in inputs for k, v in urls.items()):
        for url in _lines(raw):
            if url_scope.has_config_mark(url):
                continue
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
    counts: dict = {}
    atoms = []
    for kind, name, value in sorted(found):
        index = counts.get((kind, name), 0)
        counts[(kind, name)] = index + 1
        atoms.append((kind, name, value, index, found[(kind, name, value)]))
    # 長い値から当てる（短い値が長い値の一部を先に置き換えないように）。
    order = {"userinfo": 0, "part": 1, "param": 2}
    return sorted(atoms, key=lambda a: (order[a[0]], -len(a[2])))


def _build(inputs: tuple) -> tuple:
    rules, unmask, env, names = [], [], [], []
    for kind, name, value, index, selected in _atoms(inputs):
        forms = _forms(value)
        alternatives = "|".join(map(re.escape, sorted(forms, key=len, reverse=True)))
        suffix = end = ""
        if kind == "userinfo":
            prefix, suffix = r"(?<![A-Za-z0-9._+-])()", r"(@|%40)"
        elif kind == "part":
            prefix = f"({re.escape(name)})"
            end = _SHORT_END
        else:
            keys = "|".join(map(re.escape, sorted(_forms(name), key=len, reverse=True)))
            prefix = rf"(?:(?<![^?&;#])|(?<=%3F)|(?<=%26)|(?<=%23)|(?<=u0026))((?:{keys})(?:=|%3[Dd]))"
            if len(unquote_plus(value)) < url_scope._MASK_PREFIX_MIN:
                end = _SHORT_END
        markers = []
        for number, form in enumerate(forms):
            n = index * 1000 + number
            marker = f"__redacted{n or ''}__"
            markers.append(marker)
            unmask.append((
                re.compile(prefix + re.escape(marker) + suffix),
                lambda m, form=form: m[1] + form + (m[2] if m.re.groups > 1 else ""),
            ))
        if not selected:
            continue
        pattern = re.compile(f"{prefix}({alternatives}){suffix}{end}")
        rules.append((pattern, lambda m, forms=forms, markers=markers:
                      m[1] + markers[forms.index(m[2])] + (m[3] if m.re.groups > 2 else "")))
        names.append({"userinfo": "userinfo", "part": "query" if name == "?" else "fragment"}.get(kind, name))
        env.append((pattern, lambda m, number=len(names):
                    f"{m[1]}__vsec{_ENV_KEY}_{number}__" + (m[3] if m.re.groups > 2 else "")))
    return tuple(rules), tuple(unmask), tuple(env), tuple(names)


def current_rules() -> tuple:
    session = _SESSION.get()
    return session.rules if session else ()


def mask(text):
    """文字列から設定 URL の秘密を伏せる。範囲の外・対象が無ければそのまま返す。"""
    return url_scope.apply_url_masks(text, current_rules()) if isinstance(text, str) else text


def seal(text: str) -> str:
    """後で ``unmask`` するファイル用の ``mask``。元からある ``__redacted`` を先に退避し、
    対象が返した文字列が秘密へ戻らないようにする。"""
    # 規則の有無に依らず退避する（設定を変えて resume しても、化けないように）。
    return mask(text.replace("__redacted", "__redacted~"))


def unmask(text: str) -> str:
    """``seal`` 済みの文字列を元へ戻す（同じ設定の範囲内だけ。分からない伏せ字は残る）。"""
    session = _SESSION.get()
    if "__redacted" not in text:
        return text
    for pattern, replace in session.unmask if session else ():
        text = pattern.sub(replace, text)
    return text.replace("__redacted~", "__redacted")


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


def add_output_dir(path) -> None:
    """範囲を抜けるときに、このディレクトリの今回書いたファイルを伏せる。"""
    session = _SESSION.get()
    if session and path:
        session.dirs.add(Path(path))


def _sweep(session: _Session) -> None:
    """書き出し口ごとの対応に漏れがあっても、ここで消す。前回までのファイルは書き換えない。"""
    for root in list(session.dirs):
        for path in Path(root).rglob("*"):
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_mtime < session.started:
                    continue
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
    rules, unmask_rules, env, names = _build(inputs)
    session = _Session(
        rules, unmask_rules, env, names, inputs,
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
    """空白で区切れた所までを伏せて出す（分割して書かれた URL の秘密を残さない）。"""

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
