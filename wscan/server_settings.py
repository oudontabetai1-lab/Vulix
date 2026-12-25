"""画面から保存するサーバー設定の宣言と解決（純粋関数）。

強い順は「環境変数 > 設定ファイル > 画面の保存 > 内蔵」。制限にあたる項目だけは、運用者の指定より
厳しくする保存を受け付ける。設定ファイルの値が内蔵の既定値と同じ項目は「指定なし」と数える
（同梱の config/wscan.yaml は既定値を書いてあるため）。
"""
from __future__ import annotations

import ipaddress
import math
import re
from typing import Any, Mapping, NamedTuple
from urllib.parse import urlsplit

from wscan.settings_schema import SOURCES


class Setting(NamedTuple):
    kind: str     # allow_hosts / deny_hosts / origins / flag / limit / url / number / integer / regex / secret
    group: str
    label: str
    effect: str   # EFFECTS のキー
    builtin: Any
    help: str = ""
    low: float = 0   # number / integer の下限と上限
    high: float = 0


EFFECTS = {"immediate": "保存するとすぐに効きます",
           "next_start": "次の開始要求から効きます。実行中の検査はそのままです",
           "next_connection": "新しい要求と接続から効きます。接続中の画面はそのままです",
           "next_scan": "次の検査から効きます"}
_SCOPE, _INTEL, _MFA = "運用（対象と接続の制限）", "外部連携（コンポーネント情報）", "MFA メールのコード"

SETTINGS: dict[str, Setting] = {
    "allowed_target_hosts": Setting("allow_hosts", _SCOPE, "許可する対象ホスト", "next_start", [],
                                    "1 行に 1 ホスト（サブドメインを含む）。空なら制限なし。"),
    "denied_target_hosts": Setting("deny_hosts", _SCOPE, "拒否する対象ホスト", "next_start", [],
                                   "許可より優先します。"),
    "allowed_ws_origins": Setting("origins", _SCOPE, "追加で信頼する画面の Origin", "next_connection", [],
                                  "scheme://host[:port] を 1 行に 1 件。"),
    "trust_proxy": Setting("flag", _SCOPE, "リバースプロキシの X-Forwarded-For を信頼する", "next_connection", False,
                           "プロキシの後ろに置く場合だけ有効にします。"),
    "scan_timeout_minutes": Setting("limit", _SCOPE, "検査の時間制限（分）", "next_scan", 0,
                                    "0 は無制限。"),
    "assessment_memory": Setting("flag", _SCOPE, "レビュー済みの一般化情報を共有候補にする", "immediate", False),
    "component_intel.eol_base_url": Setting("url", _INTEL, "EOL 判定 API の URL", "next_scan",
                                            "https://endoflife.date"),
    "component_intel.osv_base_url": Setting("url", _INTEL, "OSV API の URL", "next_scan", "https://api.osv.dev"),
    "component_intel.nvd_enabled": Setting("flag", _INTEL, "NVD で CVE を照会する", "next_scan", False),
    "component_intel.nvd_base_url": Setting("url", _INTEL, "NVD API の URL", "next_scan",
                                            "https://services.nvd.nist.gov"),
    "component_intel.timeout": Setting("number", _INTEL, "照会のタイムアウト（秒）", "next_scan", 8.0,
                                       low=1, high=120),
    "nvd_api_key": Setting("secret", _INTEL, "NVD API キー", "next_scan", "",
                           "保存した URL の宛先にだけ送ります。空欄の保存では変わりません。"),
    "mfa_code_length": Setting("integer", _MFA, "コードの桁数", "next_scan", 6, low=4, high=12),
    "mfa_code_regex": Setting("regex", _MFA, "コードを取り出す正規表現", "next_scan", "",
                              "空なら桁数で取り出します。"),
    "mfa_email_timeout": Setting("number", _MFA, "メールを待つ上限（秒）", "next_scan", 60.0, low=1, high=600),
    "mfa_email_interval": Setting("number", _MFA, "確認の間隔（秒）", "next_scan", 5.0, low=1, high=60),
    "mfa_email_page_size": Setting("integer", _MFA, "一度に調べる件数", "next_scan", 5, low=1, high=100),
}
_LISTS = ("allow_hosts", "deny_hosts", "origins")
# 保存値を読めない間は、新しい検査を始めない項目（黙って制限を外さないため）。
RESTRICTIONS = ("allowed_target_hosts", "denied_target_hosts", "scan_timeout_minutes")
_TRUE = ("1", "true", "yes", "on")


def _env_name(key: str) -> str:
    names = SOURCES[key][1]
    return names[0] if names else ""


def _hosts(values) -> list[str]:
    return [h for h in (str(v).strip().lower().strip(".") for v in values) if h]


def _split(text: str) -> list[str]:
    return [v for v in str(text).replace(",", " ").split() if v]


def env_value(key: str, environ: Mapping) -> Any:
    """環境変数の指定。無ければ None。読み方は serve のこれまでの扱いに合わせる。"""
    name = _env_name(key)
    raw = str(environ.get(name, "") if name else "").strip()
    if not raw:
        return None
    kind, builtin = SETTINGS[key].kind, SETTINGS[key].builtin
    if kind in _LISTS:
        return _split(raw)
    if kind == "flag":
        return raw.lower() in _TRUE
    if kind in ("limit", "number", "integer"):
        try:
            number = float(raw)
            return int(number) if kind == "integer" else number
        except (ValueError, OverflowError):
            return builtin
    return raw


def file_values(cfg: Mapping, component: Mapping) -> dict:
    """設定ファイルが内蔵の既定値と違う値を指定した項目。*cfg* は _load_config の結果。"""
    memory = cfg.get("assessment_memory")
    found = {
        "allowed_target_hosts": cfg.get("allowed_target_hosts"),
        "denied_target_hosts": cfg.get("denied_target_hosts"),
        "allowed_ws_origins": cfg.get("allowed_ws_origins"),
        "trust_proxy": cfg.get("trust_proxy"),
        "scan_timeout_minutes": cfg.get("scan_timeout_minutes"),
        "assessment_memory": memory.get("share_generalized") is True if isinstance(memory, Mapping) else False,
        **{f"component_intel.{name}": component.get(name)
           for name in ("eol_base_url", "osv_base_url", "nvd_base_url", "nvd_enabled", "timeout")},
    }
    values = {}
    for key, value in found.items():
        if isinstance(value, str) and SETTINGS[key].kind == "origins":
            value = _split(value)
        if value not in (None, "", []) and value != SETTINGS[key].builtin:
            values[key] = value
    return values


def merge(kind: str, base: Any, source: str, saved: Any) -> Any:
    """運用者の値 *base* に保存値を重ねた結果。保存値が指定を緩める（使えない）なら None。"""
    if kind == "deny_hosts":
        return list(base) + [h for h in saved if h.lower() not in _hosts(base)]
    if source == "default" or (kind == "allow_hosts" and not base):
        return saved
    if kind == "allow_hosts":
        return saved if saved and not hosts_outside(saved, base) else None
    if kind == "origins":
        return saved if not origins_outside(saved, base) else None
    if kind == "flag":
        # 環境変数の false は固定。設定ファイルの true は厳しく（false に）できる。
        return None if source == "env" and saved and not base else saved
    if kind == "limit":
        return saved if not base or 0 < saved <= base else None
    return saved if saved == base else None


def hosts_outside(hosts, allowed) -> list[str]:
    """*allowed* のどれにも含まれないホスト（サブドメインは含まれる）。"""
    allow = _hosts(allowed)
    return [h for h in _hosts(hosts) if not any(h == a or h.endswith("." + a) for a in allow)]


def _origins(values) -> set[str]:
    return {str(v).strip().lower().rstrip("/") for v in values}


def origins_outside(origins, allowed) -> set[str]:
    return _origins(origins) - _origins(allowed)


def resolve(key: str, configured: Mapping, environ: Mapping, saved: Mapping) -> dict:
    """1 項目の実効値と出所。``mode`` は画面の扱い（free / tighten / readonly）。"""
    setting = SETTINGS[key]
    base = env_value(key, environ)
    source = "env"
    if base is None:
        base, source = (configured[key], "yaml") if key in configured else (setting.builtin, "default")
    value, origin = base, source
    if key in saved and setting.kind != "secret":
        merged = merge(setting.kind, base, source, saved[key])
        if merged is not None:
            value = merged
            if merged != base:
                origin = "saved"
    mode = "free"
    if source != "default":
        if setting.kind in ("allow_hosts", "deny_hosts", "origins", "limit"):
            mode = "tighten" if base else "free"
        elif setting.kind == "flag":
            mode = ("tighten" if base else "readonly") if source == "env" else "free"
        else:
            mode = "readonly"
    return {"value": value, "source": origin, "base": base, "base_source": source, "mode": mode}


def values(configured: Mapping, environ: Mapping, saved: Mapping) -> dict:
    return {key: resolve(key, configured, environ, saved)["value"]
            for key, setting in SETTINGS.items() if setting.kind != "secret"}


def _host_name(value: str) -> str | None:
    """照合に使う形のホスト名（IPv6 は角括弧なしの省略形）。ホスト名でなければ None。"""
    bare = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    if ":" not in bare:
        return value if re.fullmatch(r"[\w.\-]+", value) else None
    try:
        return None if "%" in bare else ipaddress.IPv6Address(bare).compressed
    except ValueError:
        return None


def _finite(number: float) -> bool:
    try:
        return math.isfinite(number)
    except OverflowError:  # float にできない大きさの整数
        return False


def parse(key: str, raw: Any) -> Any:
    """保存の要求の値を検査して返す。不正は ValueError（値は載せない）。secret の空は ""（変更なし）。"""
    setting = SETTINGS[key]
    kind, label = setting.kind, setting.label

    def fail(reason: str):
        raise ValueError(f"{label}: {reason}")

    if kind in _LISTS:
        if not isinstance(raw, list) or any(not isinstance(v, str) for v in raw):
            fail("文字列の一覧で指定してください。")
        items = [v.strip() for v in raw if v.strip()]
        if kind == "origins":
            from wscan.url_scope import invalid_origins

            if invalid_origins(items):
                fail("scheme://host[:port] の形で指定してください。")
            return items
        hosts = [_host_name(v) for v in items]
        if None in hosts:
            fail("ホスト名だけを指定してください（URL やポートは書きません）。")
        return hosts
    if kind == "flag":
        if not isinstance(raw, bool):
            fail("true か false で指定してください。")
        return raw
    if kind in ("limit", "number", "integer"):
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not _finite(raw):
            fail("数値で指定してください。")
        if kind == "limit":
            return raw if raw >= 0 else fail("0 以上で指定してください。")
        if (kind == "integer" and raw != int(raw)) or not setting.low <= raw <= setting.high:
            fail(f"{setting.low:g} から {setting.high:g} の{'整数' if kind == 'integer' else '数値'}で指定してください。")
        return int(raw) if kind == "integer" else raw
    if not isinstance(raw, str) or any(not c.isprintable() for c in raw):
        fail("文字列で指定してください（制御文字は使えません）。")
    text = raw.strip()
    if kind == "url":
        try:
            parts = urlsplit(text)
            parts.port
        except ValueError:
            fail("URL の形が正しくありません。")
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment or "\\" in text):
            fail("認証情報・クエリを含まない http(s) の URL を指定してください。")
        return text.rstrip("/")
    if kind == "regex":
        if len(text) > 200:
            fail("200 文字以内で指定してください。")
        try:
            re.compile(text)
        except re.error:
            fail("正規表現として解釈できません。")
    return text


def _readable(key: str, raw: Any) -> bool:
    try:
        parse(key, raw)
    except ValueError:
        return False
    return True


def load(raw: Any) -> dict:
    """保存ファイルの内容のうち、今の宣言で使える値。一覧は読める要素を残す。"""
    result: dict = {}
    for key, value in (raw.items() if isinstance(raw, Mapping) else ()):
        if key == "nvd_api_key_destination" and isinstance(value, str):
            result[key] = value
        elif key in SETTINGS:
            if SETTINGS[key].kind in _LISTS and isinstance(value, list) and value:
                value = [v for v in value if _readable(key, [v])]
                if not value:
                    continue  # 1 件も読めない一覧は指定なし（空の一覧の指定にしない）
            if _readable(key, value):
                result[key] = parse(key, value)
    return result


def unreadable(raw: Any) -> list[str]:
    """保存値に読めない部分がある項目。``server`` 自体が壊れていれば制限の全項目。"""
    if not isinstance(raw, Mapping):
        return list(RESTRICTIONS)
    return [key for key, value in raw.items() if key in SETTINGS and not _readable(key, value)]


def block_reason(raw: Any) -> str:
    """新しい検査を始められない理由（保存した制限を読めないとき）。始められるなら空。"""
    labels = [SETTINGS[key].label for key in unreadable(raw) if key in RESTRICTIONS]
    if not labels:
        return ""
    return (f"保存した制限を読めないため、検査を開始しません: {'、'.join(labels)}。"
            "設定画面の「サーバー設定」で、その項目を保存し直すか、保存値を削除してください。")


def saved_in_effect(configured: Mapping, environ: Mapping, saved: Mapping) -> list[str]:
    """画面の保存値が効いている項目の名前。"""
    used = []
    for key, setting in SETTINGS.items():
        if key not in saved:
            continue
        if setting.kind == "secret":
            sent = env_value(key, environ) is None and nvd_key(configured, environ, saved)[0]
        else:
            sent = resolve(key, configured, environ, saved)["source"] == "saved"
        if sent:
            used.append(setting.label)
    return used


def origin_of(url: str) -> tuple | None:
    try:
        parts = urlsplit(str(url or "").strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return parts.scheme, parts.hostname, port or (80 if parts.scheme == "http" else 443)


def nvd_key(configured: Mapping, environ: Mapping, saved: Mapping) -> tuple[str, str]:
    """今の NVD の宛先へ送ってよいキーと、送らない場合の理由。

    環境変数のキーは運用者の宛先（設定ファイルか内蔵）にだけ、保存したキーは保存時の宛先にだけ送る。
    """
    name = "component_intel.nvd_base_url"
    url = origin_of(resolve(name, configured, environ, saved)["value"])
    key = str(environ.get(_env_name("nvd_api_key"), "") or "")
    if key:
        if url == origin_of(configured.get(name, SETTINGS[name].builtin)):
            return key, ""
        return "", ("環境変数の NVD API キーは、設定ファイルの NVD の宛先にだけ送ります。"
                    "画面で変えた宛先へ送るには、設定ファイルの component_intel.nvd_base_url に書いてください。")
    key = str(saved.get("nvd_api_key", "") or "")
    if not key or url == origin_of(saved.get("nvd_api_key_destination", "")):
        return key, ""
    return "", "NVD の宛先が変わったため、保存したキーは送りません。画面でキーを保存し直してください。"


def engine_overrides(configured: Mapping, environ: Mapping, saved: Mapping) -> tuple[dict, list[dict]]:
    """次の検査の engine へ渡す引数（保存値が効かなければ空）と、使わないキーの知らせ。"""
    intel, mfa = {}, {}
    for key, setting in SETTINGS.items():
        if key not in saved or setting.kind == "secret":
            continue
        state = resolve(key, configured, environ, saved)
        if state["source"] != "saved":
            continue
        if key.startswith("component_intel."):
            intel[key.partition(".")[2]] = state["value"]
        elif key.startswith("mfa_"):
            mfa[_env_name(key)] = str(state["value"])
    key, reason = nvd_key(configured, environ, saved)
    if key != str(environ.get(_env_name("nvd_api_key"), "") or ""):
        intel["nvd_api_key"] = key
    enabled = resolve("component_intel.nvd_enabled", configured, environ, saved)["value"]
    notices = [{"key": "nvd_api_key", "reason": reason}] if reason and enabled else []
    kwargs = {**({"component_intel_server": intel} if intel else {}), **({"mfa_defaults": mfa} if mfa else {})}
    return kwargs, notices
