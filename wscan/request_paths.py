"""HTTP / WebSocket の要求で指定できるファイルパスの判定。

要求から来るパスは、書き込みを出力ディレクトリの中、読み込みを出力ディレクトリ
（アップロード先を含む）の中に限る。運用者が YAML / 環境変数で指定した値が、そのまま
返ってきた場合は運用者の指定として扱う。CLI の引数はここを通らない。

判定はシンボリックリンクと ``..`` を解決した実体で行い、呼び出し側は戻り値
（解決済みパス）をそのまま使う。入力の文字列を開き直さないこと。
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

# 項目名 → 使われ方。read=読み込み / json=JSON の読み書き / dir=出力先ディレクトリ。
# 要求から来るパス項目を増やしたら必ずここへ足す（tests/test_serve_request_paths.py が検査する）。
REQUEST_PATH_FIELDS: dict[str, str] = {
    "output_dir": "dir",
    "output_path": "json",
    "learning_file": "json",
    "payloads_file": "read",
    "manual_crawl_file": "read",
    "proxy_export_file": "read",
    "proxy_export": "read",
    "har_path": "read",
    "api_spec_path": "read",
    "storage_state": "read",
    "tls_client_cert": "read",
    "tls_client_key": "read",
    "tls_client_pfx": "read",
    "tls_ca_cert": "read",
    "mfa_totp_qr": "read",
    "totp_qr": "read",
    "api_spec": "read",
    "accounts_file": "read",
}

# 出力ディレクトリ直下のうち、サーバー自身が管理し、要求では読み書きできないもの。
_SERVER_ENTRIES = (
    "wscan_settings.json",
    "wscan_settings.json.tmp",
    "wscan_settings.json.corrupt",
    "wscan_settings.json.lock",
    "management_audit.jsonl",
    "context_chat",
    ".phase_lineages",
)
# 書き込みはアップロード API だけ。
_UPLOADS = "uploads"
# スキャン成果物と保存済み設定。要求のファイル書き込みで置き換えさせない。
_ARTIFACT_NAMES = {"scan_config.json", "evidence.json", "checkpoint.json", "run_metadata.json"}


class RequestPathError(ValueError):
    """要求のパス指定を拒否した。文面にはサーバー側のパスも入力値も含めない。"""

    def __init__(self, field: str):
        self.field = field
        where = (
            "出力ディレクトリ（output/）内"
            if REQUEST_PATH_FIELDS.get(field) != "read"
            else "出力ディレクトリ（output/）内かアップロードしたファイル"
        )
        super().__init__(
            f"{field}: 画面や API から指定できるのは{where}だけです。"
            "アップロードを使うか、CLI か設定ファイルで指定してください。"
        )


def _fold(name: str) -> str:
    """大文字小文字を区別しないファイルシステムや、末尾の ``.``/空白を落とす OS に合わせる。"""
    return name.rstrip(". ").casefold()


def is_recording_lock_name(name: str) -> bool:
    """大小文字・末尾のドットと空白を同じ規則で拒否する。"""
    return _fold(name) == ".phase-recording.lock"


def resolve_request_path(field: str, value, *, base: Path, operator: Mapping = {}) -> str:
    """*value* を検査し、使ってよいパスを返す。空は ""。拒否は :class:`RequestPathError`。

    *base* は出力ディレクトリ。*operator* は「項目名 → 運用者が指定した値の並び」。
    戻り値はリンク解決済みで、作業ディレクトリからの相対表記（応答に絶対パスを出さない）。
    """
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        raise RequestPathError(field)
    text = value.strip()
    if not text:
        return ""
    if text in {str(v).strip() for v in operator.get(field, ()) if v}:
        return text
    # 後段で ~ や環境変数を展開する読み込み処理があるため、展開される書き方は受け付けない。
    if any(ord(c) < 32 for c in text) or text.startswith("~") or "$" in text or "%" in text:
        raise RequestPathError(field)

    kind = REQUEST_PATH_FIELDS[field]
    try:
        root = os.path.realpath(base)
        rel = os.path.relpath(os.path.realpath(text), root)
        parts = Path(rel).parts
        if not parts or parts[0] == ".." or os.path.isabs(rel):
            raise RequestPathError(field)
        # 解決しきれないリンク（循環など）が残る場合も拒否する。
        walk = root
        for part in parts:
            walk = os.path.join(walk, part)
            if os.path.islink(walk):
                raise RequestPathError(field)

        blocked = _SERVER_ENTRIES + ((_UPLOADS,) if kind != "read" else ())
        first = os.path.join(root, parts[0])
        for name in blocked:
            entry = os.path.join(root, name)
            # 名前の比較に加え、実体が同じ別名（短縮名など）も拒否する。
            if _fold(parts[0]) == name or (
                os.path.exists(entry) and os.path.exists(first) and os.path.samefile(entry, first)
            ):
                raise RequestPathError(field)

        if any(is_recording_lock_name(part) for part in parts):
            raise RequestPathError(field)
        full = os.path.join(root, rel)
        if kind == "json" and (
            not _fold(parts[-1]).endswith(".json")
            or _fold(parts[-1]) in _ARTIFACT_NAMES
            or os.path.isdir(full)
        ):
            raise RequestPathError(field)
        if kind == "dir" and os.path.exists(full) and not os.path.isdir(full):
            raise RequestPathError(field)

        safe = os.path.join(base, rel)
        try:
            return os.path.relpath(safe)
        except ValueError:  # Windows で別ドライブ
            return safe
    except RequestPathError:
        raise
    except (OSError, ValueError) as exc:  # NUL、長すぎる名前など
        raise RequestPathError(field) from exc


def resolve_request_paths(config: Mapping, *, base: Path, operator: Mapping = {}) -> dict[str, str]:
    """*config* にあるパス項目をすべて検査し、差し替える値だけを返す。"""
    return {
        field: resolve_request_path(field, config[field], base=base, operator=operator)
        for field in REQUEST_PATH_FIELDS
        if field in config
    }
