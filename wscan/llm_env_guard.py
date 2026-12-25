"""依存ライブラリ自身の外部送信を止める（``wscan`` の import 時に一度だけ効く）。

browser-use は LLM とは別に、利用統計（PostHog）・版確認（PyPI）・拡張機能の取得・
価格表の取得・クラウド同期を自分で送る。LLM の送信ポリシーが及ばないため、
利用者の環境変数や ``.env`` の値に関係なく無効にする。
``wscan/__init__.py`` が読み込むので、どの ``browser_use`` の import よりも先に効く。
"""
import os

DISABLED_SELF_SENDS: dict[str, str] = {
    "ANONYMIZED_TELEMETRY": "false",
    "BROWSER_USE_CLOUD_SYNC": "false",
    "BROWSER_USE_VERSION_CHECK": "false",
    "BROWSER_USE_DISABLE_EXTENSIONS": "1",
    "BROWSER_USE_CALCULATE_COST": "false",
}

os.environ.update(DISABLED_SELF_SENDS)
