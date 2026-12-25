"""テスト共通の設定。

ソース checkout では学習データ等の state 書込先が ``config/`` になる（wscan/state_paths.py）。
テストがそこへ書くと作業ツリーが汚れるため、全テストの state dir を一時ディレクトリへ向ける。
state_paths の既定解決を検証するテストは自前で env を指定するので影響しない。
"""

import os
import socket
import webbrowser

import pytest

from wscan.open_policy import NO_AUTO_OPEN_ENV

# import 時点（テスト収集・module/session fixture 実行前）から自動起動を抑止する。
for _k, _v in NO_AUTO_OPEN_ENV.items():
    os.environ[_k] = _v


@pytest.fixture(scope="session", autouse=True)
def _guard_browser_open_for_session():
    """セッション全体（module/class fixture を含む）で既定ブラウザ起動を遮断する。"""
    mp = pytest.MonkeyPatch()
    for key, val in NO_AUTO_OPEN_ENV.items():
        mp.setenv(key, val)

    def blocked_open(target, *args, **kwargs):
        raise AssertionError(f"Test session attempted to open a browser: {target}")

    mp.setattr(webbrowser, "open", blocked_open)
    mp.setattr(webbrowser, "open_new", blocked_open)
    mp.setattr(webbrowser, "open_new_tab", blocked_open)
    try:
        yield
    finally:
        mp.undo()


@pytest.fixture(autouse=True)
def _allow_testclient_hostnames(monkeypatch):
    """TestClient / ASGITransport の仮ホスト名を接続先として許可する。

    製品の既定（IP と localhost だけ）は tests/test_serve_host_check.py が戻して検査する。
    """
    from wscan import url_scope

    monkeypatch.setattr(
        url_scope, "LOCAL_HOST_NAMES",
        frozenset({"localhost", "testserver", "test", "t", "dashboard.local"}),
    )


@pytest.fixture(autouse=True)
def _clear_registered_secret_values():
    """ScanEngine は構築時に伏字対象を登録し run() で解除する。構築だけのテストの分を残さない。"""
    from wscan import url_scope

    yield
    url_scope.clear_secret_values()


@pytest.fixture(autouse=True)
def _isolate_wscan_state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "wscan_state"))


@pytest.fixture(autouse=True)
def _prevent_browser_open_during_tests(monkeypatch, request):
    """Propagate no-open policy and fail if code bypasses the shared guard."""
    for key, val in NO_AUTO_OPEN_ENV.items():
        monkeypatch.setenv(key, val)
    attempted = []

    def blocked_open(target, *args, **kwargs):
        attempted.append(str(target))
        raise AssertionError(f"Test attempted to open a browser: {target}")

    monkeypatch.setattr(webbrowser, "open", blocked_open)
    monkeypatch.setattr(webbrowser, "open_new", blocked_open)
    monkeypatch.setattr(webbrowser, "open_new_tab", blocked_open)
    request.addfinalizer(
        lambda: pytest.fail(f"Browser open attempted during test: {attempted}") if attempted else None
    )


@pytest.fixture
def loopback_only(monkeypatch):
    """ループバック以外と実 Ollama の 11434 番への接続を拒み、試みがあればテストを失敗にする。"""
    attempts = []

    def guard(original):
        def connect(sock, address):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                host, port = address[0], address[1]
                if not (host.startswith("127.") or host == "::1") or port == 11434:
                    attempts.append((host, port))
                    raise ConnectionRefusedError(f"test guard: {host}:{port}")
            return original(sock, address)

        return connect

    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, guard(getattr(socket.socket, name)))
    yield attempts
    assert attempts == []
