"""送信記録 helper の接続待ちを loopback の実 WebSocket で確かめる。"""
import threading

from tests.ui_harness import UIHarness, ui_harness  # noqa: F401 fixture
from tests.test_ui_capability_browser import _record_submissions, _wait_sent


def test_submission_recorder_waits_for_a_delayed_websocket(ui_harness: UIHarness):
    """実際の接続応答を遅らせても、helper の後の送信が未接続で捨てられない。"""
    from websockets.sync.server import serve

    release = threading.Event()

    def delay_handshake(connection, request):
        assert release.wait(30), "WebSocket handshake was not released"

    def receive(connection):
        for _ in connection:
            pass

    with serve(receive, "127.0.0.1", 0, process_request=delay_handshake, open_timeout=45) as delayed:
        thread = threading.Thread(target=delayed.serve_forever, daemon=True)
        thread.start()
        page = ui_harness.new_page(width=1280, height=800)
        timer = threading.Timer(0.5, release.set)
        alerts = []
        page.on("dialog", lambda dialog: (alerts.append(dialog.message), dialog.dismiss()))
        port = delayed.socket.getsockname()[1]
        page.add_init_script(f"""window.WebSocket = class extends WebSocket {{
            constructor(url, ...options) {{ super('ws://127.0.0.1:{port}/ws', ...options); }}
        }};""")
        try:
            page.goto(f"{ui_harness.server_url}/monitor")
            page.wait_for_function("() => window.VulixCapabilityReader?.defaultReader.isReady()")
            page.evaluate("""() => {
                if (typeof openConfigOverlay === 'function') openConfigOverlay();
                else document.getElementById('scanConfigOverlay').classList.add('active');
                document.getElementById('cfgInputUrl').value = 'http://127.0.0.1:8000';
            }""")
            assert page.evaluate("() => state.ws.readyState === WebSocket.CONNECTING")
            timer.start()
            _record_submissions(page)
            page.evaluate("() => submitScanConfig()")
            assert alerts == []
            sent = _wait_sent(page, 1)
            assert sent[0]["action"] == "start_scan"
        finally:
            release.set()
            timer.cancel()
            if timer.ident is not None:
                timer.join(timeout=2)
            page.close()
            delayed.shutdown()
            thread.join(timeout=2)
