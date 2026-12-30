"""旧 /monitor の設定画面の入力欄は、すべて読み上げ用の名前を持つ。

ラベルが ``for`` で入力欄に結び付いていないと、placeholder しか読み上げられない。
画面の外から足される欄（JS で作る欄）はここでは見ない。
"""
from html.parser import HTMLParser
from pathlib import Path

DASHBOARD = Path(__file__).resolve().parents[1] / "templates" / "dashboard.html"


START = "<!-- ─── Scan Config Overlay"
END = "<!-- ─── Header"


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.label_depth = 0
        self.label_for = set()
        self.controls = []  # (id, attrs, wrapped)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "label":
            self.label_depth += 1
            if a.get("for"):
                self.label_for.add(a["for"])
        if tag in ("input", "select", "textarea"):
            self.controls.append((a.get("id"), a, self.label_depth > 0))

    def handle_endtag(self, tag):
        if tag == "label" and self.label_depth:
            self.label_depth -= 1


def test_every_legacy_setup_control_has_an_accessible_name():
    c = _Collector()
    html = DASHBOARD.read_text(encoding="utf-8")
    c.feed(html[html.index(START):html.index(END)])
    unnamed = []
    for cid, attrs, wrapped in c.controls:
        if attrs.get("type") == "hidden" or "display:none" in (attrs.get("style") or "").replace(" ", ""):
            continue
        if wrapped or attrs.get("aria-label") or attrs.get("aria-labelledby") or (cid and cid in c.label_for):
            continue
        unnamed.append(cid or attrs)
    assert len(c.controls) > 100
    assert unnamed == []
