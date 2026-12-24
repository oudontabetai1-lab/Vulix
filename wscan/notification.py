"""
Notification Manager
====================
重大な脆弱性検出時に Slack / 汎用 Webhook へ通知を送信する。

対応エンドポイント:
  - Slack Incoming Webhook (Block Kit 形式)
  - 汎用 JSON Webhook (POST application/json)

使い方:
    from wscan.notification import NotificationManager
    nm = NotificationManager(
        webhook_url="https://hooks.slack.com/...",
        min_severity="high",
    )
    await nm.notify_finding(finding, "https://target.example.com")
    await nm.notify_scan_complete(summary_dict, "https://target.example.com")
"""
from __future__ import annotations

from . import output_masks, url_scope
import asyncio
import re
import time
from typing import TYPE_CHECKING

from wscan.url_scope import redact_kv_values, redact_secret_values, redact_url

if TYPE_CHECKING:
    from wscan.scanners.base import Finding

# 重大度の順序 (低い値 = より高い重大度)
_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high":     1,
    "medium":   2,
    "low":      3,
    "info":     4,
}

_SEVERITY_COLOR: dict[str, str] = {
    "critical": "#742a2a",
    "high":     "#e53e3e",
    "medium":   "#dd6b20",
    "low":      "#d69e2e",
    "info":     "#4299e1",
}

_SEVERITY_EMOJI: dict[str, str] = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
    "info":     "🔵",
}


# userinfo は引用符・空白・改行が混じっても "@" まで落とす。2 つ目は password に / ? # がある形
# （"host:8080/..." の port は除く）。
_RE_USERINFO = re.compile(r"://(?:[^/?#]*|[^/?#\s:]*:(?!\d+[/?#])[\s\S]*)@")


def _safe_url(url: str) -> str:
    """通知先へ出す URL の userinfo と秘密系 query/fragment を伏せる（host と path は残す）。"""
    return redact_url(url, drop_userinfo=True)


def _safe_text(text: str) -> str:
    """自由文（証拠・ペイロード・理由など）の登録済み資格情報と、文中の URL の秘密を伏せる。

    URL の終わりは推測しない（引用符や改行で切ると残りが漏れる）。最初の "://" 以降をまとめて扱い、
    秘密系 key の値は次の "&" か文末まで伏せる（多めに伏せる側に倒す）。
    """
    text = redact_secret_values(text or "")
    start = text.find("://")
    if start < 0:
        return text
    head, tail = text[:start], _RE_USERINFO.sub("://", text[start:])
    query = re.search(r"[?#]", tail)
    if query:
        rest = tail[query.end():]
        flat = rest.replace("\r", " ").replace("\n", " ")  # 値が改行をまたいでも伏せる
        masked = redact_kv_values(flat)
        if masked != flat:
            tail = tail[:query.end()] + masked
    return head + tail


class NotificationManager:
    """
    脆弱性検出通知を Slack / 汎用 Webhook に送信する。

    Parameters
    ----------
    webhook_url   : 通知先 URL (Slack または汎用 POST エンドポイント)
    min_severity  : この重大度以上の検出のみ通知 (デフォルト: "high")
    notify_complete: スキャン終了時にサマリーを送信するか
    """

    def __init__(
        self,
        webhook_url: str = "",
        min_severity: str = "high",
        notify_complete: bool = True,
    ):
        self.webhook_url = webhook_url.strip()
        self.min_severity = min_severity
        self.notify_complete = notify_complete
        self._min_rank = _SEVERITY_RANK.get(min_severity, 1)
        self._notified: set[tuple] = set()  # dedup: (url, field_name, check_type)

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url)

    # ──────────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────────

    async def notify_finding(self, finding: "Finding", target_url: str = "") -> None:
        """確証済みかつ重大度閾値以上の Finding を通知する。"""
        if not self.enabled:
            return
        if not finding.verified:
            return
        rank = _SEVERITY_RANK.get(finding.severity, 99)
        if rank > self._min_rank:
            return

        key = (finding.url, finding.field_name, finding.check_type)
        if key in self._notified:
            return
        self._notified.add(key)

        payload = self._build_finding_payload(finding, target_url)
        await self._send(payload)

    async def notify_scan_complete(
        self,
        summary: dict,
        target_url: str = "",
        report_path: str = "",
        sarif_path: str = "",
        status: str = "done",
        status_reason: str = "",
    ) -> None:
        """終端状態サマリーを送信する。"""
        if not self.enabled or not self.notify_complete:
            return
        payload = self._build_complete_payload(
            summary, target_url, report_path, sarif_path,
            status=status, status_reason=status_reason,
        )
        await self._send(payload)

    # ──────────────────────────────────────────────────────────────────────────
    # Payload builders
    # ──────────────────────────────────────────────────────────────────────────

    @staticmethod
    def _build_finding_payload(finding: "Finding", target_url: str) -> dict:
        """Slack Block Kit + 汎用 JSON ペイロードを生成する。"""
        target_url = _safe_url(target_url)
        url = _safe_url(finding.url)  # 短縮より先に伏せる
        severity = finding.severity
        emoji = _SEVERITY_EMOJI.get(severity, "⚠️")
        color = _SEVERITY_COLOR.get(severity, "#718096")
        check = finding.check_type.upper()
        short_url = output_masks.clip(url, 80) + ("..." if len(url) > 80 else "")
        evidence = output_masks.clip(_safe_text(finding.evidence), 200)
        payload_str = output_masks.clip(_safe_text(finding.payload), 120)
        cvss = getattr(finding, "cvss_score", 0.0)
        field_name = _safe_text(finding.field_name)

        text = f"{emoji} *{severity.upper()} — {check}* on `{short_url}`"
        details = []
        if field_name:
            details.append(f"*フィールド*: `{field_name}`")
        if evidence:
            details.append(f"*証拠*: {evidence}")
        if payload_str:
            details.append(f"*ペイロード*: `{payload_str}`")
        if cvss:
            details.append(f"*CVSS*: {cvss:.1f}")
        if target_url:
            details.append(f"*対象*: {target_url}")

        return {
            # Slack Block Kit
            "text": text,
            "attachments": [
                {
                    "color": color,
                    "title": f"{emoji} {severity.upper()}: {check}",
                    "title_link": url,
                    "text": "\n".join(details),
                    "footer": "AutoXSScheckTool",
                    "ts": int(time.time()),
                }
            ],
            # 汎用フィールド (Slack 以外のエンドポイント向け)
            "severity":   severity,
            "check_type": finding.check_type,
            "url":        url,
            "field_name": field_name,
            "evidence":   evidence,
            "payload":    payload_str,
            "cvss_score": cvss,
            "target":     target_url,
        }

    @staticmethod
    def _build_complete_payload(
        summary: dict,
        target_url: str,
        report_path: str,
        sarif_path: str,
        status: str = "done",
        status_reason: str = "",
    ) -> dict:
        """終端状態サマリーペイロードを生成する。"""
        target_url = _safe_url(target_url)
        report_path = _safe_url(report_path)
        sarif_path = _safe_url(sarif_path)
        status_reason = _safe_text(status_reason)
        total = summary.get("total", 0)
        critical = summary.get("critical", 0)
        high = summary.get("high", 0)
        medium = summary.get("medium", 0)
        low = summary.get("low", 0)
        hypothesis = summary.get("hypothesis", 0)

        status = str(status or "done").lower()
        from wscan.terminal_outcome import terminal_outcome
        outcome = terminal_outcome(status, status_reason)
        label = outcome["label_ja"]
        event = "scan_complete" if outcome["is_success"] else f"scan_{outcome['status']}"
        status_color = outcome["color"]
        if outcome["status"] == "done":
            status_emoji = (
                "🔴" if critical > 0 else "🟠" if high > 0 else "🟡" if medium > 0
                else "🔵" if hypothesis > 0 else "🟢"
            )
        else:
            status_emoji = {
                "incomplete": "⚠️", "aborted": "⏹️", "failed": "❌"
            }.get(outcome["status"], "⚠️")
        text = f"{status_emoji} *{label}*: {target_url}"
        low_emoji = "🟢" if status in {"done", "completed"} else "⚪"
        details = [
            f"🔴 Critical: {critical}　🟠 High: {high}　🟡 Medium: {medium}　{low_emoji} Low: {low}",
            f"確証: {total} 件　🔵 未確証(hypothesis): {hypothesis} 件",
        ]
        if report_path:
            details.append(f"レポート: `{report_path}`")
        if sarif_path:
            details.append(f"SARIF: `{sarif_path}`")
        status_reason = outcome["reason"]
        if status_reason:
            details.append(f"理由: {status_reason}")

        color = status_color if not outcome["is_success"] else (
            "#742a2a" if critical > 0 else
            "#e53e3e" if high > 0 else
            "#dd6b20" if medium > 0 else
            "#d69e2e" if low > 0 else
            "#4299e1" if hypothesis > 0 else status_color
        )

        return {
            "text": text,
            "attachments": [
                {
                    "color": color,
                    "title": f"{label} — {target_url}",
                    "text": "\n".join(details),
                    "footer": "AutoXSScheckTool",
                    "ts": int(time.time()),
                }
            ],
            "event":    event,
            "status":   status,
            "status_reason": status_reason,
            "terminal_outcome": outcome,
            "target":   target_url,
            "summary":  summary,
        }

    # ──────────────────────────────────────────────────────────────────────────
    # HTTP transport
    # ──────────────────────────────────────────────────────────────────────────

    async def _send(self, payload: dict) -> None:
        """webhook_url に JSON を POST する。エラーは握り潰してログ出力。"""
        try:
            import httpx
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    self.webhook_url,
                    # サーバー設定の URL の秘密は、どの項目にも出さない。
                    json=url_scope.apply_url_masks(payload, output_masks.current_rules()),
                    headers={"Content-Type": "application/json"},
                )
                if resp.status_code not in (200, 201, 202, 204):
                    _log(f"Webhook POST failed: HTTP {resp.status_code}")
        except Exception as exc:
            # 例外文には URL（秘密値）が含まれ得るので型名だけを出す。
            _log(f"Webhook 送信エラー: {type(exc).__name__}")


def _log(msg: str) -> None:
    try:
        from rich.console import Console
        Console().print(f"  [yellow][Notification] {msg}[/yellow]")
    except Exception:
        print(f"[Notification] {msg}")
