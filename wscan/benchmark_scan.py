"""実 ScanEngine を suite 単位で実行する adapter。"""
from __future__ import annotations

import asyncio
import math
import tempfile
from urllib.parse import urlparse

from wscan.benchmark_runner import ScanOutcome, ScanRunner


# scan_matrix の location は人間可読（"URL param"/"form field"）で、MatchSpec.location や
# Finding.injection_location（"url_param"/"form"）とは別語彙。exercised を case と比較できるよう
# 後者へ正規化する。未知値はそのまま通す（_location_compatible が空/不一致を扱う）。
_LOCATION_NORMALIZE = {"url param": "url_param", "form field": "form"}

# 「成功して突いた」＝実際に採点可能な行だけ exercised に入れる。error（scanner が payload 完了前に
# 例外）や skipped（未実行）は未計測なので除く。
_EXERCISED_STATUSES = frozenset({"tested", "finding"})


def _normalize_location(raw: str) -> str:
    return _LOCATION_NORMALIZE.get(str(raw or "").strip().lower(), str(raw or ""))


_KNOWN_LOCATIONS = frozenset(_LOCATION_NORMALIZE.values())


# probe が transport 層で握りつぶされた/template が実行不能だった check を示す観測ノート
# （engine.wave_errors）。status="tested" でも実際には probe が送達していない場合がある
# ため、劣化した check の行は exercised から除く。これらは check 全体を疑う
# （どの field で握りつぶしたか note に持たない）ため check 単位で degradation する。
_DEGRADATION_PREFIXES = (
    "transport_error:",
    "unexecutable_template:",
    "unexecutable_input:",
)

# field_budget_exceeded: はフィールド時間ボックス超過で注入を打ち切った injection point（_field_budget_gate）。
# gate は ('',{}) を返すため _scan_field が status="tested" を記録するが未送信 probe が残る＝
# 送達していない。新形式 note（field_budget_exceeded:<check>:<path>|<field>）は当該 IP を特定できるので
# per-IP に degradation を絞り、同 check の別 field の完全実行行を巻き込まない。IP 情報の無い旧形式
# のみ check 全体を劣化扱い（後方互換フォールバック）。
_FIELD_BUDGET_PREFIX = "field_budget_exceeded:"


def _extract_ip_from_degraded_note(note: str) -> tuple[str, str, str, str] | None:
    """If note identifies an injection point, return (check, path, field, loc), else None."""
    if not isinstance(note, str):
        return None
    for prefix in (_FIELD_BUDGET_PREFIX, *_DEGRADATION_PREFIXES):
        if note.startswith(prefix):
            remainder = note[len(prefix):]
            parts = remainder.split(":")
            if len(parts) < 2:
                return None
            check = parts[0].strip()
            for seg in parts[1:]:
                if "|" in seg:
                    path, _, rest = seg.partition("|")
                    field, sep, loc = rest.rpartition("|")
                    loc = _normalize_location(loc)
                    if not sep or loc not in _KNOWN_LOCATIONS:
                        field, loc = rest, ""
                    path = urlparse(path).path if path.startswith("http") else path
                    path = "/" + path.lstrip("/") if path and not path.startswith("/") else path
                    return (check, path.strip(), field.strip(), loc)
            return None
    return None


def _degraded_checks(wave_errors) -> frozenset:
    """wave_errors から check 全体が劣化した note の check 名集合を作る（純粋）。

    IP 情報を特定できない（unattributable）transport_error / unexecutable_template /
    unexecutable_input / field_budget_exceeded のみを check 単位で拾い、check 全体を劣化扱いとする。
    IP 情報を特定できる（attributable）note は injection point 単位で絞るためここでは拾わない。"""
    degraded = set()
    for note in (wave_errors or []):
        if not isinstance(note, str):
            continue
        if _extract_ip_from_degraded_note(note) is not None:
            continue
        for prefix in _DEGRADATION_PREFIXES:
            if note.startswith(prefix):
                check = note[len(prefix):].split(":", 1)[0].strip()
                if check:
                    degraded.add(check)
        if note.startswith(_FIELD_BUDGET_PREFIX):
            check, sep, ipinfo = note[len(_FIELD_BUDGET_PREFIX):].partition(":")
            check = check.strip()
            # IP 情報（<path>|<field>）が無い旧形式のみ、どの field か特定できないので安全側で
            # check 全体を劣化扱い。新形式は per-IP で絞るためここでは拾わない。
            if check and not (sep and "|" in ipinfo):
                degraded.add(check)
    return frozenset(degraded)


def _field_budget_degraded_ips(wave_errors) -> frozenset:
    """IP 情報付き note（field_budget または attributable transport_error /
    unexecutable_input）から (check, path, field, location) 集合を作る（純粋）。

    当該 injection point の tested 行だけを NOT_REACHED にし、同 check の
    別 field の完全実行行を巻き込まないためのキー。"""
    ips = set()
    for note in (wave_errors or []):
        ip_tuple = _extract_ip_from_degraded_note(note)
        if ip_tuple is not None:
            ips.add(ip_tuple)
    return frozenset(ips)


def _row_exercised(row, degraded_checks, field_budget_ips=frozenset()) -> bool:
    """1 行が exercised か。finding は送達の陽性証拠なので常に採る。tested は劣化なら除く。

    - finding: 実際に finding を出した＝probe が送達され check が走った陽性証拠。劣化があっても採る
      （別 field の transport error で成功検出まで消さない）。
    - tested: 空振り。probe が送達したか曖昧なので、劣化 check（transport 握りつぶし等）または
      当該 injection point が時間ボックスで打ち切られた（field_budget_ips）場合は除く。
    - error/skip 等: 未計測なので採らない。
    """
    status = row.get("status")
    if status == "finding":
        return True
    if status == "tested":
        check = str(row.get("check", ""))
        if check in degraded_checks:
            return False
        base = (
            check,
            urlparse(str(row.get("url", "") or "")).path,
            str(row.get("field_name", "")),
        )
        # carrier 単位キーと location 無し旧形式キー（全 carrier）の両方を見る。
        return (
            base + (_normalize_location(row.get("location", "")),) not in field_budget_ips
            and base + ("",) not in field_budget_ips
        )
    return False


def _exercised_from_scan_matrix(
    scan_matrix, degraded_checks=frozenset(), field_budget_ips=frozenset()
) -> frozenset:
    """scan_matrix から (check, path, field, location) の exercised 集合を作る（純粋）。

    finding/tested（成功して突いた）行を採り、error/skip は未計測なので除く。degraded_checks
    （transport 握りつぶし等が観測された check）の曖昧な tested 行と、field_budget_ips（時間ボックスで
    打ち切った injection point）の tested 行は除くが、finding 行は残す（送達の陽性証拠・/P2）。
    location は正規化する。"""
    return frozenset(
        (
            str(row.get("check", "")),
            urlparse(str(row.get("url", "") or "")).path,
            str(row.get("field_name", "")),
            _normalize_location(row.get("location", "")),
        )
        for row in (scan_matrix or [])
        if _row_exercised(row, degraded_checks, field_budget_ips)
    )


class ScanEngineScanRunner(ScanRunner):
    # 既存 evolution/mutation だけの ON/OFF 比較。探索 graph 等の新 capability は含まない。
    # 両経路とも LLM / learning / adaptive は無効で、max_payloads など他条件は同じ。
    _VARIANTS = frozenset({"default", "conventional", "vulix"})

    def __init__(self, timeout: float = 840.0, *, variant: str = "default") -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be finite and positive")
        if variant not in self._VARIANTS:
            raise ValueError(f"variant must be one of {sorted(self._VARIANTS)}: {variant}")
        self.timeout = timeout
        self.variant = variant

    def __call__(self, base_url: str, checks: list[str]) -> ScanOutcome:
        # 単体テスト/manifest 読み込み時には engine/browser を引き込まない。
        from wscan.engine import ScanEngine

        # variant=default は従来挙動（evolution/mutation は config 既定）を維持。A/B では明示する。
        if self.variant == "conventional":
            evolution, mutation = False, False
        elif self.variant == "vulix":
            evolution, mutation = True, True
        else:
            evolution, mutation = None, None

        async def scan(output_dir: str) -> ScanOutcome:
            engine = ScanEngine(
                base_url.rstrip("/") + "/", checks=list(checks), llm_provider="none",
                headless=True, output_dir=output_dir, open_report=False,
                enable_waf_detection=False, enable_ai_analysis=False,
                enable_payload_learning=False, enable_adaptive_payloads=False,
                enable_payload_evolution=evolution, enable_payload_mutation=mutation,
                enable_sitemap_crawl=False, depth=2, fast_mode=True, max_payloads=8,
                request_delay=0, use_planner=False, sarif=False, timeout=8,
                navigation_retries=0,
            )
            await asyncio.wait_for(engine.run(), timeout=self.timeout)
            # 実際に「成功して」攻撃した注入点の実行台帳（scan_matrix）から exercised を作る。
            # crawler 未到達/errored/別 carrier だけ/transport 劣化した case を NOT_REACHED にし
            # TN/FN に混ぜない。ScanEngineScanRunner は前提を用意しない匿名スキャンなので
            # fulfilled_prerequisites は空（前提付き case は score 側で UNSUPPORTED）。
            wave = getattr(engine, "wave_errors", None)
            degraded = _degraded_checks(wave)
            fb_ips = _field_budget_degraded_ips(wave)
            exercised = _exercised_from_scan_matrix(
                getattr(engine, "scan_matrix", None),
                degraded_checks=degraded,
                field_budget_ips=fb_ips,
            )
            return ScanOutcome(findings=list(engine.all_findings), exercised=exercised)

        # worker が終了するまで出力先を保持し、例外/キャンセル時も後始末する。
        with tempfile.TemporaryDirectory(prefix="wscan-benchmark-") as output_dir:
            return asyncio.run(scan(output_dir))
