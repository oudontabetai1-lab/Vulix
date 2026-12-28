"""
Information Disclosure / Sensitive File Exposure Scanner (V-3)
Checks for:
  1. Accessible sensitive files/directories (.env, .git, phpinfo, backup files, etc.)
  2. Technology stack leakage in HTTP response headers (Server, X-Powered-By, etc.)
  3. Verbose error page patterns that reveal framework/DB details
"""
from .. import output_masks
import re
import httpx
from urllib.parse import urljoin, urlparse
from typing import TYPE_CHECKING

from wscan.scanner_contract import (
    CapabilityState, Carrier, CarrierCapability, CostClass, ExecutionKind,
    PayloadShape, Prerequisite, ScannerContract, StateChangeClass, TransportKind,
    ValueKind,
)

from .base import BaseScanner, Finding, PageDocumentUnavailable

if TYPE_CHECKING:
    from wscan.engine import ScanEngine

# Paths that should never be publicly accessible
_SENSITIVE_PATHS = [
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.development",
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    "/.DS_Store",
    "/web.config",
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/backup.zip",
    "/backup.tar.gz",
    "/backup.sql",
    "/db.sql",
    "/dump.sql",
    "/database.sql",
    "/wp-config.php.bak",
    "/config.php.bak",
    "/application.log",
    "/error.log",
    "/debug.log",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/actuator/mappings",
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/v2/api-docs",
    "/.well-known/security.txt",
    "/crossdomain.xml",
    "/elmah.axd",
    "/trace.axd",
    "/server-status",
    "/server-info",
    # 忘れ物 artifact（バージョン管理内部・秘密・バックアップ）。各パスは下の
    # _ARTIFACT_PATTERNS または（署名の無いもののみ）soft-404 ベースライン比較付きの
    # 非 HTML fallback で「実際に配信された」ことを確認してから報告する。
    # 既に上に含まれるパス（/.env・/.git/* 等）は重複登録しない。
    "/.hg/requires",
    "/.env.bak",
    "/.htpasswd",
    "/.npmrc",
    "/.aws/credentials",
    "/id_rsa",
    "/web.config.bak",
]

# Patterns that confirm a sensitive file was actually served (not a 404 page)
_CONTENT_PATTERNS: dict[str, str] = {
    r"DB_PASSWORD|DB_HOST|APP_KEY|SECRET_KEY|AWS_SECRET":       ".env file content",
    r"\[core\]\s*repositoryformatversion":                      ".git config content",
    r"<title>phpinfo\(\)</title>":                              "phpinfo() output",
    r"root:.*:/bin/(?:bash|sh)":                                "/etc/passwd content",
    r"(?i)fatal\s+error.*on\s+line\s+\d+":                     "PHP fatal error with stack trace",
    r"(?i)at\s+[\w\.]+\([\w\.]+\.java:\d+\)":                  "Java stack trace",
    r"(?i)Traceback \(most recent call last\)":                 "Python traceback",
    r"(?i)microsoft.*ole.*db.*provider.*error":                 "MSSQL OLE DB error",
    r"(?i)syntax error.*near.*line \d+":                        "SQL syntax error",
    r"(?i)(mysql|postgresql|sqlite|oracle)\s+error":            "Database error",
}

_LINEAR_ORDERED_PATTERNS = {
    r"root:.*:/bin/(?:bash|sh)": ("root:", ":/bin/"),
    r"(?i)fatal\s+error.*on\s+line\s+\d+": ("fatal", "error", "on", "line"),
    r"(?i)microsoft.*ole.*db.*provider.*error": ("microsoft", "ole", "db", "provider", "error"),
    r"(?i)syntax error.*near.*line \d+": ("syntax", "error", "near", "line"),
}


def _space_then(text: str, offset: int, token: str) -> int | None:
    """指定位置の後に1個以上の空白と token が続く場合の token 位置。"""
    end = offset
    while end < len(text) and text[end].isspace():
        end += 1
    return end if end > offset and text.startswith(token, end) else None


def _find_space_then(text: str, first: str, second: str, start: int) -> tuple[int | None, int]:
    """str.find で first と空白付き second を順次探し、失敗位置から再走査しない。"""
    cursor = start
    while (found := text.find(first, cursor)) >= 0:
        offset = found + len(first)
        matched = _space_then(text, offset, second)
        if matched is not None:
            return matched + len(second), matched + len(second)
        end = offset
        while end < len(text) and text[end].isspace():
            end += 1
        cursor = max(offset, end)
    return None, cursor


def _digits_after_space(text: str, offset: int) -> bool:
    end = offset
    while end < len(text) and text[end].isspace():
        end += 1
    return end > offset and end < len(text) and text[end].isdecimal()


def _ordered_substrings(text: str, parts: tuple[str, ...]) -> bool:
    """固定個数の部分文字列を str.find で順に探す（全文走査は線形）。"""
    lowered = text.casefold()
    offset = 0
    for part in parts:
        found = lowered.find(part, offset)
        if found < 0:
            return False
        offset = found + len(part)
    return True


def _matches_linear_ordered_pattern(pattern: str, body: str) -> bool:
    """複数の .* を含む既存署名を同じ順序条件の線形検索で評価する。"""
    text = body.casefold()
    if pattern == r"root:.*:/bin/(?:bash|sh)":
        root = text.find("root:")
        if root < 0:
            return False
        after_root = root + len("root:")
        return text.find(":/bin/bash", after_root) >= 0 or text.find(":/bin/sh", after_root) >= 0
    if pattern == r"(?i)microsoft.*ole.*db.*provider.*error":
        return _ordered_substrings(text, _LINEAR_ORDERED_PATTERNS[pattern])
    if pattern == r"(?i)fatal\s+error.*on\s+line\s+\d+":
        error_end, _ = _find_space_then(text, "fatal", "error", 0)
        if error_end is None:
            return False
        on_end, on_cursor = _find_space_then(text, "on", "line", error_end)
        while on_end is not None:
            line_start = on_end - len("line")
            if _digits_after_space(text, line_start + len("line")):
                return True
            on_end, on_cursor = _find_space_then(text, "on", "line", on_cursor)
        return False
    if pattern == r"(?i)syntax error.*near.*line \d+":
        syntax_error = text.find("syntax error")
        if syntax_error < 0:
            return False
        near = text.find("near", syntax_error + len("syntax error"))
        if near < 0:
            return False
        line = text.find("line ", near + len("near"))
        while line >= 0:
            digit = line + len("line ")
            if digit < len(text) and text[digit].isdecimal():
                return True
            line = text.find("line ", digit)
        return False
    return False


def _matches_content_pattern(pattern: str, body: str) -> bool:
    """既存署名を評価し、複数の .* を含むものだけ線形 matcher へ回す。"""
    if pattern in _LINEAR_ORDERED_PATTERNS:
        return _matches_linear_ordered_pattern(pattern, body)
    return re.search(pattern, body, re.IGNORECASE | re.DOTALL) is not None

# 忘れ物 artifact（実際に配信されたファイル）の確定シグネチャ。これらは
# _check_sensitive_files でのみ使う。_check_error_page（通常ページ HTML の監査）には
# 混ぜない——SQL DDL やアーカイブ断片は正常ページにも現れ得て誤検知になるため。
_ARTIFACT_PATTERNS: dict[str, str] = {
    r"ref:\s*refs/":                                            ".git/HEAD content",
    r"(?:dir\n\d+\n|svn://|\.svn/)":                            ".svn metadata",
    r"^revlogv1|^store\b":                                      ".hg metadata",
    r":\$(?:apr1|2[aby]|6)\$|:\{SHA\}":                         ".htpasswd hashes",
    r"_authToken=|//registry\.":                                ".npmrc registry token",
    r"aws_access_key_id\s*=|aws_secret_access_key\s*=":         ".aws credentials",
    r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----":  "private key file",
    # 実 .DS_Store は先頭 4 バイト(00 00 00 01)＋"Bud1"。^Bud1 では復号本文に一致しない。
    r"\x00\x00\x00\x01Bud1":                                    ".DS_Store metadata",
    r"(?i)(?:INSERT INTO|CREATE TABLE|DROP TABLE IF EXISTS)":   "SQL dump content",
    r"^PK\x03\x04":                                             "ZIP archive (possible backup)",
}

# 署名種別 → その本文に秘匿情報が含まれるため、レポートには本文を平文で保存しない
# （マスクする）。.env も秘密（DB_PASSWORD 等）を含むため対象。
_SECRET_ARTIFACT_LABELS = frozenset({
    ".htpasswd hashes", ".npmrc registry token", ".aws credentials",
    "private key file", ".env file content",
})

# ラベル → そのシグネチャが適用可能なパス断片（小文字・部分一致のいずれか）。
# 署名内容が一致しても、パスが不適合なら採用しない。これで (a) 別ファイル用の署名を
# 誤ったラベルで選ばない（例: /.aws/credentials を「.env file content」にしない）、
# (b) soft-404 の catch-all ページ（例 CREATE TABLE を含む SQL 解説）を全パスの
# 「機密ファイル」に化けさせない、を同時に防ぐ。パス非依存の
# エラー/漏えい署名（phpinfo・stack trace 等）はマップに載せず常に適用可とする。
_LABEL_PATHS: dict[str, tuple[str, ...]] = {
    ".env file content":            (".env",),
    ".git config content":          ("/.git/",),
    ".git/HEAD content":            ("/.git/",),
    ".svn metadata":                ("/.svn/",),
    ".hg metadata":                 ("/.hg/",),
    ".htpasswd hashes":             (".htpasswd",),
    ".npmrc registry token":        (".npmrc",),
    ".aws credentials":             ("/.aws/",),
    "private key file":             ("id_rsa", "id_dsa", "id_ecdsa", ".key", ".pem"),
    ".DS_Store metadata":           (".ds_store",),
    "SQL dump content":             (".sql",),
    "ZIP archive (possible backup)": (".zip", ".tar.gz", ".tgz"),
}

# 本文に秘密を含みうるパス（ラベル判定に依らず本文をマスクする保険）。
_SECRET_PATH_MARKERS = (
    ".env", ".htpasswd", ".npmrc", "/.aws/", "id_rsa", "id_dsa", "id_ecdsa",
    ".key", ".pem", "config.php.bak", "wp-config", "web.config",
)


def _label_applies(label: str, path: str) -> bool:
    """ラベルが当該パスに適用可能か（マップ外のラベルは常に True＝パス非依存）。"""
    markers = _LABEL_PATHS.get(label)
    if not markers:
        return True
    p = (path or "").lower()
    return any(mk in p for mk in markers)


def _is_secret_path(path: str) -> bool:
    p = (path or "").lower()
    return any(mk in p for mk in _SECRET_PATH_MARKERS)


# catch-all 本文に紛れる「リクエスト毎に変わる動的フィールド」。比較前に除去して、
# timestamp/nonce/trace-id/CSRF/UUID 等の差で「別物」と誤判定しないようにする。
_DYNAMIC_NOISE = re.compile(
    r"(?i)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"   # UUID
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"  # ISO 日時
    r"|\b[0-9a-f]{16,}\b"                                             # 長い hex（nonce/trace/token）
    r"|\b\d{10,}\b"                                                   # epoch 等の長い数字列
    r"|(?:nonce|csrf|token|request[_-]?id|trace[_-]?id|timestamp)\s*[=:\"']+\s*[\w.\-+/=]+"
)


def _norm_catch_all(body: str, path: str) -> str:
    """catch-all 比較用に本文を正規化する（純粋）。

    echo され得る path トークンと、リクエスト毎に変わる動的フィールド（UUID/日時/nonce/トークン等）を
    除去して、動的値の差だけで「別物」と判定しないようにする。
    """
    b = (body or "")[:4000]
    for tok in (path or "").split("/"):
        if len(tok) > 2:
            b = b.replace(tok, "")
    b = _DYNAMIC_NOISE.sub("", b)
    return b.strip()


def _same_catch_all(body: str, path: str, baseline_body: str, baseline_path: str) -> bool:
    """候補本文が soft-404 baseline（catch-all）本文と実質同一かを判定する（純粋）。

    各自のリクエスト path の echo と動的フィールドを除去したうえで、完全一致または高い類似度
    （difflib ratio>=0.9）なら同一 catch-all とみなす。散在する動的値が残っても取りこぼさない。
    baseline 本文が空（＝取得失敗）なら False（従来の署名/パス判定に委ねる）。
    """
    if not baseline_body:
        return False
    a = _norm_catch_all(body, path)
    b = _norm_catch_all(baseline_body, baseline_path)
    # どちらかが正規化後に空になった場合は catch-all 同一と判定しない。動的フィールド除去で
    # 実体が消えた本文同士を「同一」とみなすと、`TOKEN=<hex>` だけの実 /.env が
    # `request_id=<hex>` だけの soft-404 と一致して取りこぼされる。空同士でも
    # 共有する構造的内容が無い＝catch-all を確証できないので、署名/非HTML 判定に委ねる。
    if not a or not b:
        return False
    if a == b:
        return True
    import difflib
    return difflib.SequenceMatcher(None, a, b).ratio() >= 0.9

# ディレクトリリスティング（autoindex）の確定シグネチャ。
_DIR_LISTING_PATTERNS = (
    re.compile(r"<title>\s*Index of /", re.IGNORECASE),
    re.compile(r"<h1>\s*Index of /", re.IGNORECASE),
    re.compile(r'\[To Parent Directory\]', re.IGNORECASE),  # IIS
    re.compile(r'<a href="\?C=N;O=D">Name</a>', re.IGNORECASE),  # Apache autoindex
)

# ディレクトリリスティングを試すよくある公開ディレクトリ。
_LISTING_DIRS = (
    "/", "/uploads/", "/files/", "/images/", "/assets/", "/backup/",
    "/backups/", "/download/", "/downloads/", "/tmp/", "/static/", "/media/",
)


# 単独で autoindex を確定できる強いマーカー（サーバ生成に固有）。
_DIR_LISTING_STRONG = (
    re.compile(r'\[To Parent Directory\]', re.IGNORECASE),          # IIS
    re.compile(r'<a href="\?C=N;O=D">Name</a>', re.IGNORECASE),     # Apache autoindex ソートリンク
)
# タイトル/見出しの "Index of /"（単独では弱い＝別途 補強証拠が要る）。
_DIR_LISTING_TITLE = (
    re.compile(r"<title>\s*Index of /", re.IGNORECASE),
    re.compile(r"<h1>\s*Index of /", re.IGNORECASE),
)
# autoindex を補強する構造的証拠（親ディレクトリリンク・ファイル行）。
_DIR_LISTING_CORROBORATION = (
    # 親ディレクトリ行。nginx は `<a href="../">../</a>`＝リンクテキストが `../`（末尾スラッシュ付き）
    # なので `..` 直後の任意スラッシュを許容する。
    re.compile(r'(?i)>\s*(?:Parent Directory|\.\./?)\s*<'),
    re.compile(r'(?i)<a href="[^"?][^"]*">[^<]+</a>\s*'
               r'\d{1,2}-\w{3}-\d{4}'),                             # Apache のファイル行（名前+日付）
)


def detect_directory_listing(body: str) -> bool:
    """レスポンス本文が autoindex（ディレクトリリスティング）かを判定する（純粋）。

    誤検知を抑えるため、(1) サーバ生成に固有の強いマーカー1つ、または
    (2) "Index of /" タイトル/見出し＋親ディレクトリ/ファイル行の補強証拠、のいずれかを要求する。
    タイトル文字列だけの一致では確定しない（"Index of / ..." を含む通常ページを拾わない）。
    """
    if not body:
        return False
    if any(p.search(body) for p in _DIR_LISTING_STRONG):
        return True
    if any(p.search(body) for p in _DIR_LISTING_TITLE):
        return any(p.search(body) for p in _DIR_LISTING_CORROBORATION)
    return False


# soft-404（存在しないパスにも 200 を返すサーバ）判定のため、まず「まず存在しない」パスを
# 引いて基準本文を得る。基準が 200 の非 HTML/一定本文なら、その origin では非 HTML fallback を
# 信頼せず「署名一致のみ」で報告する（リーク物検査は soft-404 で誤検知しやすいため）。
_SOFT404_PROBE = "/wscan-nonexistent-probe-8f3a1c9e2b.zzz"
# ディレクトリ soft-404 baseline 用の probe path（末尾スラッシュ付きディレクトリ形）。
# baseline リクエストと _same_catch_all の正規化で**同じ path** を使わないと、catch-all が
# 要求 path を echo する際に baseline 側だけ echo が残り類似度が落ちて誤検知する。
_SOFT404_DIR_PROBE = "/wscan-nonexistent-probe-8f3a1c9e2b/"


# （旧 _redact_sensitive は撤去。インライン・マスクは export 接頭辞・XML 属性・構造化形式で
#  漏れが続いたため、秘匿ファイルは本文を保存せず署名安全な注記のみ残す方針へ変更）

# Headers that reveal technology stack
_TECH_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-joomla-cache",
]


class InfoDisclosureScanner(BaseScanner):
    """Sensitive file exposure and information disclosure scanner."""

    HAS_PAGE_LEVEL = True
    CHECK_TYPE = "info_disclosure"
    CONTRACT = ScannerContract(
        execution_kinds=frozenset({ExecutionKind.PAGE_ANALYSIS}),
        capabilities=(
            CarrierCapability(
                carrier=Carrier.QUERY, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                carrier=Carrier.FORM, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                carrier=Carrier.JSON, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                carrier=Carrier.XML, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                carrier=Carrier.MULTIPART, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                carrier=Carrier.HEADER, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                carrier=Carrier.COOKIE, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                # scan_page→_check_sensitive_files() が _SENSITIVE_PATHS 各エントリを
                # HTTPX GET し露出ファイルを検出するため supported。
                carrier=Carrier.PATH, state=CapabilityState.SUPPORTED,
                value_kinds=frozenset({ValueKind.STRING}),
                transports=frozenset({TransportKind.HTTPX}),
                payload_shapes=frozenset({PayloadShape.SCALAR}),
            ),
            CarrierCapability(
                carrier=Carrier.GRAPHQL, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
            CarrierCapability(
                carrier=Carrier.WEBSOCKET, state=CapabilityState.UNSUPPORTED,
                reason="page/response 解析でありパラメータ注入をしない",
            ),
        ),
        state_change=StateChangeClass.READ_ONLY,
        cost=CostClass.LOW,
    )

    SEVERITY = "medium"

    def __init__(self, engine: "ScanEngine"):
        super().__init__(engine)
        self._checked_origins: set[str] = set()

    async def scan_field(
        self,
        url: str,
        form_index: int,
        field: dict,
        is_url_param: bool = False,
    ) -> list[Finding]:
        return []

    async def scan_page(self, url: str) -> list[Finding]:
        """Run all disclosure checks once per origin."""
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        if origin in self._checked_origins:
            return await self._check_error_page(url)
        self._checked_origins.add(origin)

        findings = []
        findings += await self._check_sensitive_files(origin)
        findings += await self._check_directory_listing(origin)
        findings += await self._check_tech_headers(url)
        try:
            findings += await self._check_error_page(url)
        except PageDocumentUnavailable as exc:
            exc.findings.extend(findings)
            raise
        return findings

    async def _check_directory_listing(self, origin: str) -> list[Finding]:
        """よくある公開ディレクトリで autoindex（ディレクトリリスティング）が有効かを検出する。"""
        findings: list[Finding] = []
        proxy = getattr(self.engine, "proxy", "") or None
        timeout = getattr(self.engine, "timeout", 15)
        kwargs: dict = {"timeout": timeout, "follow_redirects": False}
        if hasattr(self.engine, "httpx_client_kwargs"):
            kwargs = self.engine.httpx_client_kwargs(**kwargs)
        elif proxy:
            kwargs["proxy"] = proxy
        if hasattr(self.engine, "auth_headers"):
            kwargs["headers"] = self.auth_headers_for_url(origin)

        try:
            async with httpx.AsyncClient(**kwargs) as client:
                # soft-404 baseline: 存在しないディレクトリを引き、catch-all（未知パスを同じ autoindex 風
                # ページへ書き換える origin）を検出する。候補本文が baseline と実質同一なら報告しない。
                soft404_dir = False
                baseline_dir_body = ""
                try:
                    probe = await client.get(urljoin(origin, _SOFT404_DIR_PROBE))
                    self._record_probe_status(probe)
                    soft404_dir = probe.status_code in (200, 206)
                    if soft404_dir:
                        baseline_dir_body = probe.text[:4000]
                except Exception:
                    self._record_scan_note(f"probe_error:{self.CHECK_TYPE}:dir_soft404")
                for path in _LISTING_DIRS:
                    target = urljoin(origin, path)
                    try:
                        r = await client.get(target)
                        self._record_probe_status(r)
                    except Exception:
                        self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:dir_listing")
                        continue
                    if r.status_code not in (200, 206):
                        continue
                    body = r.text[:4000]
                    # 未知ディレクトリを同一 catch-all に書き換える origin では、その catch-all を
                    # 全 _LISTING_DIRS に対して確定報告しない（sensitive-resource と同じ baseline 比較）。
                    if soft404_dir and _same_catch_all(body, path, baseline_dir_body, _SOFT404_DIR_PROBE):
                        continue
                    if not detect_directory_listing(body):
                        continue
                    pair = {
                        "request": {"url": target},
                        "response": {"status": r.status_code,
                                     "headers": dict(r.headers), "body": output_masks.clip(r.text, 2000)},
                    }
                    findings.append(await self.record_finding(
                        url=target,
                        field_name="(directory listing)",
                        payload="(GET request — no payload)",
                        evidence=(
                            f"Directory listing (autoindex) enabled: {path} → HTTP {r.status_code}. "
                            "ファイル一覧が露出し、意図しないファイルの発見に悪用され得ます。"
                        ),
                        pair=pair,
                        severity="medium",
                        confidence="confirmed",
                        evidence_type="info_directory_listing",
                        evidence_details={"path": path},
                        reproduction_steps=[
                            f"Request {target}",
                            "Confirm the response is an autoindex directory listing (\"Index of /\").",
                            "Disable directory indexing (e.g. Apache: Options -Indexes).",
                        ],
                    ))
        except Exception:
            self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:dir_listing_client")
        return findings

    # ------------------------------------------------------------------

    async def _check_sensitive_files(self, origin: str) -> list[Finding]:
        """Probe well-known sensitive paths on the server origin."""
        findings = []
        proxy = getattr(self.engine, "proxy", "") or None
        timeout = getattr(self.engine, "timeout", 15)

        kwargs: dict = {
            "timeout": timeout,
            "follow_redirects": False,
        }
        if hasattr(self.engine, "httpx_client_kwargs"):
            kwargs = self.engine.httpx_client_kwargs(**kwargs)
        elif proxy:
            kwargs["proxy"] = proxy
        if hasattr(self.engine, "auth_headers"):
            kwargs["headers"] = self.auth_headers_for_url(origin)

        if self.monitor:
            await self.monitor.emit_status(
                f"Info disclosure: probing sensitive files on {origin}"
            )

        async with httpx.AsyncClient(**kwargs) as client:
            # soft-404 判定: まず存在しないパスを引く。200/206 が返る（＝存在しないのに
            # 応答する）サーバでは、非 HTML fallback を信頼せず「署名一致のみ」で報告する。
            # さらに baseline の本文も保持し、候補本文が catch-all と同一なら署名一致でも採らない。
            soft404 = False
            baseline_body = ""
            try:
                probe = await client.get(urljoin(origin, _SOFT404_PROBE))
                self._record_probe_status(probe)
                soft404 = probe.status_code in (200, 206)
                if soft404:
                    baseline_body = probe.text[:4000]
            except Exception as exc:
                self._record_scan_note(
                    f"probe_error:{self.CHECK_TYPE}:soft404_baseline:{type(exc).__name__}"
                )

            for path in _SENSITIVE_PATHS:
                target = urljoin(origin, path)
                try:
                    r = await client.get(target)
                    self._record_probe_status(r)
                    if r.status_code not in (200, 206):
                        continue
                    body = r.text[:4000]

                    # soft-404 の origin では、候補本文が baseline（catch-all）本文と同一なら、
                    # たとえ署名が一致しても「存在するファイル」ではなく catch-all なので報告しない
                    # （全パスが同じ SQL 解説等を返すケースの誤検知防止）。
                    if soft404 and _same_catch_all(body, path, baseline_body, _SOFT404_PROBE):
                        continue

                    # 確定は「ファイル内容の署名一致」を最優先。エラー系署名と artifact 署名の両方を見る。
                    # ただし署名は当該パスに適用可能なものだけ採用する（誤ラベル選択・soft-404 catch-all を防ぐ）。
                    matched_label = None
                    for pattern, label in {**_CONTENT_PATTERNS, **_ARTIFACT_PATTERNS}.items():
                        if not _label_applies(label, path):
                            continue
                        if _matches_content_pattern(pattern, body):
                            matched_label = label
                            break

                    # Fallback: Content-Type が非 HTML で本文が非空なら疑う。soft-404 の origin でも、
                    # ここに到達した候補は上の _same_catch_all を通過済み（＝baseline と異なる本物の
                    # 応答）なので fallback を使ってよい。これを無効化すると、SPA シェルを返す origin で
                    # 実在の /openapi.json・actuator・web.config.bak 等（署名無し非HTML）を見逃す。
                    ct = r.headers.get("content-type", "")
                    if (matched_label is None
                            and "html" not in ct and len(body.strip()) > 20):
                        matched_label = "non-HTML content (possible sensitive file)"

                    if matched_label is None:
                        continue

                    severity = "critical" if ".env" in path or ".git" in path else "high"
                    # 秘匿ファイル（.env/.aws/.npmrc/秘密鍵/…）は本文を**一切保存しない**。
                    # インライン・マスクは export 接頭辞・XML 属性・構造化形式等で漏れが続くため、
                    # 秘匿パス/ラベルでは本文を省略し、署名安全な注記だけ残す。
                    is_secret = (matched_label in _SECRET_ARTIFACT_LABELS or _is_secret_path(path))
                    stored_body = (
                        f"[{matched_label} を検出 — 秘匿のため本文はレポートに保存しません]"
                        if is_secret else body
                    )
                    pair = {
                        "request": {"url": target},
                        "response": {
                            "status": r.status_code,
                            "headers": dict(r.headers),
                            "body": stored_body,
                        },
                    }
                    finding = await self.record_finding(
                        url=target,
                        field_name="(sensitive file/directory)",
                        payload="(GET request — no payload)",
                        evidence=(
                            f"Sensitive resource accessible: {path} "
                            f"→ HTTP {r.status_code} — {matched_label}"
                        ),
                        pair=pair,
                        severity=severity,
                        confidence="confirmed",
                        evidence_type="info_sensitive_resource",
                        evidence_details={
                            "path": path,
                            "matched_label": matched_label,
                            "status": r.status_code,
                            "content_type": ct,
                        },
                    )
                    findings.append(finding)

                except Exception as exc:
                    self._record_scan_note(
                        f"probe_error:{self.CHECK_TYPE}:{type(exc).__name__}"
                    )
                    continue

        return findings

    async def _check_tech_headers(self, url: str) -> list[Finding]:
        """Check response headers for technology version disclosure."""
        pair = self.current_page_pair(url)
        resp_headers = {
            k.lower(): v
            for k, v in pair.get("response", {}).get("headers", {}).items()
        }

        exposed = []
        for header in _TECH_HEADERS:
            value = resp_headers.get(header, "")
            if value:
                exposed.append(f"{header}: {value}")

        if not exposed:
            return []

        finding = await self.record_finding(
            url=url,
            field_name="(HTTP response headers)",
            payload="(no payload — header analysis)",
            evidence=(
                "Technology stack disclosed via HTTP headers: "
                + "; ".join(exposed)
            ),
            pair=pair,
            severity="low",
            confidence="likely",
            evidence_type="info_tech_headers",
            evidence_details={"headers": exposed},
        )
        return [finding]

    async def _check_error_page(self, url: str) -> list[Finding]:
        """対象 URL の本文を監査する（別ページの残存 DOM を読まない）。"""
        source = await self._document_body(url)
        label = self._classify_error_body(source)
        if label is None:
            return []
        # 本文と同じ URL 別キャッシュから証拠を作る。非 2xx のエラー本文も保持する。
        raw = await self._raw_document_cached(url)
        pair = {
            "request": {"url": url, "method": "GET"},
            "response": {
                "url": raw.get("url", url), "status": raw.get("status"),
                "headers": raw.get("headers", {}), "body": output_masks.clip(source, 2000),
            },
        }
        pattern = next(p for p, name in _CONTENT_PATTERNS.items() if name == label)
        finding = await self.record_finding(
            url=url,
            field_name="(page HTML)",
            payload="(no payload — page content analysis)",
            evidence=f"Sensitive information in page: {label}",
            pair=pair,
            severity="medium",
            confidence="likely",
            evidence_type="info_error_pattern",
            evidence_details={"matched_label": label, "pattern": pattern},
        )
        return [finding]

    async def verify_finding(self, finding: Finding) -> bool | None:
        if finding.evidence_type == "info_sensitive_resource":
            details = getattr(finding, "evidence_details", {}) or {}
            path = details.get("path") or urlparse(finding.url).path
            orig_label = details.get("matched_label", "")
            try:
                r = await self._get(finding.url, follow_redirects=False)
            except Exception:
                return None
            if r.status_code not in (200, 206):
                return False
            body = r.text[:4000]
            # 検出時と同じ soft-404 / パス適用性ルールを再適用する。artifact が消えて URL が
            # text/plain の soft-404 本文を返すようになった場合に、汎用 non-HTML ラベルや無関係な
            # 署名で confirmed のまま残さない。
            origin = f"{urlparse(finding.url).scheme}://{urlparse(finding.url).netloc}"
            soft404, baseline_body = False, ""
            try:
                probe = await self._get(urljoin(origin, _SOFT404_PROBE), follow_redirects=False)
                soft404 = probe.status_code in (200, 206)
                if soft404:
                    baseline_body = probe.text[:4000]
            except Exception:
                pass
            if soft404 and _same_catch_all(body, path, baseline_body, _SOFT404_PROBE):
                return False
            # catch-all は上で除外済みなので、ここでは汎用 fallback を抑止しない（soft404=False）。
            # これをしないと SPA シェル origin の実在 /openapi.json 等を verify で落としてしまう。
            label = self._classify_sensitive_body(
                body, r.headers.get("content-type", ""), path=path, soft404=False,
            )
            if label is None:
                return False
            # 元の matched_label が分かっていれば同一ラベルでの再一致を要求する。
            return (not orig_label) or (label == orig_label)

        if finding.evidence_type == "info_tech_headers":
            try:
                r = await self._get(finding.url)
            except Exception:
                return None
            if 300 <= r.status_code < 400:
                return None  # protected redirect was not followed; no target document
            headers = {k.lower(): v for k, v in r.headers.items()}
            expected = (getattr(finding, "evidence_details", {}) or {}).get("headers", [])
            if expected:
                return all(
                    ":" in item and headers.get(item.split(":", 1)[0].strip().lower(), "")
                    for item in expected
                )
            return any(headers.get(header) for header in _TECH_HEADERS)

        if finding.evidence_type == "info_error_pattern":
            try:
                r = await self._get(finding.url)
            except Exception:
                return None
            if getattr(r, "body_unavailable", False) or 300 <= r.status_code < 400:
                return None
            return self._classify_error_body(r.text[:8000]) is not None

        if finding.evidence_type == "info_directory_listing":
            # GET し直して autoindex を再判定する（verify 分岐が無いと汎用 fallback が
            # _apply_payload を呼んで失敗→assumed へ格下げされ confirmed 集計から漏れる）。
            try:
                r = await self._get(finding.url, follow_redirects=False)
            except Exception:
                return None
            if r.status_code not in (200, 206):
                return False
            body = r.text[:4000]
            # 検出時と同じ soft-404 baseline 比較を適用し、未知ディレクトリを同一 catch-all に
            # 書き換える origin で catch-all を「リスティング」として確定したままにしない。
            origin = f"{urlparse(finding.url).scheme}://{urlparse(finding.url).netloc}"
            path = urlparse(finding.url).path or "/"
            try:
                probe = await self._get(urljoin(origin, _SOFT404_DIR_PROBE),
                                        follow_redirects=False)
                if probe.status_code in (200, 206) and _same_catch_all(
                        body, path, probe.text[:4000], _SOFT404_DIR_PROBE):
                    return False
            except Exception:
                pass
            return detect_directory_listing(body)

        return None

    async def _get(self, url: str, follow_redirects: bool | None = None):
        from .base import ProxyRejectionError, _is_proxy_generated_rejection
        if follow_redirects is None:
            # document 観測は共有 transport の scope/redirect/cookie 保護を使う。
            try:
                return await super()._get(url)
            except ProxyRejectionError as exc:
                self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:{exc.reason}")
                exc.noted = True  # 上位の取得処理で同じ拒否を二重に記録しない
                raise
        proxy = getattr(self.engine, "proxy", "") or None
        timeout = getattr(self.engine, "timeout", 15)
        kwargs: dict = {"timeout": timeout, "follow_redirects": follow_redirects}
        if hasattr(self.engine, "httpx_client_kwargs"):
            kwargs = self.engine.httpx_client_kwargs(**kwargs)
        elif proxy:
            kwargs["proxy"] = proxy
        if hasattr(self.engine, "auth_headers"):
            kwargs["headers"] = self.auth_headers_for_url(url)
        async with httpx.AsyncClient(**kwargs) as client:
            response = await client.get(url)
            if proxy:
                is_rej, rej_reason = _is_proxy_generated_rejection(
                    response.status_code, dict(response.headers), url=str(response.url)
                )
                if is_rej:
                    self._record_scan_note(f"transport_error:{self.CHECK_TYPE}:{rej_reason}")
                    raise ProxyRejectionError(response.status_code, rej_reason)
            self._record_probe_status(response)
        return response

    def _classify_sensitive_body(self, body: str, content_type: str,
                                 path: str | None = None, soft404: bool = False) -> str | None:
        # path を渡した場合は検出時と同じパス適用性で署名を絞る。soft404 の origin では汎用
        # non-HTML fallback を使わない（検出時と同じルール）。path=None/soft404=False は従来動作。
        for pattern, label in {**_CONTENT_PATTERNS, **_ARTIFACT_PATTERNS}.items():
            if path is not None and not _label_applies(label, path):
                continue
            if _matches_content_pattern(pattern, body):
                return label
        if not soft404 and "html" not in content_type and len((body or "").strip()) > 20:
            return "non-HTML content (possible sensitive file)"
        return None

    def _classify_error_body(self, body: str) -> str | None:
        for pattern, label in _CONTENT_PATTERNS.items():
            if _matches_content_pattern(pattern, body):
                return label
        return None
