"""取得済み受動観測だけから作るページ・操作サマリー。

決定論的な観測事実と、任意の未確認 LLM 推測を分離する。通信・正本の更新は行わない。
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import html
from html.parser import HTMLParser
import json
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urljoin, urlsplit

from wscan.llm_jobs import BoundedJobQueue
from wscan.request_logger import redact_text, redact_url

ANALYSIS_VERSION = 1
JOB_KIND = "page_analysis"


class _PageParser(HTMLParser):
    """必要な UI 構造だけを bounded HTMLParser で読む。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: list[str] = []
        self.in_title = False
        self.elements: list[dict[str, str]] = []
        self.links: list[str] = []
        self.forms: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {str(k).lower(): str(v or "") for k, v in attrs}
        if tag == "title":
            self.in_title = True
        if tag in {"button", "input", "select", "textarea"}:
            self.elements.append({k: a[k][:200] for k in ("type", "name", "id", "aria-label", "placeholder") if a.get(k)})
        if tag == "a" and a.get("href"):
            self.links.append(a["href"][:2048])
        if tag == "form":
            self.forms.append({k: a[k][:2048] for k in ("action", "method") if a.get(k)})

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title and sum(map(len, self.title)) < 500:
            self.title.append(data[:500])


def _safe_ref(value: Any) -> str:
    return str(value or "").strip()[:200]


def _safe_url(value: Any) -> str:
    from wscan.llm_privacy import sanitize_for_llm

    safe = sanitize_for_llm(redact_url(str(value or "")))
    return safe.sanitized_text[:2048]


def extract_page_facts(observation: Mapping[str, Any]) -> dict[str, Any]:
    """Pure deterministic summary from one already-recorded observation."""
    http = observation.get("http") if isinstance(observation.get("http"), Mapping) else observation
    http = http if isinstance(http, Mapping) else {}
    ref = _safe_ref(observation.get("capture_id") or observation.get("observation_id") or observation.get("id"))
    url = _safe_url(http.get("url") or observation.get("url"))
    method = str(http.get("method") or observation.get("method") or "GET").upper()[:16]
    dom = http.get("dom_preview") or observation.get("dom_preview") or ""
    body_missing = not isinstance(dom, str) or not dom
    if isinstance(dom, str) and len(dom) > 65536:
        body_missing = True
    dom = dom[:65536] if isinstance(dom, str) else ""
    parser = _PageParser()
    try:
        parser.feed(dom)
    except Exception:
        body_missing = True
    parsed = urlsplit(url)
    title = redact_text(html.unescape(" ".join(parser.title))).strip()[:500]
    path = parsed.path or "/"
    purpose = (f"Observed page: {title}" if title else f"Observed endpoint: {path}")
    points = http.get("input_points") or observation.get("input_points") or {}
    input_names: list[str] = []
    if isinstance(points, Mapping):
        for key, item in list(points.items())[:128]:
            if isinstance(item, Mapping):
                name = item.get("name") or item.get("parameter") or key
            else:
                name = key
            name = redact_text(str(name))[:200]
            if name and name not in input_names:
                input_names.append(name)
    observed_links = parser.links + [form["action"] for form in parser.forms if form.get("action")]
    links = sorted({_safe_url(urljoin(url, v)) for v in observed_links if v})[:200]
    api_links = [link for link in links if any(token in urlsplit(link).path.lower() for token in ("/api/", "/graphql", "/v1/", "/v2/"))]
    auth = http.get("auth_state") or observation.get("auth_state")
    if auth is None:
        auth = "unknown"
    elif isinstance(auth, Mapping):
        auth = {redact_text(str(k)): redact_text(str(v))[:200] for k, v in auth.items() if str(k).lower() not in {"cookie", "authorization", "token", "password"}}
    else:
        auth = redact_text(str(auth))[:200]
    missing = []
    if body_missing or http.get("body_omitted") or http.get("dom_truncated"):
        missing.append("dom_or_body_incomplete")
    if auth == "unknown":
        missing.append("authentication_state_not_observed")
    if not ref:
        missing.append("observation_id_missing")
    return {
        "purpose": purpose,
        "ui_elements": parser.elements[:200],
        "api_links": api_links,
        "links": links,
        "authentication_state_observed": auth,
        "input_names_observed": input_names,
        "missing_information": missing,
        "evidence_refs": [ref] if ref else [],
        "method": method,
        "url": url,
    }


def input_hash(observations: list[Mapping[str, Any]]) -> str:
    """Hash canonical redacted observations for change detection and dedupe."""
    from wscan.request_logger import redact_text

    canonical = json.dumps(observations, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    canonical = str(redact_text(canonical))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class PageAnalysisResult:
    subject_id: str
    input_hash: str
    version: int
    deterministic: dict[str, Any]
    llm_hypotheses: list[dict[str, str]] = field(default_factory=list)
    llm_status: str = "not_requested"
    stale: bool = False


class PageAnalysisStore:
    """Small JSON contract store; writes only analysis artifacts, never source observations."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def save(self, result: PageAnalysisResult) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        rows = self.load()
        rows[result.subject_id] = asdict(result)
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_text(json.dumps(rows, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        temp.replace(self.path)

    def load(self) -> dict[str, dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}


def build_analysis(observations: list[Mapping[str, Any]], *, subject_id: str, llm_hypotheses: list[str] | None = None, llm_status: str = "not_requested") -> PageAnalysisResult:
    digest = input_hash(observations)
    facts = [extract_page_facts(item) for item in observations]
    deterministic = {"pages": facts, "evidence_refs": sorted({ref for item in facts for ref in item["evidence_refs"]})}
    guesses = [{"text": redact_text(str(text))[:1000], "origin": "unconfirmed"} for text in (llm_hypotheses or []) if str(text).strip()]
    return PageAnalysisResult(subject_id, digest, ANALYSIS_VERSION, deterministic, guesses, llm_status)


def save_analysis(store: PageAnalysisStore, observations: list[Mapping[str, Any]], *, subject_id: str, llm_hypotheses: list[str] | None = None, llm_status: str = "not_requested", response_input_hash: str | None = None) -> PageAnalysisResult:
    """Persist a versioned result and reject stale LLM content from current facts."""
    previous = store.load().get(subject_id) or {}
    digest = input_hash(observations)
    stale = response_input_hash is not None and response_input_hash != digest
    result = build_analysis(
        observations,
        subject_id=subject_id,
        llm_hypotheses=[] if stale else llm_hypotheses,
        llm_status="stale_response" if stale else llm_status,
    )
    result.version = max(ANALYSIS_VERSION, int(previous.get("version", 0)) + 1)
    result.stale = stale
    store.save(result)
    return result


def enqueue_analysis(queue: BoundedJobQueue, subject_id: str, observations: list[Mapping[str, Any]], *, priority: int = 0):
    """Queue only recorded input; same input hash deduplicates active requests."""
    return queue.enqueue(JOB_KIND, subject_id, input_hash(observations), priority)


async def infer_hypotheses(pg: Any, facts: Mapping[str, Any]) -> tuple[list[str], str]:
    """Optional advisory call; complete_text enforces the existing egress boundary."""
    from wscan import llm_client
    from wscan.content_provenance import ContentSource, ContentType, wrap_untrusted_observation

    pages = facts.get("pages") if isinstance(facts, Mapping) else None
    if not isinstance(pages, list) or not pages:
        return [], "context_insufficient"
    safe_facts = json.dumps(facts, ensure_ascii=False, sort_keys=True)
    untrusted = wrap_untrusted_observation(safe_facts, source=ContentSource.HTTP.value, origin="recorded-observation", content_type=ContentType.OBSERVATION.value, max_len=12000).format_tagged_block()
    prompt = "Summarize possible page purpose and missing context as tentative hypotheses. Never claim observations as facts. Return JSON array of strings.\n" + untrusted
    raw, status = await llm_client.complete_text(pg, prompt, return_status=True, caller="page_analysis", prompt_template_version="page-analysis-v1")
    if status != "ok":
        return [], f"llm_{status}"
    if not raw:
        return [], "llm_empty"
    try:
        decoded = json.loads(raw)
        if isinstance(decoded, list):
            return [str(item)[:1000] for item in decoded if isinstance(item, str)], "ok"
        return [], "llm_invalid_response"
    except (TypeError, ValueError):
        return [], "llm_invalid_response"


async def analyze_with_llm(pg: Any, observations: list[Mapping[str, Any]], *, subject_id: str) -> PageAnalysisResult:
    """Combine recorded facts with optional advisory hypotheses without mixing fields."""
    baseline = build_analysis(observations, subject_id=subject_id)
    hypotheses, status = await infer_hypotheses(pg, baseline.deterministic)
    return build_analysis(observations, subject_id=subject_id, llm_hypotheses=hypotheses, llm_status=status)
