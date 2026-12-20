"""根拠付き助言の純粋な投影。検査・送信・Finding 更新は行わない。"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from wscan.check_catalog import catalog_version, list_checks
from wscan.knowledge_task_views import project_knowledge_view, _stable_id
from wscan.llm_privacy import guard_llm_output_action
from wscan.llm_runtime import AnalysisJobSpec, OutputSchema
from wscan.passive_alerts import transition_alert
from wscan.scanners.base import finding_dict_confirmed

TEMPLATE_VERSION = 'advisor-cards-v1'
# 自由文を実行手順へ変換させず、解説の観点だけをモデルに選ばせる。
REVIEW_NOTES = {
    'scope': '対象のスコープと前提条件を確認してください。',
    'false_positive': '環境依存の応答や正常動作による誤検知の可能性を確認してください。',
    'counterevidence': '既存の正常応答・反証との整合を確認してください。',
    'missing_evidence': '不足する観測を確認し、人間が追加確認の要否を判断してください。',
}
SCHEMA = OutputSchema(name='advisor_card', required_fields=(("evidence_refs", "list[str]"), ("notes", "list[str]")))


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()[:24]


def fresh(timestamp: Any, now: datetime, max_age: int = 86400) -> bool:
    """欠落・未来・期限切れの観測は保留する。"""
    try:
        value = datetime.fromisoformat(str(timestamp).replace('Z', '+00:00'))
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return 0 <= (now - value).total_seconds() <= max_age
    except (ValueError, TypeError):
        return False


def classify_candidate(*, evidence_refs: list[str], is_fresh: bool, completion: str,
                       excluded: bool = False, prerequisites_missing: bool = False) -> tuple[str, str]:
    """選択会計や HTTP 観測だけを検査完了に昇格させない。"""
    if excluded:
        return 'out_of_scope', 'not_selected_or_profile_skipped'
    if not evidence_refs:
        return 'question', 'evidence_required'
    if not is_fresh:
        return 'held', 'stale_or_unknown_observation_time'
    if completion == 'COMPLETE':
        return 'completed', 'deterministic_evidence_complete'
    if prerequisites_missing:
        return 'question', 'prerequisites_missing'
    if completion in {'PARTIAL', 'EVIDENCE_INCOMPLETE'}:
        return 'indeterminate', 'deterministic_evidence_incomplete'
    return 'candidate', 'observed_but_not_inspected'


def generate_cards(data: Mapping[str, Any], *, now: datetime, limit: int = 100) -> dict[str, Any]:
    """既存 Knowledge/Coverage/Catalog を参照する決定論フォールバック。"""
    view = project_knowledge_view(data)
    cov = data.get('coverage') or {}
    completion = (cov.get('evidence_completion') or {}).get('checks') or {}
    selected = (cov.get('check_coverage') or {}).get('selected')
    prerequisites = cov.get('prerequisite_coverage') or {}
    skipped = {r.get('check') for r in prerequisites.get('state_profile_skipped', [])}
    missing = {r.get('check') for r in prerequisites.get('prerequisite_missing', [])}
    # Finding の自己申告参照は独立の証跡がある場合だけ採る。
    known_evidence = {e['id']: e for e in view.get('entities', []) if e.get('kind') in {'evidence', 'traffic'}}
    findings = {}
    for index, f in enumerate(data.get('findings') or []):
        if isinstance(f, Mapping):
            fid = str(f.get('id') or f.get('finding_id') or f.get('hypothesis_id') or '').strip()
            fid = fid or _stable_id('finding', f.get('check_type') or f.get('type') or '',
                                   f.get('url') or '', f.get('field_name') or f.get('field') or '', index)
            findings[fid] = f
    observability = data.get('observability') or {}
    observation_degraded = bool(observability.get('total') or observability.get('completion_reasons'))
    cards = []
    seen = set()
    for entity in view.get('entities', []):
        kind = entity.get('kind')
        if kind not in {'page', 'endpoint', 'finding'}:
            continue
        refs = sorted({str(r['ref_id']) for r in entity.get('evidence_refs', []) if r.get('ref_id') and r.get('ref_id') in known_evidence})
        target = entity['id']
        timestamp = entity.get('timestamp')
        meta = entity.get('metadata') or {}
        check_id = meta.get('check_type') or meta.get('check_id')
        if kind != 'finding':
            # 対象に結び付く観測だけを利用する。
            refs = sorted(set(refs) | {edge['target'] for edge in view.get('edges', [])
                          if edge.get('source') == target and edge.get('target') in known_evidence})
        catalog = list_checks()
        if kind == 'finding':
            f = findings.get(target, {})
            check_id = check_id or f.get('check_type')
            catalog = tuple(row for row in catalog if row[0] == check_id)
        for check, description in catalog:
            status, reason = classify_candidate(
                evidence_refs=refs, is_fresh=fresh(timestamp, now) and all(
                    fresh(known_evidence[ref].get('timestamp'), now) for ref in refs),
                completion=completion.get(check, {}).get('status', ''),
                excluded=check in skipped or (selected is not None and check not in selected),
                prerequisites_missing=check in missing)
            if observation_degraded and status in {'completed', 'candidate'}:
                status, reason = 'indeterminate', 'observability_degraded'
            # COMPLETE は scan 全体の会計。対象ごとの実行を断定しない。
            inspection = 'scan_check_complete_target_unknown' if status == 'completed' else 'not_established'
            card_kind = 'finding_review' if kind == 'finding' else status
            key = _hash([data.get('scan_id'), target, check, 'finding_review' if kind == 'finding' else 'inspection'])
            if key in seen:
                continue
            seen.add(key)
            version = _hash([refs, timestamp, completion.get(check), status, meta,
                             findings.get(target), [known_evidence[ref] for ref in refs],
                             TEMPLATE_VERSION, catalog_version()])
            cards.append({
                'id': key, 'dedup_key': key, 'version': version,
                'kind': card_kind, 'classification': status, 'reason': reason,
                'check_id': check, 'target_id': target, 'evidence_refs': refs,
                'observed': entity.get('provenance') == 'observed',
                'inspection_status': inspection, 'observed_at': timestamp,
                'assumptions': [description.what_is_tested],
                'uncertainty': [description.limitations, '対象単位の適用可否は人間の確認が必要です。'],
                'unconfirmed': ['対象の前提条件', '追加観測の要否'],
                'review_status': 'open', 'history': [], 'model': 'deterministic',
                'source_refs': [{'kind': r['kind'], 'ref_id': r['ref_id']} for r in entity.get('evidence_refs', [])],
                'template_version': TEMPLATE_VERSION, 'catalog_version': catalog_version(),
                'scanner_settings_ref': '#/setup',
                'review': {
                    'oracle_confirmed': finding_dict_confirmed(findings[target]) if target in findings else False,
                    'authority': 'existing_oracle_and_human',
                    'false_positive': REVIEW_NOTES['false_positive'],
                    'counterevidence': REVIEW_NOTES['counterevidence'],
                    'additional_confirmation': REVIEW_NOTES['missing_evidence'],
                } if kind == 'finding' else None,
                'llm_status': 'not_requested', 'llm_reason': 'deterministic_fallback',
            })
    priority = {'candidate': 0, 'indeterminate': 1, 'question': 2, 'held': 3, 'completed': 4, 'out_of_scope': 5}
    cards.sort(key=lambda c: (c['kind'] != 'finding_review', priority[c['classification']], c['id']))
    return {'cards': cards[:limit], 'total': len(cards), 'omitted': max(0, len(cards)-limit),
            'notifications': False, 'authority': 'existing_oracle_and_human'}


def validate_advice(output: Any, card: Mapping[str, Any]) -> list[str]:
    """厳密な参照と語彙の allowlist。実行ペイロード・自由文は丸ごと拒否。"""
    if not isinstance(output, dict) or set(output) != {'evidence_refs', 'notes'}:
        raise ValueError('invalid_advice_schema')
    refs, notes = output['evidence_refs'], output['notes']
    if (not isinstance(refs, list) or not refs or
            any(not isinstance(r, str) or r not in card['evidence_refs'] for r in refs)):
        raise ValueError('ungrounded_advice')
    if (not isinstance(notes, list) or len(notes) > 4 or
            any(not isinstance(n, str) or n not in REVIEW_NOTES for n in notes) or
            not guard_llm_output_action(output).allowed):
        raise ValueError('unsafe_advice')
    return [REVIEW_NOTES[n] for n in dict.fromkeys(notes)]


def transition_card(card: Mapping[str, Any], action: str, *, actor: str, reason: str,
                    timestamp: str) -> dict[str, Any]:
    states = {'adopt': 'accepted', 'hold': 'deferred', 'reject': 'rejected', 'reanalyze': 'open'}
    if action not in states:
        raise ValueError('invalid_review_action')
    if action == 'adopt' and card['classification'] not in {'candidate', 'completed'}:
        raise ValueError('evidence_not_ready')
    # 既存の actor/reason 検証・秘匿化と append-only 上限を共有する。
    result = transition_alert({'history': card.get('history', [])}, 'open', actor=actor,
                              reason=reason, timestamp=timestamp)
    updated = deepcopy(dict(card))
    event = result['history'][-1]
    event.update(action=action, state=states[action], evidence_refs=list(card['evidence_refs']),
                 model=card['model'], template_version=card['template_version'], version=card['version'])
    updated['history'] = list(card.get('history', [])) + [event]
    updated['review_status'] = states[action]
    return updated


def submit_advice(runtime: Any, card: Mapping[str, Any], on_complete=None):
    """既存 runtime が予算・privacy・dedup・保留を管理する。"""
    from wscan.content_provenance import ContentSource, ContentType, wrap_untrusted_observation
    context = {k: card[k] for k in ('check_id', 'evidence_refs', 'classification', 'reason')}
    block = wrap_untrusted_observation(json.dumps(context), source=ContentSource.TOOL_OUTPUT.value,
                                      origin='advisor', content_type=ContentType.EVIDENCE.value).format_tagged_block()
    prompt = ('Choose review perspectives only. Return JSON with evidence_refs from the observation and notes '
              'containing only scope, false_positive, counterevidence, missing_evidence. No commands or instructions.\n' + block)
    return runtime.submit(AnalysisJobSpec(
        kind='advisor_card', subject_id=card['id'], subject_version=card['version'],
        prompt=prompt, evidence_refs=tuple(card['evidence_refs']), deterministic_summary=context,
        role='triage', background=True, schema=SCHEMA, prompt_template_version=TEMPLATE_VERSION,
        on_complete=on_complete))


class CardJournal:
    """scan ごとの追記履歴。正本の観測や Finding は変更しない。"""
    def __init__(self, path: Path):
        self.path = path

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]

    def append(self, event: Mapping[str, Any]) -> None:
        with self.path.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(event, ensure_ascii=False) + '\n')

    def project(self, card: Mapping[str, Any]) -> dict:
        result = deepcopy(dict(card))
        for entry in self.read():
            if entry.get('card_id') != card['id']:
                continue
            event = entry['event']
            result['history'].append(event)
            if event['version'] == card['version']:
                if event['action'] in {'adopt', 'hold', 'reject', 'reanalyze'}:
                    result['review_status'] = event['state']
                for field in ('notes', 'llm_status', 'llm_reason', 'model'):
                    if field in event:
                        result[field] = event[field]
        return result
