"""Advisor の参照・人間レビュー API。Scanner の実行経路は持たない。"""
import asyncio
from datetime import datetime, timezone

from fastapi import Request
from fastapi.responses import JSONResponse

from wscan.advisor_cards import CardJournal, generate_cards, submit_advice, transition_card, validate_advice


def register_advisor_routes(app, server):
    async def runtime_for_review():
        runtime = getattr(server, 'advisor_runtime', None)
        if runtime is not None:
            await runtime.start()
            return runtime
        cfg = dict(server.llm_cfg or {})
        from wscan.payload_gen import build_payload_generator_from_cfg
        from wscan.llm_runtime import LLMAnalysisRuntime, runtime_config_from_mapping
        saved_raw = server._load_settings().get("llm") if server._settings_path().exists() else None
        corrupt = server._settings_path().with_suffix(".json.corrupt").exists()
        yaml_cfg = server.llm_yaml_cfg if server.llm_yaml_cfg is not None else server.llm_cfg
        gen = build_payload_generator_from_cfg(
            cfg, allow_none_provider=False, saved_llm=saved_raw, corrupt_backup=corrupt, yaml_cfg=yaml_cfg,
        )
        if gen is None:
            return None
        runtime = LLMAnalysisRuntime(gen, config=runtime_config_from_mapping(cfg.get('llm_runtime', {})))
        server.advisor_runtime = runtime
        server._advisor_owned_runtime = runtime
        await runtime.start()
        return runtime

    @app.on_event('shutdown')
    async def shutdown_advisor():
        runtime = getattr(server, '_advisor_owned_runtime', None)
        if runtime is not None:
            await runtime.stop(cancel_running=True)
            await runtime.pg.aclose()
            if getattr(runtime.pg, "_secret_store", None) is not None:
                runtime.pg._secret_store.clear()

    async def resolve(scan_id):
        data, status = await server._resolve_observation_data_async(scan_id, require_found=bool(scan_id))
        if status == 404:
            return None, None
        actual = data.get('scan_id') or server.api_scan_id or server.current_scan_id
        directory = server._scan_dir(actual) if actual else None

        def _project_cards():
            journal = CardJournal(directory / 'advisor_reviews.jsonl') if directory and directory.is_dir() else None
            result = generate_cards(data, now=datetime.now(timezone.utc))
            if journal:
                result['cards'] = [journal.project(card) for card in result['cards']]
            result['review_available'] = journal is not None
            return result, journal

        return await asyncio.to_thread(_project_cards)

    @app.get('/api/v1/scan/advisor-cards')
    @app.get('/api/v1/scans/{scan_id}/advisor-cards')
    async def cards(scan_id: str = ''):
        result, _ = await resolve(scan_id)
        if result is None:
            return JSONResponse({'error': 'not found'}, status_code=404)
        return JSONResponse(result)

    @app.post('/api/v1/scan/advisor-cards/{card_id}/review')
    @app.post('/api/v1/scans/{scan_id}/advisor-cards/{card_id}/review')
    async def review(card_id: str, request: Request, scan_id: str = ''):
        result, journal = await resolve(scan_id)
        if result is None:
            return JSONResponse({'error': 'not found'}, status_code=404)
        card = next((c for c in result['cards'] if c['id'] == card_id), None)
        if card is None:
            return JSONResponse({'error': 'card not found'}, status_code=404)
        if journal is None:
            return JSONResponse({'error': 'scan persistence required'}, status_code=409)
        try:
            body = await request.json()
            if not isinstance(body, dict) or body.get('version') != card['version']:
                return JSONResponse({'error': 'stale card version'}, status_code=409)
            updated = transition_card(card, body.get('action'), actor=body.get('actor'),
                                      reason=body.get('reason'), timestamp=datetime.now(timezone.utc).isoformat())
            event = updated['history'][-1]
            journal.append({'card_id': card_id, 'event': event})
            if body.get('action') == 'reanalyze':
                runtime = (await runtime_for_review()
                           if card['classification'] not in {'held', 'question', 'out_of_scope'} else None)
                if card['classification'] in {'held', 'question', 'out_of_scope'}:
                    updated['llm_status'], updated['llm_reason'] = 'deferred', card['reason']
                elif runtime is None:
                    updated['llm_status'], updated['llm_reason'] = 'deferred', 'provider_unavailable'
                else:
                    # コールバックも分類や正本 Finding を変更できない。
                    def on_complete(record):
                        notes = []
                        reason = record.reason
                        if record.status == 'succeeded':
                            try:
                                notes = validate_advice(record.analysis, card)
                            except ValueError as exc:
                                reason = str(exc)
                        journal.append({'card_id': card_id, 'event': {
                            **event, 'action': 'analysis', 'state': updated['review_status'],
                            'model': record.model, 'timestamp': datetime.now(timezone.utc).isoformat(),
                            'notes': notes, 'llm_status': record.status if notes else 'deferred',
                            'llm_reason': reason}})
                    submission = submit_advice(runtime, card, on_complete)
                    updated['llm_status'], updated['llm_reason'] = submission.state, submission.reason
                journal.append({'card_id': card_id, 'event': {
                    **event, 'action': 'analysis_requested',
                    'llm_status': updated['llm_status'], 'llm_reason': updated['llm_reason']}})
            return JSONResponse(updated)
        except (ValueError, TypeError):
            return JSONResponse({'error': 'invalid review or evidence not ready'}, status_code=422)
