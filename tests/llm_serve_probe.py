"""Real serve bootstrap with bounded scan runners for LLM wiring assertions.

HTTP routes, configuration resolution and engine construction remain real. Only
long-running scan/browser loops are bounded; optional inference uses the real client.
"""
import asyncio
import json
from pathlib import Path


def run(config_path, capture_path):
    import main
    from wscan import engine, agent_engine, llm_client
    from wscan.llm_agent_browser import AgentScanResult

    main._CFG = main._load_config(Path(config_path))
    target = Path(capture_path)

    def record(kind, values):
        with target.open('a') as stream:
            stream.write(json.dumps({'kind': kind, **values}, default=str) + '\n')

    original = engine.ScanEngine

    class ScanProbe(original):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.probe_kwargs = kwargs
            pg = self.payload_gen
            record('scan', dict(provider=pg.provider, model=pg.config_snapshot.resolve_role('planner').model,
                                base=pg.openai_base_url, ollama=pg.ollama_url,
                                policy=kwargs.get('llm_send_policy'), external=kwargs.get('allow_external_llm'),
                                allowed=kwargs.get('allowed_llm_endpoints'),
                                available=pg.provider != 'none',
                                roles={r: pg.config_snapshot.resolve_role(r).provider for r in ('planner', 'payload')}))

        async def run(self):
            if self.llm_connection:
                import httpx
                async with httpx.AsyncClient(verify=self.probe_kwargs.get('tls_verify', True)) as client:
                    await client.get(self.probe_kwargs['url'], headers=self.probe_kwargs.get('headers') or {})
                selected = self.payload_gen.config_snapshot.get_connection(self.llm_connection)
                record('transport', {'target_tls': self.probe_kwargs.get('tls_verify', True), 'llm_tls': selected.tls_verify})
                with self.payload_gen.use_role('planner'):
                    result = await llm_client.complete_text(self.payload_gen, 'Local wiring test', max_tokens=8)
                    record('inference', {'received': result is not None})
            await self.payload_gen.aclose()

    class AgentProbe:
        def __init__(self, **kwargs):
            self.output_dir = Path(kwargs.get('output_dir') or 'output/agent-probe')
            self.url = kwargs['url']
            self.probe_kwargs = kwargs
            record('recon' if kwargs.get('execution_profile') == 'hybrid' else 'agent',
                   {key: kwargs.get(key) for key in ('llm_provider', 'llm_model', 'llm_base_url', 'ollama_url',
                    'llm_send_policy', 'allow_external_llm', 'allowed_llm_endpoints')})

        async def target_request(self):
            if self.probe_kwargs.get('saved_connection'):
                import httpx
                async with httpx.AsyncClient() as client:
                    await client.get(self.url, headers=self.probe_kwargs.get('extra_headers') or {})

        async def run(self):
            await self.target_request()
            return AgentScanResult(target_url=self.url, success=True)

        async def run_recon(self):
            await self.target_request()
            return agent_engine.AgentHandoffData(discovered_urls=[self.url])

    engine.ScanEngine = ScanProbe
    agent_engine.AgentEngine = AgentProbe
    asyncio.run(main.run_serve(main.parse_args()))
