import asyncio
import sys
from types import SimpleNamespace
import pytest
import uvicorn
import main
from tests.test_agent_llm_budget import server,make,MESSAGES
from wscan import llm_budget, checkpoint
from wscan.agent_engine import AgentHandoffData
from wscan.monitor import MonitorServer
from wscan.engine import ScanEngine

pytestmark=pytest.mark.usefixtures('loopback_only')

@pytest.mark.parametrize("pending", [0,7])
@pytest.mark.parametrize("budget,sends", [(100000,0),(110000,1)])
def test_hybrid_resume_restores_before_recon(server,tmp_path,monkeypatch,budget,sends,pending):
    import wscan.monitor as mm
    output=tmp_path/'output';output.mkdir();source=output/'20260101_000000';source.mkdir()
    checkpoint.save_checkpoint(source,checkpoint.CheckpointState(target_url=server.base,checks=['xss'],
        llm_usage={'requests':1,'input_tokens':100000,'output_tokens':0,'cost_usd':0,'pending':{'input_tokens':pending}}))
    monkeypatch.setattr(mm,'OUTPUT_BASE',output)
    done=asyncio.Event();refs=[];observed={}
    class FakeServer:
        should_exit=False
        def __init__(self,config):refs.append(self)
        async def serve(self):await done.wait();self.should_exit=True
    class Recon:
        def __init__(self,**kw):self.state=kw['scan_budget_state'];self.output_dir=tmp_path/'recon'
        async def run_recon(self):
            scanner,owner,model=make(server)
            scanner.scan_budget_state=self.state
            observed['before']=self.state.snapshot()['input_tokens']
            from wscan.agent_llm_budget import AgentBudgetExhausted
            try:
                await model.ainvoke(MESSAGES)
            except AgentBudgetExhausted:
                pass
            observed['after_recon']=self.state.snapshot()['input_tokens']
            return AgentHandoffData(discovered_urls=[server.base],coverage_complete=True)
    class Phase2(ScanEngine):
        async def run(self):
            self._init_checkpoint()
            observed['after_restore']=self.payload_gen.scan_budget_state.snapshot()['input_tokens']
            done.set();refs[0].should_exit=True
    submitted=False
    async def awaiting(monitor):
        nonlocal submitted
        observed['monitor'] = monitor
        if not submitted:
            submitted=True
            monitor.scan_request_data={'url':server.base,'checks':['xss'],'llm':'none','hybrid_mode':True,
                'hybrid_llm':'ollama','llm_budget_tokens':budget,'resume_scan_id':source.name,
                'open_report':False,'headless':True}
            monitor.scan_request_event.set()
    monkeypatch.setattr(uvicorn,'Server',FakeServer)
    monkeypatch.setattr('wscan.agent_engine.AgentEngine',Recon)
    monkeypatch.setattr('wscan.engine.ScanEngine',Phase2)
    monkeypatch.setattr(MonitorServer,'emit_awaiting_config',awaiting)
    monkeypatch.setattr(MonitorServer,'prune_old_scans',lambda s:[])
    monkeypatch.setattr(MonitorServer,'trigger_due_schedules',lambda s:None)
    monkeypatch.setattr(main,'_CFG',{'report_lang':'ja','llm_provider':'none'})
    monkeypatch.setattr(sys,'argv',['main.py','serve','--host','127.0.0.1','--no-open-browser'])
    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()),5))
    print('HYBRID',observed,'sends',len(server.sent))
    assert observed['before']==100000+pending and len(server.sent)==sends
    assert observed['after_restore']==100000 + pending + 10*sends
    saved_usage = checkpoint.load_checkpoint(source).llm_usage
    assert saved_usage['input_tokens'] + saved_usage.get('pending', {}).get('input_tokens', 0) == 100000 + pending + 10*sends
    restarted = main._agent_scan_budget(observed['monitor'], {'hybrid_mode':True, 'resume_scan_id':source.name, 'url':server.base, 'checks':['xss'], 'llm_budget_tokens':budget+10000})
    assert restarted.snapshot()['input_tokens'] == 100000 + pending + 10*sends

@pytest.mark.parametrize("mode", [{}, {"agent_mode": True}, {"hybrid_mode": True}])
def test_invalid_budget_is_rejected(tmp_path, monkeypatch, mode):
    from fastapi.testclient import TestClient
    import wscan.monitor as mm
    monkeypatch.setattr(mm, "OUTPUT_BASE", tmp_path)
    monitor = MonitorServer()
    with TestClient(monitor.app) as client:
        response = client.post("/api/v1/scan", json={"url": "http://127.0.0.1:9", "llm": "none", "llm_budget_tokens": -1, **mode})
    assert response.status_code == 400
    assert monitor.api_scan_status == "idle"

@pytest.mark.asyncio
async def test_ollama_actual_usage_and_claude_image_limit(server):
    from browser_use.llm.messages import UserMessage,ContentPartImageParam,ImageURL
    from wscan.agent_llm_budget import AgentBudgetExhausted
    from wscan.llm_profiles import LLMConnection
    scanner,owner,model=make(server,provider='ollama')
    await model.ainvoke(MESSAGES)
    usage=scanner.scan_budget_state.snapshot()
    total=usage['input_tokens']+usage['output_tokens']
    print('OLLAMA estimated',total,'provider actual',15,'ratio',total/15)
    conn=LLMConnection(id='claude-images',provider='claude',raw_provider='claude',api_key_env='',base_url=server.base,model='m',tpm=15000)
    scanner,owner,model=make(server,provider='claude',conn=conn)
    images=[UserMessage(content=[ContentPartImageParam(image_url=ImageURL(url='data:image/png;base64,eA=='))])]
    await model.ainvoke(images)
    assert total == 15
    assert len(server.sent)==2

@pytest.mark.parametrize("monitored", [False, True])
def test_agent_cli_invalid_budget_has_no_traceback(monitored):
    import subprocess
    command = [sys.executable, "main.py", "agent", "http://127.0.0.1:9", "--llm", "ollama", "--llm-budget-tokens", "-1"]
    if not monitored:
        command.append("--no-monitor")
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    assert result.returncode != 0
    assert "Traceback" not in result.stderr + result.stdout
    assert "0 より大きい" in result.stdout


def test_a_late_failure_keeps_the_findings_already_reported(tmp_path, monkeypatch):
    import httpx
    import wscan.monitor as mm
    from tests.test_serve_request_paths_run import _run_serve_once
    monkeypatch.setattr(mm, "OUTPUT_BASE", tmp_path)
    seen = []

    async def submit(monitor):
        seen.append(monitor)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=monitor.app),
                                     base_url="http://127.0.0.1") as client:
            reply = await client.post("/api/v1/scan", json={
                "url": "http://127.0.0.1:9", "llm": "none", "hybrid_mode": True, "checks": ["xss"]})
        assert reply.status_code == 200
        await monitor.emit_finding({"check_type": "xss", "url": "http://127.0.0.1:9", "field_name": "q",
                                    "evidence": "observed", "severity": "high"})
        monitor.scan_request_data["llm_budget_tokens"] = -1  # 受付の後で設定の解決に失敗させる

    _run_serve_once(monkeypatch, submit)
    event = [e for e in seen[0].event_history if e["type"] == "scan_complete"][-1]["data"]
    assert event["status"] == "failed" and event["total_findings"] == len(event["findings"]) == 1
    assert len(seen[0].api_findings) == 1


@pytest.mark.parametrize("mode", ["agent_mode", "hybrid_mode"])
def test_an_agent_failure_keeps_the_findings_already_reported(tmp_path, monkeypatch, mode):
    import httpx
    import wscan.agent_engine as agent_engine
    import wscan.monitor as mm
    from tests.test_serve_request_paths_run import _run_serve_once
    monkeypatch.setattr(mm, "OUTPUT_BASE", tmp_path)
    seen = []

    class FailsAfterOneFinding:
        def __init__(self, *args, monitor=None, **kwargs):
            self.monitor = monitor

        async def run(self, *args, **kwargs):
            await self.monitor.emit_finding({"check_type": "xss", "url": "http://127.0.0.1:9", "field_name": "q",
                                             "evidence": "observed", "severity": "high"})
            raise ValueError("late failure")

        run_recon = run

    monkeypatch.setattr(agent_engine, "AgentEngine", FailsAfterOneFinding)

    async def submit(monitor):
        seen.append(monitor)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=monitor.app),
                                     base_url="http://127.0.0.1") as client:
            reply = await client.post("/api/v1/scan", json={
                "url": "http://127.0.0.1:9", "llm": "ollama", mode: True, "hybrid_llm": "ollama", "checks": ["xss"]})
        assert reply.status_code == 200

    _run_serve_once(monkeypatch, submit)
    event = [e for e in seen[0].event_history if e["type"] == "scan_complete"][-1]["data"]
    assert event["status"] == "failed"
    assert event["total_findings"] == event["total_findings_count"] == len(event["findings"]) == 1
