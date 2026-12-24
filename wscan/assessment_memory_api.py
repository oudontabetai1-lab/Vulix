"""認証済みローカル operator に固定した検査メモリ API。"""
from __future__ import annotations

import asyncio
import threading

from fastapi import APIRouter, HTTPException, Request

from wscan.assessment_memory import AssessmentContext, AssessmentMemory, digest
from wscan.state_paths import default_state_dir
from wscan.storage_ports import FileKnowledgeStore, StorageError


def public_memory(value):
    """認証用の内部識別値は履歴を含めてレスポンスから除く。"""
    if isinstance(value, dict):
        return {key: public_memory(item) for key, item in value.items() if key not in {"account_id", "actor"}}
    if isinstance(value, list):
        return [public_memory(item) for item in value]
    return value


def assessment_memory_router(server) -> APIRouter:
    router = APIRouter(prefix="/api/v1/projects/{project_id}/assessments/{assessment_id}/memory")
    memory = None
    init_lock = threading.Lock()

    def require_auth(request: Request | None = None):
        if not server.auth_token:
            raise HTTPException(403, "Assessment memory requires server authentication")
        if request is not None and not server._request_authorized(request):
            raise HTTPException(401, "Authentication required")

    def context(project_id, assessment_id):
        nonlocal memory
        # account_id をリクエストから受け付けない。共有 token は単一 operator。
        require_auth()
        ctx = AssessmentContext(digest(server.auth_token), project_id, assessment_id)
        with init_lock:
            if memory is None:
                memory = AssessmentMemory(
                    FileKnowledgeStore(default_state_dir() / "assessment_memory"),
                    config=server.assessment_memory_config,
                )
        # 画面の保存はすぐ効かせる。
        memory.config = dict(server.assessment_memory_config or {})
        return ctx

    def execute(project_id, assessment_id, operation):
        try:
            ctx = context(project_id, assessment_id)
            return public_memory(operation(memory, ctx))
        except KeyError:
            raise HTTPException(404, "Record not found") from None
        except (ValueError, StorageError):
            raise HTTPException(400, "Invalid memory request") from None

    @router.get("")
    def list_records(project_id: str, assessment_id: str, scan_id: str = "", conversation_id: str = ""):
        return execute(project_id, assessment_id, lambda m, c: m.list(c, scan_id=scan_id, conversation_id=conversation_id))

    @router.post("")
    async def create(project_id: str, assessment_id: str, request: Request):
        require_auth(request)
        try:
            data = await request.json()
        except ValueError:
            raise HTTPException(400, "Expected JSON") from None
        if not isinstance(data, dict):
            raise HTTPException(400, "Expected object")
        return await asyncio.to_thread(execute, project_id, assessment_id, lambda m, c: m.put(c, data))

    @router.get("/export")
    def export(project_id: str, assessment_id: str):
        return execute(project_id, assessment_id, lambda m, c: m.export(c))

    @router.get("/shared")
    def shared(project_id: str, assessment_id: str):
        return execute(project_id, assessment_id, lambda m, c: m.shared(c))

    @router.get("/feedback")
    def feedback(project_id: str, assessment_id: str):
        return execute(project_id, assessment_id, lambda m, c: m.feedback(c))

    @router.patch("/{item_id}")
    async def update(project_id: str, assessment_id: str, item_id: str, request: Request):
        require_auth(request)
        try:
            data = await request.json()
        except ValueError:
            raise HTTPException(400, "Expected JSON") from None
        if not isinstance(data, dict):
            raise HTTPException(400, "Expected object")
        return await asyncio.to_thread(execute, project_id, assessment_id, lambda m, c: m.put(c, data, item_id=item_id))

    @router.delete("/{item_id}")
    def delete(project_id: str, assessment_id: str, item_id: str):
        return execute(project_id, assessment_id, lambda m, c: {"deleted": m.delete(c, item_id)})

    return router
