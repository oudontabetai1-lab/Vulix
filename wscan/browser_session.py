"""Small shared identity and action contract for browser-backed workflows."""
from __future__ import annotations

from . import output_masks
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Protocol
from uuid import uuid4

Actor = Literal["human", "scanner", "agent"]
Mode = Literal["inspection", "scan", "agent", "hybrid"]
State = Literal["new", "active", "paused", "handed_off", "closed"]


def new_id(prefix: str) -> str:
    """Return an opaque correlation identifier without embedding user data."""
    return f"{prefix}_{uuid4().hex}"


def new_action_id() -> str:
    return new_id("act")


@dataclass
class BrowserSession:
    session_id: str = field(default_factory=lambda: new_id("bs"))
    actor: Actor = "human"
    mode: Mode = "inspection"
    state: State = "new"
    scope: Any = None
    engine: str = "chromium"
    engine_capabilities: frozenset[str] = frozenset()
    active_action_id: str = ""
    scope_policy: Any = None
    permission_boundary: Any = None
    operation_owner: str = ""

    def __post_init__(self) -> None:
        self.set_scope(self.scope)

    def set_scope(self, scope: Any) -> None:
        from .url_scope import redact_url

        def redact(value):
            if isinstance(value, str):
                return redact_url(value)
            if isinstance(value, Mapping):
                return {key: redact(item) for key, item in value.items()}
            if isinstance(value, (list, tuple)):
                return [redact(item) for item in value]
            return None

        self.scope = redact(scope)

    def activate(self) -> None:
        self.state = "active"

    def close(self) -> None:
        self.state = "closed"


SUPPORTED_ENGINES = frozenset({"chromium", "firefox", "webkit"})


def require_capability(session: BrowserSession, capability: str) -> None:
    if session.engine not in SUPPORTED_ENGINES:
        raise ValueError(f"unsupported browser engine: {session.engine}")
    if capability not in session.engine_capabilities:
        raise RuntimeError(f"browser capability is unavailable: {capability}")


@dataclass(frozen=True)
class BrowserAction:
    action_id: str
    session_id: str
    actor: Actor
    kind: str
    target: str = ""


def correlate_action(session: BrowserSession, kind: str, target: str = "") -> BrowserAction:
    from .url_scope import redact_url
    from urllib.parse import urlsplit
    value = str(target or "")
    safe_target = output_masks.clip(redact_url(value), 256) if urlsplit(value).scheme in {"http", "https"} else ""
    return BrowserAction(new_action_id(), session.session_id, session.actor, kind, safe_target)


def begin_action(session: BrowserSession, kind: str, target: str = "") -> BrowserAction:
    action = correlate_action(session, kind, target)
    session.active_action_id = action.action_id
    return action


def end_action(session: BrowserSession) -> None:
    session.active_action_id = ""


class BrowserActionAdapter(Protocol):
    """Minimal operation surface; implementations enforce session scope and permission boundary."""
    async def navigate(self, url: str) -> Any: ...
    async def click(self, selector: str) -> Any: ...
    async def fill(self, selector: str, value: str) -> Any: ...
    async def submit(self, selector: str) -> Any: ...
    async def observe(self) -> Mapping[str, Any]: ...
    async def pause(self) -> None: ...
    async def handoff(self, actor: Actor) -> None: ...
    async def resume(self, actor: Actor) -> None: ...
