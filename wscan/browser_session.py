"""Small shared identity and action contract for browser-backed workflows."""
from __future__ import annotations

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
    engine: str = "playwright"
    engine_capabilities: frozenset[str] = frozenset()


@dataclass(frozen=True)
class BrowserAction:
    action_id: str
    session_id: str
    actor: Actor
    kind: str
    target: str = ""


def correlate_action(session: BrowserSession, kind: str, target: str = "") -> BrowserAction:
    return BrowserAction(new_action_id(), session.session_id, session.actor, kind, target)


class BrowserActionAdapter(Protocol):
    async def navigate(self, url: str) -> Any: ...
    async def click(self, selector: str) -> Any: ...
    async def fill(self, selector: str, value: str) -> Any: ...
    async def submit(self, selector: str) -> Any: ...
    async def observe(self) -> Mapping[str, Any]: ...
    async def pause(self) -> None: ...
    async def handoff(self, actor: Actor) -> None: ...
    async def resume(self, actor: Actor) -> None: ...

