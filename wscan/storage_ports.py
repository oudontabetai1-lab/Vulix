"""Storage ports (Protocols) and file-backed data lifecycle implementation.

Provides minimal, well-typed storage abstractions (`RunStore`, `ArtifactStore`,
`KnowledgeStore`, `TrafficStore`) with stdlib-only, fail-closed file backends:

- Strict ID and non-boolean finite numeric validation.
- Race-safe `dir_fd` + `O_NOFOLLOW` path confinement under each store's root.
- Atomic writes (`O_CREAT | O_EXCL | O_NOFOLLOW` temp file -> `fsync` ->
  `os.replace(..., src_dir_fd=..., dst_dir_fd=...)`) with orphan cleanup.
- Per-store `threading.RLock` for safe concurrent writers.
- `read_only=True` enforcement across all mutating operations.
- Explicit consent + mandatory retention + full-line & URL query secret
  redaction for HTTP traffic persistence.
- Strict `allow_nan=False` JSON serialization raising `StorageValidationError`.
- Clean delegation to `wscan.schema_versioning` and `wscan.checkpoint` without
  duplicating canonical models.
"""
from __future__ import annotations

import copy
import errno
import hashlib
import json
import math
import os
import re
import secrets
import stat
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol, runtime_checkable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from wscan.checkpoint import CHECKPOINT_FILENAME, CHECKPOINT_VERSION
from wscan.schema_versioning import (
    DEFAULT_SCHEMA_REGISTRY,
    SchemaMigrator,
)

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class StorageError(Exception):
    """Base exception for all storage port and lifecycle errors."""


class StorageReadOnlyError(StorageError):
    """Raised when a mutating operation is attempted on a read-only store."""


class StorageConfinementError(StorageError):
    """Raised when a path escapes base_dir or traverses a symbolic link."""


class StorageIntegrityError(StorageError):
    """Raised when content-addressed verification or canonical data fails."""


class StorageConsentError(StorageError):
    """Raised when raw traffic persistence lacks explicit consent or retention."""


class StorageValidationError(StorageError):
    """Raised when an ID, numeric parameter, quota, or payload is invalid."""


# ---------------------------------------------------------------------------
# Validation, JSON & Race-Safe dir_fd Path Confinement Helpers
# ---------------------------------------------------------------------------

_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

_SENSITIVE_KEY_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "x-api-key",
    "secret",
    "client_secret",
    "private_key",
    "session_id",
    "sessionid",
})

_SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "session",
    "session_id",
    "sessionid",
    "sig",
    "signature",
})

_SENSITIVE_LINE_PATTERNS = (
    re.compile(r"(?i)^\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:"),
    re.compile(r"(?i)\bbearer\s+\S+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"(?i)\b(?:password|passwd|token|api_key|apikey|secret)\s*[:=]\s*\S+"),
)

_RAW_TRAFFIC_FIELDS = frozenset({
    "raw_request",
    "raw_response",
    "request_headers",
    "response_headers",
    "request_body",
    "response_body",
})


def validate_storage_id(value: Any, field_name: str = "id") -> str:
    """Validate an identifier against strict safe-filename rules."""
    if not isinstance(value, str):
        raise StorageValidationError(f"{field_name} must be a string")
    if "\x00" in value or "/" in value or "\\" in value or ".." in value:
        raise StorageConfinementError(f"{field_name} contains forbidden path characters")
    if not _ID_PATTERN.match(value):
        raise StorageValidationError(
            f"{field_name} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$"
        )
    return value


def validate_sha256(value: Any, field_name: str = "sha256") -> str:
    """Validate a lowercase 64-character hex SHA-256 digest."""
    if not isinstance(value, str) or not _SHA256_PATTERN.match(value):
        raise StorageValidationError(f"{field_name} must be a 64-char lowercase hex SHA-256")
    return value


def validate_non_bool_int(
    value: Any,
    field_name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Validate an integer while strictly rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise StorageValidationError(f"{field_name} must be a non-boolean int")
    if min_value is not None and value < min_value:
        raise StorageValidationError(f"{field_name} must be >= {min_value}")
    if max_value is not None and value > max_value:
        raise StorageValidationError(f"{field_name} must be <= {max_value}")
    return value


def validate_finite_number(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    strict_min: bool = False,
) -> float:
    """Validate a finite int/float while strictly rejecting bool/NaN/Inf."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise StorageValidationError(f"{field_name} must be a finite non-boolean number")
    result = float(value)
    if not math.isfinite(result):
        raise StorageValidationError(f"{field_name} must be finite (not NaN or Inf)")
    if min_value is not None:
        if strict_min and result <= min_value:
            raise StorageValidationError(f"{field_name} must be > {min_value}")
        if not strict_min and result < min_value:
            raise StorageValidationError(f"{field_name} must be >= {min_value}")
    return result


def _encode_json_bytes(payload: Any, *, indent: int | None = 2) -> bytes:
    """Serialize payload to UTF-8 JSON with allow_nan=False, raising StorageValidationError."""
    try:
        text = json.dumps(
            payload,
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise StorageValidationError(f"invalid JSON payload: {exc}") from exc
    return (text + "\n").encode("utf-8")


def _validate_rel_part(part: str) -> str:
    if not isinstance(part, str) or not part:
        raise StorageConfinementError("empty path component rejected")
    if "\x00" in part or "/" in part or "\\" in part or part in {".", ".."} or ".." in part:
        raise StorageConfinementError(f"path traversal component rejected: {part!r}")
    return part


def _ensure_not_symlink(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise StorageConfinementError(f"symbolic link rejected: {path.name}")


def _open_root_dir_fd(root: Path, *, create: bool = False) -> int:
    """Open root directory by walking every component from '/' with O_NOFOLLOW."""
    target = Path(os.path.abspath(os.fspath(root)))
    parts = list(target.parts)
    if not parts or parts[0] != os.sep:
        raise StorageConfinementError(f"root path must be absolute: {root}")
    rel_parts = parts[1:]
    if sys.platform == "darwin" and rel_parts and rel_parts[0] in {"var", "tmp", "etc"}:
        try:
            if os.readlink(f"/{rel_parts[0]}") == f"private/{rel_parts[0]}":
                rel_parts = ["private", rel_parts[0], *rel_parts[1:]]
        except OSError:
            pass

    cur_fd = os.open(os.sep, os.O_RDONLY | _O_DIRECTORY)
    try:
        for part in rel_parts:
            flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW
            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise StorageConfinementError(
                            f"symlink or non-directory ancestor rejected: {part}"
                        ) from exc
                    raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise StorageConfinementError(
                        f"symlink or non-directory ancestor rejected: {part}"
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _walk_dir_fd(root_fd: int, dirs: tuple[str, ...], *, create: bool = False) -> int:
    """Walk relative subdirectories step-by-step via dir_fd + O_NOFOLLOW."""
    cur_fd = os.dup(root_fd)
    try:
        for part in dirs:
            _validate_rel_part(part)
            flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW
            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise StorageConfinementError(f"symlink rejected: {part}") from exc
                    raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise StorageConfinementError(f"symlink rejected: {part}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def confine_path(base_dir: Path, *parts: str) -> Path:
    """Validate relative parts and verify no symlink along base_dir/parts."""
    base = Path(base_dir)
    _ensure_not_symlink(base)
    resolved_base = base.resolve()
    current = base
    for part in parts:
        _validate_rel_part(part)
        current = current / part
        _ensure_not_symlink(current)
    resolved_target = current.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise StorageConfinementError("resolved path escapes storage base_dir") from exc
    return current


def open_confined_read(base_dir: Path, *parts: str) -> bytes:
    """Read file bytes strictly via dir_fd + O_NOFOLLOW confinement."""
    if not parts:
        raise StorageConfinementError("parts must not be empty")
    for p in parts:
        _validate_rel_part(p)
    root_fd = _open_root_dir_fd(Path(base_dir), create=False)
    try:
        parent_fd = _walk_dir_fd(root_fd, parts[:-1], create=False)
        try:
            flags = os.O_RDONLY | _O_NOFOLLOW
            try:
                fd = os.open(parts[-1], flags, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise StorageConfinementError(f"symlink rejected on open: {parts[-1]}") from exc
                raise
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise StorageConfinementError(f"non-regular file rejected: {parts[-1]}")
                chunks: list[bytes] = []
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                return b"".join(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


def atomic_write_bytes(base_dir: Path, rel_parts: tuple[str, ...], data: bytes) -> Path:
    """Atomically write bytes via dir_fd + O_NOFOLLOW with fsync and orphan cleanup."""
    if not rel_parts:
        raise StorageConfinementError("rel_parts must not be empty")
    for p in rel_parts:
        _validate_rel_part(p)
    final_name = rel_parts[-1]
    root_fd = _open_root_dir_fd(Path(base_dir), create=True)
    try:
        parent_fd = _walk_dir_fd(root_fd, rel_parts[:-1], create=True)
        try:
            tmp_name = f".tmp-{secrets.token_hex(8)}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
            fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
            created_tmp = True
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    written += os.write(fd, view[written:])
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                try:
                    st = os.lstat(final_name, dir_fd=parent_fd)
                    if stat.S_ISLNK(st.st_mode):
                        raise StorageConfinementError(f"symlink target rejected: {final_name}")
                except FileNotFoundError:
                    pass
                os.replace(tmp_name, final_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                created_tmp = False
            finally:
                if created_tmp:
                    try:
                        os.unlink(tmp_name, dir_fd=parent_fd)
                    except OSError:
                        pass
            return Path(base_dir).joinpath(*rel_parts)
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


def atomic_write_json(base_dir: Path, rel_parts: tuple[str, ...], payload: Any) -> Path:
    """Atomically write canonical UTF-8 JSON with allow_nan=False."""
    encoded = _encode_json_bytes(payload)
    return atomic_write_bytes(base_dir, rel_parts, encoded)


def unlink_confined(base_dir: Path, *parts: str) -> bool:
    """Delete a file strictly via dir_fd + O_NOFOLLOW confinement."""
    if not parts:
        raise StorageConfinementError("parts must not be empty")
    for p in parts:
        _validate_rel_part(p)
    try:
        root_fd = _open_root_dir_fd(Path(base_dir), create=False)
    except FileNotFoundError:
        return False
    try:
        try:
            parent_fd = _walk_dir_fd(root_fd, parts[:-1], create=False)
        except FileNotFoundError:
            return False
        try:
            try:
                st = os.lstat(parts[-1], dir_fd=parent_fd)
                if stat.S_ISLNK(st.st_mode):
                    raise StorageConfinementError(f"symlink rejected on unlink: {parts[-1]}")
                os.unlink(parts[-1], dir_fd=parent_fd)
                return True
            except FileNotFoundError:
                return False
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


def redact_url_secrets(url: str) -> str:
    """Redact sensitive query parameters and embedded userinfo in a URL."""
    if not isinstance(url, str) or not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    netloc = parts.netloc
    if "@" in netloc:
        _userinfo, hostport = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{hostport}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (k, "[REDACTED]" if k.strip().lower() in _SENSITIVE_QUERY_KEYS else v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def redact_secrets(value: Any, *, _active_ids: set[int] | None = None) -> Any:
    """Recursively redact sensitive keys and full lines, guarding against cycles."""
    active = set() if _active_ids is None else _active_ids
    if isinstance(value, str):
        lines = value.splitlines(keepends=True)
        if not lines:
            return value
        redacted_lines: list[str] = []
        for line in lines:
            ending = ""
            body = line
            if line.endswith("\r\n"):
                ending = "\r\n"
                body = line[:-2]
            elif line.endswith("\n") or line.endswith("\r"):
                ending = line[-1]
                body = line[:-1]
            if any(pat.search(body) for pat in _SENSITIVE_LINE_PATTERNS):
                redacted_lines.append("[REDACTED]" + ending)
            else:
                redacted_lines.append(line)
        return "".join(redacted_lines)
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in active:
            return "[CIRCULAR_REF]"
        active.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in value.items():
                key_str = str(k)
                if key_str.strip().lower() in _SENSITIVE_KEY_NAMES:
                    out[key_str] = "[REDACTED]"
                else:
                    out[key_str] = redact_secrets(v, _active_ids=active)
            return out
        finally:
            active.discard(obj_id)
    if isinstance(value, list):
        obj_id = id(value)
        if obj_id in active:
            return "[CIRCULAR_REF]"
        active.add(obj_id)
        try:
            return [redact_secrets(item, _active_ids=active) for item in value]
        finally:
            active.discard(obj_id)
    if isinstance(value, tuple):
        obj_id = id(value)
        if obj_id in active:
            return "[CIRCULAR_REF]"
        active.add(obj_id)
        try:
            return [redact_secrets(item, _active_ids=active) for item in value]
        finally:
            active.discard(obj_id)
    return value


def _dir_size_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for fname in filenames:
            if fname.startswith(".tmp-") and fname.endswith(".tmp"):
                continue
            fpath = Path(dirpath) / fname
            try:
                st = os.lstat(fpath)
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                pass
    return total


def _file_size_or_zero(path: Path) -> int:
    try:
        st = os.lstat(path)
        return st.st_size if stat.S_ISREG(st.st_mode) else 0
    except OSError:
        return 0


# ---------------------------------------------------------------------------
# Storage Protocols
# ---------------------------------------------------------------------------


@runtime_checkable
class RunStore(Protocol):
    def save_run(self, record: Mapping[str, Any]) -> dict[str, Any]: ...
    def get_run(self, run_id: str) -> dict[str, Any] | None: ...
    def list_runs(
        self,
        *,
        project_id: str | None = None,
        inspection_id: str | None = None,
        scan_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...
    def save_checkpoint(self, run_id: str, checkpoint: Mapping[str, Any]) -> dict[str, Any]: ...
    def load_checkpoint(
        self, run_id: str, *, allow_readonly_fallback: bool = True
    ) -> dict[str, Any] | None: ...
    def delete_run(self, run_id: str) -> bool: ...
    def prune_expired(
        self, *, now: float | None = None, dry_run: bool = False
    ) -> dict[str, Any]: ...
    def rebuild_index(self) -> dict[str, Any]: ...
    def backup_to(self, dest_dir: str | os.PathLike[str]) -> dict[str, Any]: ...
    def restore_from(self, src_dir: str | os.PathLike[str]) -> dict[str, Any]: ...
    def migrate_legacy_scan_dir(
        self,
        legacy_dir: str | os.PathLike[str],
        *,
        project_id: str,
        inspection_id: str,
        dry_run: bool = False,
    ) -> dict[str, Any]: ...


@runtime_checkable
class ArtifactStore(Protocol):
    def put_artifact(
        self,
        data: bytes | Mapping[str, Any],
        *,
        content_type: str = "application/octet-stream",
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    def get_artifact(self, sha256: str) -> bytes | None: ...
    def verify_artifact(self, sha256: str) -> bool: ...
    def list_artifacts(self, *, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]: ...
    def delete_artifact(self, sha256: str) -> bool: ...
    def prune_unreferenced(
        self, referenced_hashes: Iterable[str], *, dry_run: bool = False
    ) -> dict[str, Any]: ...


@runtime_checkable
class KnowledgeStore(Protocol):
    def put_record(
        self,
        record_id: str,
        scope_key: str,
        payload: Mapping[str, Any],
        *,
        retention_seconds: float | None = None,
    ) -> dict[str, Any]: ...
    def get_record(self, record_id: str) -> dict[str, Any] | None: ...
    def query_records(
        self,
        *,
        scope_key: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...
    def delete_record(self, record_id: str) -> bool: ...
    def prune_expired(
        self, *, now: float | None = None, dry_run: bool = False
    ) -> dict[str, Any]: ...


@runtime_checkable
class TrafficStore(Protocol):
    def append_entry(
        self,
        entry: Mapping[str, Any],
        *,
        raw_storage_consented: bool = False,
        retention_seconds: float | None = None,
    ) -> dict[str, Any]: ...
    def query_entries(
        self,
        *,
        scan_id: str | None = None,
        url_prefix: str | None = None,
        status_code: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...
    def prune_expired(
        self, *, now: float | None = None, dry_run: bool = False
    ) -> dict[str, Any]: ...
    def delete_for_scan(self, scan_id: str) -> int: ...


# ---------------------------------------------------------------------------
# Base File Store Mixin
# ---------------------------------------------------------------------------


class _BaseFileStore:
    def __init__(
        self,
        base_dir: str | os.PathLike[str],
        *,
        read_only: bool = False,
        max_total_bytes: int | None = None,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.read_only = bool(read_only)
        if max_total_bytes is not None:
            self.max_total_bytes: int | None = validate_non_bool_int(
                max_total_bytes, "max_total_bytes", min_value=1
            )
        else:
            self.max_total_bytes = None
        self._lock = threading.RLock()
        if not self.read_only:
            root_fd = _open_root_dir_fd(self.base_dir, create=True)
            os.close(root_fd)
        elif self.base_dir.exists() or os.path.islink(self.base_dir):
            root_fd = _open_root_dir_fd(self.base_dir, create=False)
            os.close(root_fd)

    def _require_writable(self, op: str) -> None:
        if self.read_only:
            raise StorageReadOnlyError(f"cannot perform {op} on read-only store")

    def _check_quota(self, net_delta_bytes: int) -> None:
        if self.max_total_bytes is None:
            return
        current = _dir_size_bytes(self.base_dir)
        projected = current + net_delta_bytes
        if projected > self.max_total_bytes:
            raise StorageValidationError(
                f"storage quota exceeded: {projected} > {self.max_total_bytes}"
            )


# ---------------------------------------------------------------------------
# FileRunStore
# ---------------------------------------------------------------------------


class FileRunStore(_BaseFileStore):
    """File-backed RunStore with derived index, checkpointing, backup, and migration."""

    _RUNS_DIR = "runs"
    _CHECKPOINTS_DIR = "checkpoints"
    _INDEX_FILE = "index.json"

    def __init__(
        self,
        base_dir: str | os.PathLike[str],
        *,
        read_only: bool = False,
        max_total_bytes: int | None = None,
        migrator: SchemaMigrator | None = None,
    ) -> None:
        super().__init__(base_dir, read_only=read_only, max_total_bytes=max_total_bytes)
        self._migrator = migrator or SchemaMigrator(DEFAULT_SCHEMA_REGISTRY)

    def _validate_run_record(self, record: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(record, Mapping):
            raise StorageValidationError("run record must be a mapping")
        project_id = validate_storage_id(record.get("project_id"), "project_id")
        inspection_id = validate_storage_id(record.get("inspection_id"), "inspection_id")
        scan_id = validate_storage_id(record.get("scan_id"), "scan_id")
        run_id = validate_storage_id(record.get("run_id"), "run_id")
        status = record.get("status", "created")
        if not isinstance(status, str) or not status.strip():
            raise StorageValidationError("status must be a non-empty string")
        created_at = record.get("created_at")
        if created_at is None:
            created_at_val = time.time()
        else:
            created_at_val = validate_finite_number(created_at, "created_at", min_value=0.0)
        retention_seconds = record.get("retention_seconds")
        retention_val: float | None = None
        if retention_seconds is not None:
            retention_val = validate_finite_number(
                retention_seconds, "retention_seconds", min_value=0.0, strict_min=True
            )
        schema_set = record.get("schema_set")
        if schema_set is None:
            schema_set_val = DEFAULT_SCHEMA_REGISTRY.as_dict()
        elif isinstance(schema_set, Mapping):
            schema_set_val = dict(schema_set)
        else:
            raise StorageValidationError("schema_set must be a mapping")

        normalized = copy.deepcopy(dict(record))
        normalized.update({
            "project_id": project_id,
            "inspection_id": inspection_id,
            "scan_id": scan_id,
            "run_id": run_id,
            "status": status.strip(),
            "schema_set": schema_set_val,
            "retention_seconds": retention_val,
            "created_at": created_at_val,
            "updated_at": time.time(),
        })
        return normalized

    def _load_index_unlocked(self) -> dict[str, dict[str, Any]]:
        try:
            raw = open_confined_read(self.base_dir, self._INDEX_FILE)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("runs"), dict):
                return data["runs"]
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, OSError):
            pass
        return self._scan_canonical_runs_unlocked()

    def _scan_canonical_runs_unlocked(self) -> dict[str, dict[str, Any]]:
        runs: dict[str, dict[str, Any]] = {}
        runs_dir = self.base_dir / self._RUNS_DIR
        if not runs_dir.exists():
            return runs
        _ensure_not_symlink(runs_dir)
        for entry in sorted(runs_dir.iterdir()):
            if not entry.name.endswith(".json") or entry.name.startswith(".tmp-"):
                continue
            try:
                raw = open_confined_read(self.base_dir, self._RUNS_DIR, entry.name)
                rec = json.loads(raw.decode("utf-8"))
                if isinstance(rec, dict) and isinstance(rec.get("run_id"), str):
                    runs[rec["run_id"]] = self._index_summary(rec)
            except (OSError, json.JSONDecodeError, UnicodeDecodeError, StorageConfinementError):
                continue
        return runs

    @staticmethod
    def _index_summary(rec: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "project_id": rec.get("project_id"),
            "inspection_id": rec.get("inspection_id"),
            "scan_id": rec.get("scan_id"),
            "run_id": rec.get("run_id"),
            "status": rec.get("status"),
            "created_at": rec.get("created_at"),
            "updated_at": rec.get("updated_at"),
            "retention_seconds": rec.get("retention_seconds"),
        }

    def _write_index_unlocked(self, runs: Mapping[str, dict[str, Any]]) -> None:
        atomic_write_json(
            self.base_dir,
            (self._INDEX_FILE,),
            {"version": 1, "runs": dict(runs)},
        )

    def save_run(self, record: Mapping[str, Any]) -> dict[str, Any]:
        self._require_writable("save_run")
        normalized = self._validate_run_record(record)
        encoded = _encode_json_bytes(normalized)
        with self._lock:
            idx = self._load_index_unlocked()
            idx[normalized["run_id"]] = self._index_summary(normalized)
            idx_encoded = _encode_json_bytes({"version": 1, "runs": idx})
            old_run_sz = _file_size_or_zero(self.base_dir / self._RUNS_DIR / f"{normalized['run_id']}.json")
            old_idx_sz = _file_size_or_zero(self.base_dir / self._INDEX_FILE)
            delta = (len(encoded) - old_run_sz) + (len(idx_encoded) - old_idx_sz)
            self._check_quota(delta)
            atomic_write_bytes(
                self.base_dir,
                (self._RUNS_DIR, f"{normalized['run_id']}.json"),
                encoded,
            )
            self._write_index_unlocked(idx)
            return copy.deepcopy(normalized)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        validated = validate_storage_id(run_id, "run_id")
        with self._lock:
            try:
                raw = open_confined_read(self.base_dir, self._RUNS_DIR, f"{validated}.json")
            except FileNotFoundError:
                return None
            try:
                data = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise StorageIntegrityError(f"corrupted run record: {validated}") from exc
            if not isinstance(data, dict):
                raise StorageIntegrityError(f"run record is not a JSON object: {validated}")
            return data

    def list_runs(
        self,
        *,
        project_id: str | None = None,
        inspection_id: str | None = None,
        scan_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        limit_val = validate_non_bool_int(limit, "limit", min_value=0)
        offset_val = validate_non_bool_int(offset, "offset", min_value=0)
        if project_id is not None:
            validate_storage_id(project_id, "project_id")
        if inspection_id is not None:
            validate_storage_id(inspection_id, "inspection_id")
        if scan_id is not None:
            validate_storage_id(scan_id, "scan_id")
        with self._lock:
            idx = self._load_index_unlocked()
            items = list(idx.values())
            if project_id is not None:
                items = [r for r in items if r.get("project_id") == project_id]
            if inspection_id is not None:
                items = [r for r in items if r.get("inspection_id") == inspection_id]
            if scan_id is not None:
                items = [r for r in items if r.get("scan_id") == scan_id]
            if status is not None:
                items = [r for r in items if r.get("status") == status]
            items.sort(key=lambda r: (float(r.get("created_at") or 0.0), str(r.get("run_id") or "")))
            return copy.deepcopy(items[offset_val : offset_val + limit_val])

    def save_checkpoint(self, run_id: str, checkpoint: Mapping[str, Any]) -> dict[str, Any]:
        self._require_writable("save_checkpoint")
        validated = validate_storage_id(run_id, "run_id")
        if not isinstance(checkpoint, Mapping):
            raise StorageValidationError("checkpoint must be a mapping")
        payload = copy.deepcopy(dict(checkpoint))
        payload.setdefault("version", CHECKPOINT_VERSION)
        payload.setdefault("schema_id", "vulix.checkpoint")
        payload.setdefault("schema_version", payload["version"])
        report = self._migrator.migrate(payload, "vulix.checkpoint")
        migrated = report.payload
        encoded = _encode_json_bytes(migrated)
        with self._lock:
            old_sz = _file_size_or_zero(self.base_dir / self._CHECKPOINTS_DIR / f"{validated}.json")
            self._check_quota(len(encoded) - old_sz)
            atomic_write_bytes(
                self.base_dir,
                (self._CHECKPOINTS_DIR, f"{validated}.json"),
                encoded,
            )
            return copy.deepcopy(migrated)

    def load_checkpoint(
        self, run_id: str, *, allow_readonly_fallback: bool = True
    ) -> dict[str, Any] | None:
        validated = validate_storage_id(run_id, "run_id")
        with self._lock:
            try:
                raw = open_confined_read(self.base_dir, self._CHECKPOINTS_DIR, f"{validated}.json")
            except FileNotFoundError:
                return None
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise StorageIntegrityError(f"corrupted checkpoint: {validated}") from exc
            if not isinstance(payload, dict):
                raise StorageIntegrityError(f"checkpoint is not a JSON object: {validated}")
            report = self._migrator.migrate(
                payload,
                "vulix.checkpoint",
                allow_readonly_fallback=allow_readonly_fallback,
            )
            return copy.deepcopy(report.payload)

    def delete_run(self, run_id: str) -> bool:
        self._require_writable("delete_run")
        validated = validate_storage_id(run_id, "run_id")
        with self._lock:
            deleted = unlink_confined(self.base_dir, self._RUNS_DIR, f"{validated}.json")
            unlink_confined(self.base_dir, self._CHECKPOINTS_DIR, f"{validated}.json")
            idx = self._load_index_unlocked()
            if validated in idx:
                idx.pop(validated, None)
                self._write_index_unlocked(idx)
                deleted = True
            return deleted

    def prune_expired(
        self, *, now: float | None = None, dry_run: bool = False
    ) -> dict[str, Any]:
        if not dry_run:
            self._require_writable("prune_expired")
        now_val = time.time() if now is None else validate_finite_number(now, "now", min_value=0.0)
        with self._lock:
            idx = self._load_index_unlocked()
            expired_ids: list[str] = []
            for run_id, summary in idx.items():
                ret = summary.get("retention_seconds")
                created = summary.get("created_at")
                if ret is None or created is None:
                    continue
                if float(created) + float(ret) <= now_val:
                    expired_ids.append(run_id)
            expired_ids.sort()
            if not dry_run:
                for run_id in expired_ids:
                    self.delete_run(run_id)
            return {
                "dry_run": bool(dry_run),
                "expired_count": len(expired_ids),
                "expired_run_ids": expired_ids,
            }

    def rebuild_index(self) -> dict[str, Any]:
        self._require_writable("rebuild_index")
        with self._lock:
            runs = self._scan_canonical_runs_unlocked()
            self._write_index_unlocked(runs)
            return {"rebuilt_count": len(runs), "run_ids": sorted(runs.keys())}

    def backup_to(self, dest_dir: str | os.PathLike[str]) -> dict[str, Any]:
        dest = Path(dest_dir)
        dest_fd = _open_root_dir_fd(dest, create=True)
        os.close(dest_fd)
        with self._lock:
            copied = 0
            for sub in (self._RUNS_DIR, self._CHECKPOINTS_DIR):
                src_sub = self.base_dir / sub
                if not src_sub.exists():
                    continue
                _ensure_not_symlink(src_sub)
                for entry in sorted(src_sub.iterdir()):
                    if not entry.name.endswith(".json") or entry.name.startswith(".tmp-"):
                        continue
                    raw = open_confined_read(self.base_dir, sub, entry.name)
                    atomic_write_bytes(dest, (sub, entry.name), raw)
                    copied += 1
            return {"dest_dir": str(dest), "files_copied": copied}

    def restore_from(self, src_dir: str | os.PathLike[str]) -> dict[str, Any]:
        self._require_writable("restore_from")
        src = Path(src_dir)
        try:
            src_fd = _open_root_dir_fd(src, create=False)
            os.close(src_fd)
        except FileNotFoundError as exc:
            raise StorageValidationError("backup source directory does not exist") from exc
        with self._lock:
            restored = 0
            for sub in (self._RUNS_DIR, self._CHECKPOINTS_DIR):
                src_sub = src / sub
                if not src_sub.exists():
                    continue
                _ensure_not_symlink(src_sub)
                for entry in sorted(src_sub.iterdir()):
                    if not entry.name.endswith(".json") or entry.name.startswith(".tmp-"):
                        continue
                    raw = open_confined_read(src, sub, entry.name)
                    atomic_write_bytes(self.base_dir, (sub, entry.name), raw)
                    restored += 1
            rebuilt = self.rebuild_index()
            return {"files_restored": restored, "rebuilt_count": rebuilt["rebuilt_count"]}

    def migrate_legacy_scan_dir(
        self,
        legacy_dir: str | os.PathLike[str],
        *,
        project_id: str,
        inspection_id: str,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        if not dry_run:
            self._require_writable("migrate_legacy_scan_dir")
        validate_storage_id(project_id, "project_id")
        validate_storage_id(inspection_id, "inspection_id")
        src = Path(legacy_dir)
        try:
            src_fd = _open_root_dir_fd(src, create=False)
            os.close(src_fd)
        except FileNotFoundError as exc:
            raise StorageValidationError("legacy_dir must be an existing directory") from exc

        scan_id = validate_storage_id(src.name, "scan_id")
        run_id = validate_storage_id(f"legacy-{scan_id}", "run_id")

        cp_file = src / CHECKPOINT_FILENAME
        has_checkpoint = cp_file.exists() or os.path.islink(cp_file)
        cp_payload: dict[str, Any] | None = None
        if has_checkpoint:
            raw_cp = open_confined_read(src, CHECKPOINT_FILENAME)
            try:
                cp_payload = json.loads(raw_cp.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise StorageIntegrityError("legacy checkpoint is invalid JSON") from exc
            if not isinstance(cp_payload, dict):
                raise StorageIntegrityError("legacy checkpoint must be a JSON object")

        with self._lock:
            existing = self.get_run(run_id)
            if existing is not None:
                return {
                    "status": "already_migrated",
                    "dry_run": bool(dry_run),
                    "run_id": run_id,
                    "scan_id": scan_id,
                    "has_checkpoint": has_checkpoint,
                }
            if dry_run:
                return {
                    "status": "would_migrate",
                    "dry_run": True,
                    "run_id": run_id,
                    "scan_id": scan_id,
                    "has_checkpoint": has_checkpoint,
                }

            prev_idx = copy.deepcopy(self._load_index_unlocked())
            try:
                self.save_run({
                    "project_id": project_id,
                    "inspection_id": inspection_id,
                    "scan_id": scan_id,
                    "run_id": run_id,
                    "status": "migrated",
                    "legacy_source": src.name,
                })
                if cp_payload is not None:
                    self.save_checkpoint(run_id, cp_payload)
            except Exception:
                try:
                    unlink_confined(self.base_dir, self._RUNS_DIR, f"{run_id}.json")
                except Exception:
                    pass
                try:
                    unlink_confined(self.base_dir, self._CHECKPOINTS_DIR, f"{run_id}.json")
                except Exception:
                    pass
                try:
                    self._write_index_unlocked(prev_idx)
                except Exception:
                    pass
                raise

            return {
                "status": "migrated",
                "dry_run": False,
                "run_id": run_id,
                "scan_id": scan_id,
                "has_checkpoint": has_checkpoint,
            }


# ---------------------------------------------------------------------------
# FileArtifactStore
# ---------------------------------------------------------------------------


class FileArtifactStore(_BaseFileStore):
    """Content-addressed ArtifactStore with mandatory SHA-256 verification."""

    _OBJECTS_DIR = "objects"
    _META_DIR = "meta"
    _INDEX_FILE = "index.json"

    def _scan_canonical_meta_unlocked(self) -> dict[str, dict[str, Any]]:
        items: dict[str, dict[str, Any]] = {}
        meta_dir = self.base_dir / self._META_DIR
        if not meta_dir.exists():
            return items
        _ensure_not_symlink(meta_dir)
        for entry in sorted(meta_dir.iterdir()):
            if not entry.name.endswith(".json") or entry.name.startswith(".tmp-"):
                continue
            try:
                raw = open_confined_read(self.base_dir, self._META_DIR, entry.name)
                meta = json.loads(raw.decode("utf-8"))
                if isinstance(meta, dict) and isinstance(meta.get("sha256"), str):
                    items[meta["sha256"]] = meta
            except (OSError, json.JSONDecodeError, UnicodeDecodeError, StorageConfinementError):
                continue
        return items

    def _load_index_unlocked(self) -> dict[str, dict[str, Any]]:
        try:
            raw = open_confined_read(self.base_dir, self._INDEX_FILE)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("artifacts"), dict):
                return data["artifacts"]
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, OSError):
            pass
        return self._scan_canonical_meta_unlocked()

    def _write_index_unlocked(self, artifacts: Mapping[str, dict[str, Any]]) -> None:
        atomic_write_json(
            self.base_dir,
            (self._INDEX_FILE,),
            {"version": 1, "artifacts": dict(artifacts)},
        )

    def put_artifact(
        self,
        data: bytes | Mapping[str, Any],
        *,
        content_type: str = "application/octet-stream",
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._require_writable("put_artifact")
        if isinstance(data, Mapping):
            raw_bytes = _encode_json_bytes(data, indent=None)
            resolved_ct = "application/json" if content_type == "application/octet-stream" else content_type
        elif isinstance(data, (bytes, bytearray)):
            raw_bytes = bytes(data)
            resolved_ct = content_type
        else:
            raise StorageValidationError("artifact data must be bytes or a mapping")
        if not isinstance(resolved_ct, str) or not resolved_ct.strip():
            raise StorageValidationError("content_type must be a non-empty string")
        digest = hashlib.sha256(raw_bytes).hexdigest()

        meta = {
            "sha256": digest,
            "size_bytes": len(raw_bytes),
            "content_type": resolved_ct.strip(),
            "created_at": time.time(),
            "metadata": copy.deepcopy(dict(metadata)) if metadata else {},
        }
        meta_encoded = _encode_json_bytes(meta)

        with self._lock:
            blob_path = confine_path(self.base_dir, self._OBJECTS_DIR, f"{digest}.blob")
            deduplicated = blob_path.exists()
            idx = self._load_index_unlocked()
            idx[digest] = meta
            idx_encoded = _encode_json_bytes({"version": 1, "artifacts": idx})

            blob_delta = 0 if deduplicated else len(raw_bytes)
            old_meta_sz = _file_size_or_zero(self.base_dir / self._META_DIR / f"{digest}.json")
            old_idx_sz = _file_size_or_zero(self.base_dir / self._INDEX_FILE)
            total_delta = (
                blob_delta
                + (len(meta_encoded) - old_meta_sz)
                + (len(idx_encoded) - old_idx_sz)
            )
            self._check_quota(total_delta)

            if not deduplicated:
                atomic_write_bytes(self.base_dir, (self._OBJECTS_DIR, f"{digest}.blob"), raw_bytes)
            atomic_write_bytes(self.base_dir, (self._META_DIR, f"{digest}.json"), meta_encoded)
            self._write_index_unlocked(idx)
            result = copy.deepcopy(meta)
            result["deduplicated"] = deduplicated
            return result

    def get_artifact(self, sha256: str) -> bytes | None:
        digest = validate_sha256(sha256)
        with self._lock:
            try:
                raw = open_confined_read(self.base_dir, self._OBJECTS_DIR, f"{digest}.blob")
            except FileNotFoundError:
                return None
            actual = hashlib.sha256(raw).hexdigest()
            if actual != digest:
                raise StorageIntegrityError(
                    f"artifact integrity mismatch: expected {digest}, got {actual}"
                )
            return raw

    def verify_artifact(self, sha256: str) -> bool:
        digest = validate_sha256(sha256)
        try:
            data = self.get_artifact(digest)
        except StorageIntegrityError:
            return False
        return data is not None

    def list_artifacts(self, *, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        limit_val = validate_non_bool_int(limit, "limit", min_value=0)
        offset_val = validate_non_bool_int(offset, "offset", min_value=0)
        with self._lock:
            idx = self._load_index_unlocked()
            items = sorted(
                idx.values(),
                key=lambda m: (float(m.get("created_at") or 0.0), str(m.get("sha256") or "")),
            )
            return copy.deepcopy(items[offset_val : offset_val + limit_val])

    def delete_artifact(self, sha256: str) -> bool:
        self._require_writable("delete_artifact")
        digest = validate_sha256(sha256)
        with self._lock:
            deleted = unlink_confined(self.base_dir, self._OBJECTS_DIR, f"{digest}.blob")
            deleted = unlink_confined(self.base_dir, self._META_DIR, f"{digest}.json") or deleted
            idx = self._load_index_unlocked()
            if digest in idx:
                idx.pop(digest, None)
                self._write_index_unlocked(idx)
                deleted = True
            return deleted

    def prune_unreferenced(
        self, referenced_hashes: Iterable[str], *, dry_run: bool = False
    ) -> dict[str, Any]:
        if not dry_run:
            self._require_writable("prune_unreferenced")
        referenced = {validate_sha256(h, "referenced_hash") for h in referenced_hashes}
        with self._lock:
            idx = self._load_index_unlocked()
            unreferenced = sorted(h for h in idx.keys() if h not in referenced)
            if not dry_run:
                for digest in unreferenced:
                    self.delete_artifact(digest)
            return {
                "dry_run": bool(dry_run),
                "pruned_count": len(unreferenced),
                "pruned_hashes": unreferenced,
            }

    def rebuild_index(self) -> dict[str, Any]:
        self._require_writable("rebuild_index")
        with self._lock:
            artifacts = self._scan_canonical_meta_unlocked()
            self._write_index_unlocked(artifacts)
            return {"rebuilt_count": len(artifacts)}


# ---------------------------------------------------------------------------
# FileKnowledgeStore
# ---------------------------------------------------------------------------


class FileKnowledgeStore(_BaseFileStore):
    """Structured observation/knowledge/experience store keyed by record_id & scope_key."""

    _RECORDS_DIR = "records"
    _INDEX_FILE = "index.json"

    def _scan_canonical_unlocked(self) -> dict[str, dict[str, Any]]:
        records: dict[str, dict[str, Any]] = {}
        rec_dir = self.base_dir / self._RECORDS_DIR
        if not rec_dir.exists():
            return records
        _ensure_not_symlink(rec_dir)
        for entry in sorted(rec_dir.iterdir()):
            if not entry.name.endswith(".json") or entry.name.startswith(".tmp-"):
                continue
            try:
                raw = open_confined_read(self.base_dir, self._RECORDS_DIR, entry.name)
                rec = json.loads(raw.decode("utf-8"))
                if isinstance(rec, dict) and isinstance(rec.get("record_id"), str):
                    records[rec["record_id"]] = {
                        "record_id": rec["record_id"],
                        "scope_key": rec.get("scope_key"),
                        "created_at": rec.get("created_at"),
                        "retention_seconds": rec.get("retention_seconds"),
                    }
            except (OSError, json.JSONDecodeError, UnicodeDecodeError, StorageConfinementError):
                continue
        return records

    def _load_index_unlocked(self) -> dict[str, dict[str, Any]]:
        try:
            raw = open_confined_read(self.base_dir, self._INDEX_FILE)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("records"), dict):
                return data["records"]
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, OSError):
            pass
        return self._scan_canonical_unlocked()

    def _write_index_unlocked(self, records: Mapping[str, dict[str, Any]]) -> None:
        atomic_write_json(
            self.base_dir,
            (self._INDEX_FILE,),
            {"version": 1, "records": dict(records)},
        )

    def put_record(
        self,
        record_id: str,
        scope_key: str,
        payload: Mapping[str, Any],
        *,
        retention_seconds: float | None = None,
    ) -> dict[str, Any]:
        self._require_writable("put_record")
        rid = validate_storage_id(record_id, "record_id")
        if not isinstance(scope_key, str) or not scope_key.strip():
            raise StorageValidationError("scope_key must be a non-empty string")
        if not isinstance(payload, Mapping):
            raise StorageValidationError("payload must be a mapping")
        ret_val: float | None = None
        if retention_seconds is not None:
            ret_val = validate_finite_number(
                retention_seconds, "retention_seconds", min_value=0.0, strict_min=True
            )
        record = {
            "record_id": rid,
            "scope_key": scope_key.strip(),
            "payload": copy.deepcopy(dict(payload)),
            "created_at": time.time(),
            "retention_seconds": ret_val,
        }
        encoded = _encode_json_bytes(record)
        with self._lock:
            idx = self._load_index_unlocked()
            idx[rid] = {
                "record_id": rid,
                "scope_key": record["scope_key"],
                "created_at": record["created_at"],
                "retention_seconds": ret_val,
            }
            idx_encoded = _encode_json_bytes({"version": 1, "records": idx})
            old_rec_sz = _file_size_or_zero(self.base_dir / self._RECORDS_DIR / f"{rid}.json")
            old_idx_sz = _file_size_or_zero(self.base_dir / self._INDEX_FILE)
            delta = (len(encoded) - old_rec_sz) + (len(idx_encoded) - old_idx_sz)
            self._check_quota(delta)
            atomic_write_bytes(self.base_dir, (self._RECORDS_DIR, f"{rid}.json"), encoded)
            self._write_index_unlocked(idx)
            return copy.deepcopy(record)

    def get_record(self, record_id: str) -> dict[str, Any] | None:
        rid = validate_storage_id(record_id, "record_id")
        with self._lock:
            try:
                raw = open_confined_read(self.base_dir, self._RECORDS_DIR, f"{rid}.json")
            except FileNotFoundError:
                return None
            try:
                data = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise StorageIntegrityError(f"corrupted knowledge record: {rid}") from exc
            if not isinstance(data, dict):
                raise StorageIntegrityError(f"knowledge record is not a JSON object: {rid}")
            return data

    def query_records(
        self,
        *,
        scope_key: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        limit_val = validate_non_bool_int(limit, "limit", min_value=0)
        offset_val = validate_non_bool_int(offset, "offset", min_value=0)
        with self._lock:
            idx = self._load_index_unlocked()
            items = list(idx.values())
            if scope_key is not None:
                items = [r for r in items if r.get("scope_key") == scope_key]
            items.sort(key=lambda r: (float(r.get("created_at") or 0.0), str(r.get("record_id") or "")))
            sliced = items[offset_val : offset_val + limit_val]
            results: list[dict[str, Any]] = []
            for item in sliced:
                full = self.get_record(str(item["record_id"]))
                if full is not None:
                    results.append(full)
            return results

    def delete_record(self, record_id: str) -> bool:
        self._require_writable("delete_record")
        rid = validate_storage_id(record_id, "record_id")
        with self._lock:
            deleted = unlink_confined(self.base_dir, self._RECORDS_DIR, f"{rid}.json")
            idx = self._load_index_unlocked()
            if rid in idx:
                idx.pop(rid, None)
                self._write_index_unlocked(idx)
                deleted = True
            return deleted

    def prune_expired(
        self, *, now: float | None = None, dry_run: bool = False
    ) -> dict[str, Any]:
        if not dry_run:
            self._require_writable("prune_expired")
        now_val = time.time() if now is None else validate_finite_number(now, "now", min_value=0.0)
        with self._lock:
            idx = self._load_index_unlocked()
            expired_ids: list[str] = []
            for rid, summary in idx.items():
                ret = summary.get("retention_seconds")
                created = summary.get("created_at")
                if ret is None or created is None:
                    continue
                if float(created) + float(ret) <= now_val:
                    expired_ids.append(rid)
            expired_ids.sort()
            if not dry_run:
                for rid in expired_ids:
                    self.delete_record(rid)
            return {
                "dry_run": bool(dry_run),
                "expired_count": len(expired_ids),
                "expired_record_ids": expired_ids,
            }


# ---------------------------------------------------------------------------
# FileTrafficStore
# ---------------------------------------------------------------------------


class FileTrafficStore(_BaseFileStore):
    """HTTP traffic/summary store with explicit consent gate and secret redaction."""

    _ENTRIES_DIR = "entries"
    _INDEX_FILE = "index.json"

    def __init__(
        self,
        base_dir: str | os.PathLike[str],
        *,
        read_only: bool = False,
        max_total_bytes: int | None = None,
    ) -> None:
        super().__init__(base_dir, read_only=read_only, max_total_bytes=max_total_bytes)
        self._seq = 0

    def _scan_canonical_unlocked(self) -> dict[str, dict[str, Any]]:
        entries: dict[str, dict[str, Any]] = {}
        ent_dir = self.base_dir / self._ENTRIES_DIR
        if not ent_dir.exists():
            return entries
        _ensure_not_symlink(ent_dir)
        for entry in sorted(ent_dir.iterdir()):
            if not entry.name.endswith(".json") or entry.name.startswith(".tmp-"):
                continue
            try:
                raw = open_confined_read(self.base_dir, self._ENTRIES_DIR, entry.name)
                rec = json.loads(raw.decode("utf-8"))
                if isinstance(rec, dict) and isinstance(rec.get("entry_id"), str):
                    entries[rec["entry_id"]] = self._index_summary(rec)
            except (OSError, json.JSONDecodeError, UnicodeDecodeError, StorageConfinementError):
                continue
        return entries

    @staticmethod
    def _index_summary(rec: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "entry_id": rec.get("entry_id"),
            "scan_id": rec.get("scan_id"),
            "url": rec.get("url"),
            "status_code": rec.get("status_code"),
            "created_at": rec.get("created_at"),
            "retention_seconds": rec.get("retention_seconds"),
            "has_raw": rec.get("has_raw", False),
        }

    def _load_index_unlocked(self) -> dict[str, dict[str, Any]]:
        try:
            raw = open_confined_read(self.base_dir, self._INDEX_FILE)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("entries"), dict):
                return data["entries"]
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError, OSError):
            pass
        return self._scan_canonical_unlocked()

    def _write_index_unlocked(self, entries: Mapping[str, dict[str, Any]]) -> None:
        atomic_write_json(
            self.base_dir,
            (self._INDEX_FILE,),
            {"version": 1, "entries": dict(entries)},
        )

    def append_entry(
        self,
        entry: Mapping[str, Any],
        *,
        raw_storage_consented: bool = False,
        retention_seconds: float | None = None,
    ) -> dict[str, Any]:
        self._require_writable("append_entry")
        if not isinstance(entry, Mapping):
            raise StorageValidationError("traffic entry must be a mapping")
        # Validate original payload strictly before redaction so circular refs/NaN/Inf fail closed.
        _encode_json_bytes(entry, indent=None)
        scan_id = validate_storage_id(entry.get("scan_id"), "scan_id")
        raw_url = entry.get("url", "")
        if not isinstance(raw_url, str):
            raise StorageValidationError("url must be a string")
        status_code = entry.get("status_code")
        if status_code is not None:
            status_code = validate_non_bool_int(status_code, "status_code", min_value=0, max_value=999)

        has_raw = any(entry.get(k) is not None for k in _RAW_TRAFFIC_FIELDS)
        if has_raw:
            if raw_storage_consented is not True:
                raise StorageConsentError(
                    "raw HTTP traffic persistence requires raw_storage_consented=True"
                )
            if retention_seconds is None:
                raise StorageConsentError(
                    "raw HTTP traffic persistence requires mandatory retention_seconds > 0"
                )

        ret_val: float | None = None
        if retention_seconds is not None:
            ret_val = validate_finite_number(
                retention_seconds, "retention_seconds", min_value=0.0, strict_min=True
            )

        safe_url = redact_url_secrets(raw_url)
        redacted = redact_secrets(dict(entry))
        with self._lock:
            self._seq += 1
            raw_eid = entry.get("entry_id")
            if raw_eid is not None:
                entry_id = validate_storage_id(raw_eid, "entry_id")
            else:
                entry_id = f"tr-{int(time.time() * 1000)}-{self._seq:06d}"

            record = {
                **redacted,
                "entry_id": entry_id,
                "scan_id": scan_id,
                "url": safe_url,
                "status_code": status_code,
                "has_raw": has_raw,
                "redacted": True,
                "raw_storage_consented": bool(raw_storage_consented) if has_raw else False,
                "retention_seconds": ret_val,
                "created_at": time.time(),
            }
            encoded = _encode_json_bytes(record)
            idx = self._load_index_unlocked()
            idx[entry_id] = self._index_summary(record)
            idx_encoded = _encode_json_bytes({"version": 1, "entries": idx})
            old_ent_sz = _file_size_or_zero(self.base_dir / self._ENTRIES_DIR / f"{entry_id}.json")
            old_idx_sz = _file_size_or_zero(self.base_dir / self._INDEX_FILE)
            delta = (len(encoded) - old_ent_sz) + (len(idx_encoded) - old_idx_sz)
            self._check_quota(delta)
            atomic_write_bytes(self.base_dir, (self._ENTRIES_DIR, f"{entry_id}.json"), encoded)
            self._write_index_unlocked(idx)
            return copy.deepcopy(record)

    def query_entries(
        self,
        *,
        scan_id: str | None = None,
        url_prefix: str | None = None,
        status_code: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        limit_val = validate_non_bool_int(limit, "limit", min_value=0)
        offset_val = validate_non_bool_int(offset, "offset", min_value=0)
        if scan_id is not None:
            validate_storage_id(scan_id, "scan_id")
        if status_code is not None:
            validate_non_bool_int(status_code, "status_code", min_value=0, max_value=999)
        with self._lock:
            idx = self._load_index_unlocked()
            items = list(idx.values())
            if scan_id is not None:
                items = [e for e in items if e.get("scan_id") == scan_id]
            if url_prefix is not None:
                items = [e for e in items if str(e.get("url") or "").startswith(url_prefix)]
            if status_code is not None:
                items = [e for e in items if e.get("status_code") == status_code]
            items.sort(key=lambda e: (float(e.get("created_at") or 0.0), str(e.get("entry_id") or "")))
            sliced = items[offset_val : offset_val + limit_val]
            results: list[dict[str, Any]] = []
            for item in sliced:
                eid = str(item["entry_id"])
                try:
                    raw = open_confined_read(self.base_dir, self._ENTRIES_DIR, f"{eid}.json")
                    results.append(json.loads(raw.decode("utf-8")))
                except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
                    continue
            return results

    def prune_expired(
        self, *, now: float | None = None, dry_run: bool = False
    ) -> dict[str, Any]:
        if not dry_run:
            self._require_writable("prune_expired")
        now_val = time.time() if now is None else validate_finite_number(now, "now", min_value=0.0)
        with self._lock:
            idx = self._load_index_unlocked()
            expired_ids: list[str] = []
            for eid, summary in idx.items():
                ret = summary.get("retention_seconds")
                created = summary.get("created_at")
                if ret is None or created is None:
                    continue
                if float(created) + float(ret) <= now_val:
                    expired_ids.append(eid)
            expired_ids.sort()
            if not dry_run:
                for eid in expired_ids:
                    unlink_confined(self.base_dir, self._ENTRIES_DIR, f"{eid}.json")
                    idx.pop(eid, None)
                self._write_index_unlocked(idx)
            return {
                "dry_run": bool(dry_run),
                "expired_count": len(expired_ids),
                "expired_entry_ids": expired_ids,
            }

    def delete_for_scan(self, scan_id: str) -> int:
        self._require_writable("delete_for_scan")
        sid = validate_storage_id(scan_id, "scan_id")
        with self._lock:
            idx = self._load_index_unlocked()
            to_delete = [eid for eid, s in idx.items() if s.get("scan_id") == sid]
            for eid in to_delete:
                unlink_confined(self.base_dir, self._ENTRIES_DIR, f"{eid}.json")
                idx.pop(eid, None)
            if to_delete:
                self._write_index_unlocked(idx)
            return len(to_delete)

    def prune_to_max_bytes(
        self, max_bytes: int, *, dry_run: bool = False
    ) -> dict[str, Any]:
        """総容量上限を超過した古いトラフィック記録を古い順に整理し、件数を明示返却する。"""
        if not dry_run:
            self._require_writable("prune_to_max_bytes")
        cap = validate_non_bool_int(max_bytes, "max_bytes", min_value=0)
        with self._lock:
            current_bytes = _dir_size_bytes(self.base_dir)
            if cap <= 0 or current_bytes <= cap:
                return {
                    "dry_run": bool(dry_run),
                    "pruned_count": 0,
                    "pruned_entry_ids": [],
                    "remaining_bytes": current_bytes,
                }
            idx = self._load_index_unlocked()
            ordered = sorted(
                idx.values(),
                key=lambda e: (float(e.get("created_at") or 0.0), str(e.get("entry_id") or "")),
            )
            pruned_ids: list[str] = []
            projected_bytes = current_bytes
            for item in ordered:
                if projected_bytes <= cap:
                    break
                eid = str(item.get("entry_id") or "")
                if not eid:
                    continue
                sz = _file_size_or_zero(self.base_dir / self._ENTRIES_DIR / f"{eid}.json")
                pruned_ids.append(eid)
                projected_bytes = max(0, projected_bytes - sz)
            if not dry_run and pruned_ids:
                for eid in pruned_ids:
                    unlink_confined(self.base_dir, self._ENTRIES_DIR, f"{eid}.json")
                    idx.pop(eid, None)
                self._write_index_unlocked(idx)
                projected_bytes = _dir_size_bytes(self.base_dir)
            return {
                "dry_run": bool(dry_run),
                "pruned_count": len(pruned_ids),
                "pruned_entry_ids": pruned_ids,
                "remaining_bytes": projected_bytes,
            }


# ---------------------------------------------------------------------------
# RetentionPolicy & StorageBundle
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RetentionPolicy:
    """保持上限と配信バッファ上限を表す純粋データモデル（後方互換 dict.get 読取）。"""

    retention_days: float = 0.0
    retention_max_scans: int = 0
    retention_max_bytes: int = 0
    ws_queue_limit: int = 256
    event_history_limit: int = 1000
    ws_send_timeout_seconds: float = 2.0

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None = None) -> "RetentionPolicy":
        src = raw if isinstance(raw, Mapping) else {}

        def _nonneg_float(key: str, default: float, *, low: float = 0.0, high: float | None = None) -> float:
            val = src.get(key, default)
            if isinstance(val, bool) or val is None or val == "":
                return default
            try:
                num = float(val)
            except (TypeError, ValueError):
                return default
            if not math.isfinite(num) or num < low:
                return default
            if high is not None and num > high:
                return high
            return num

        def _clamped_int(key: str, default: int, *, low: int = 0, high: int | None = None) -> int:
            val = src.get(key, default)
            if isinstance(val, bool) or val is None or val == "":
                return default
            try:
                num = int(val)
            except (TypeError, ValueError):
                return default
            if num < low:
                return low
            if high is not None and num > high:
                return high
            return num

        return cls(
            retention_days=_nonneg_float("retention_days", 0.0, low=0.0, high=36500.0),
            retention_max_scans=_clamped_int("retention_max_scans", 0, low=0, high=100000),
            retention_max_bytes=_clamped_int("retention_max_bytes", 0, low=0),
            ws_queue_limit=_clamped_int("ws_queue_limit", 256, low=16, high=4096),
            event_history_limit=_clamped_int("event_history_limit", 1000, low=100, high=20000),
            ws_send_timeout_seconds=_nonneg_float("ws_send_timeout_seconds", 2.0, low=0.2, high=30.0),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "retention_days": self.retention_days,
            "retention_max_scans": self.retention_max_scans,
            "retention_max_bytes": self.retention_max_bytes,
            "ws_queue_limit": self.ws_queue_limit,
            "event_history_limit": self.event_history_limit,
            "ws_send_timeout_seconds": self.ws_send_timeout_seconds,
        }


@dataclass
class StorageBundle:
    """Cohesive bundle of all 4 storage ports rooted under a single base_dir."""

    runs: FileRunStore
    artifacts: FileArtifactStore
    knowledge: FileKnowledgeStore
    traffic: FileTrafficStore

    @classmethod
    def from_base_dir(
        cls,
        base_dir: str | os.PathLike[str],
        *,
        read_only: bool = False,
        max_total_bytes: int | None = None,
    ) -> "StorageBundle":
        root = Path(base_dir)
        return cls(
            runs=FileRunStore(root / "runs_store", read_only=read_only, max_total_bytes=max_total_bytes),
            artifacts=FileArtifactStore(root / "artifacts_store", read_only=read_only, max_total_bytes=max_total_bytes),
            knowledge=FileKnowledgeStore(root / "knowledge_store", read_only=read_only, max_total_bytes=max_total_bytes),
            traffic=FileTrafficStore(root / "traffic_store", read_only=read_only, max_total_bytes=max_total_bytes),
        )

    @classmethod
    def from_state_paths(
        cls,
        *,
        read_only: bool = False,
        max_total_bytes: int | None = None,
        **state_kw: Any,
    ) -> "StorageBundle":
        """state_paths.storage_root_dir() に統合された StorageBundle を構築する。"""
        from wscan.state_paths import storage_root_dir

        return cls.from_base_dir(
            storage_root_dir(**state_kw),
            read_only=read_only,
            max_total_bytes=max_total_bytes,
        )

    def enforce_retention(
        self,
        policy: RetentionPolicy,
        *,
        now: float | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """期限切れ削除と総容量上限の整理を一括適用し、削除件数を返す。"""
        traffic_expired = self.traffic.prune_expired(now=now, dry_run=dry_run)
        knowledge_expired = self.knowledge.prune_expired(now=now, dry_run=dry_run)
        traffic_bytes = (
            self.traffic.prune_to_max_bytes(policy.retention_max_bytes, dry_run=dry_run)
            if policy.retention_max_bytes > 0
            else {"dry_run": bool(dry_run), "pruned_count": 0, "pruned_entry_ids": [], "remaining_bytes": _dir_size_bytes(self.traffic.base_dir)}
        )
        return {
            "dry_run": bool(dry_run),
            "traffic_expired": traffic_expired,
            "knowledge_expired": knowledge_expired,
            "traffic_bytes_pruned": traffic_bytes,
        }


def measure_file_backend_profile(
    bundle: StorageBundle,
    *,
    num_runs: int = 10,
    num_artifacts: int = 10,
    num_traffic: int = 20,
) -> dict[str, Any]:
    """Measure deterministic file-backend latency/size metrics and switch criteria."""
    n_runs = validate_non_bool_int(num_runs, "num_runs", min_value=1)
    n_artifacts = validate_non_bool_int(num_artifacts, "num_artifacts", min_value=1)
    n_traffic = validate_non_bool_int(num_traffic, "num_traffic", min_value=1)

    t0 = time.perf_counter()
    for i in range(n_runs):
        bundle.runs.save_run({
            "project_id": "bench-proj",
            "inspection_id": "bench-insp",
            "scan_id": f"bench-scan-{i}",
            "run_id": f"bench-r-{i}",
            "status": "completed",
        })
    runs_write_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    for i in range(n_artifacts):
        bundle.artifacts.put_artifact(
            f"benchmark-artifact-payload-{i}".encode("utf-8"),
            content_type="text/plain",
        )
    artifacts_write_ms = (time.perf_counter() - t1) * 1000.0

    t2 = time.perf_counter()
    for i in range(n_traffic):
        bundle.traffic.append_entry(
            {
                "scan_id": "bench-scan-0",
                "url": f"https://example.invalid/item/{i}",
                "status_code": 200,
            }
        )
    traffic_write_ms = (time.perf_counter() - t2) * 1000.0

    t3 = time.perf_counter()
    bundle.runs.list_runs(limit=n_runs)
    runs_list_ms = (time.perf_counter() - t3) * 1000.0

    total_bytes = (
        _dir_size_bytes(bundle.runs.base_dir)
        + _dir_size_bytes(bundle.artifacts.base_dir)
        + _dir_size_bytes(bundle.knowledge.base_dir)
        + _dir_size_bytes(bundle.traffic.base_dir)
    )

    thresholds = {
        "sqlite_wal_min_runs": 1000,
        "sqlite_wal_min_traffic_entries": 10000,
        "sqlite_wal_list_latency_ms": 50.0,
        "object_store_min_artifact_bytes": 1_073_741_824,  # 1 GiB
    }
    recommend_sqlite = (
        n_runs >= thresholds["sqlite_wal_min_runs"]
        or n_traffic >= thresholds["sqlite_wal_min_traffic_entries"]
        or runs_list_ms >= thresholds["sqlite_wal_list_latency_ms"]
    )
    recommended_backend = "sqlite_wal" if recommend_sqlite else "file"

    return {
        "counts": {
            "runs": n_runs,
            "artifacts": n_artifacts,
            "traffic": n_traffic,
        },
        "latency_ms": {
            "runs_write_total": round(runs_write_ms, 3),
            "runs_write_per_op": round(runs_write_ms / n_runs, 3),
            "artifacts_write_total": round(artifacts_write_ms, 3),
            "artifacts_write_per_op": round(artifacts_write_ms / n_artifacts, 3),
            "traffic_write_total": round(traffic_write_ms, 3),
            "traffic_write_per_op": round(traffic_write_ms / n_traffic, 3),
            "runs_list": round(runs_list_ms, 3),
        },
        "total_bytes": total_bytes,
        "thresholds": thresholds,
        "recommended_backend": recommended_backend,
    }
