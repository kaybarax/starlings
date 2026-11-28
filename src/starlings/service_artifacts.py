"""Immutable, authority-fenced result artifacts for the service boundary.

Artifacts are canonical JSON envelopes stored by content digest beside the
trusted state database. The service, never the client, selects storage paths
and authority scope. Reads return bounded byte pages and do not invoke owners.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
from collections.abc import Mapping


SCHEMA_VERSION = 1
LEGACY_COOPERATIVE = "legacy_cooperative"
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
MAX_PAGE_BYTES = 32 * 1024
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_KIND = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_RESOURCE = re.compile(r"^[A-Za-z0-9_.:-]{1,256}$")
_SCOPE = re.compile(r"^sha256:[0-9a-f]{64}$")
_FIELDS = frozenset({"schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength"})


class ArtifactError(ValueError):
    """Stable, safe artifact-contract failure."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ArtifactRef:
    schema: int
    profile: str
    kind: str
    resource_id: str
    authority_scope: str
    digest: str
    byte_length: int

    def to_dict(self):
        return {
            "schema": self.schema,
            "profile": self.profile,
            "kind": self.kind,
            "resourceId": self.resource_id,
            "authorityScope": self.authority_scope,
            "digest": self.digest,
            "byteLength": self.byte_length,
        }

    @classmethod
    def parse(cls, value):
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
            raise ArtifactError("artifact_invalid_reference")
        value = dict(value)
        ref = cls(value["schema"], value["profile"], value["kind"], value["resourceId"],
                  value["authorityScope"], value["digest"], value["byteLength"])
        if (type(ref.schema) is not int or ref.schema != SCHEMA_VERSION
                or ref.profile != LEGACY_COOPERATIVE
                or type(ref.kind) is not str or not _KIND.fullmatch(ref.kind)
                or type(ref.resource_id) is not str or not _RESOURCE.fullmatch(ref.resource_id)
                or type(ref.authority_scope) is not str or not _SCOPE.fullmatch(ref.authority_scope)
                or type(ref.digest) is not str or not _DIGEST.fullmatch(ref.digest)
                or type(ref.byte_length) is not int or not 1 <= ref.byte_length <= MAX_ARTIFACT_BYTES):
            raise ArtifactError("artifact_invalid_reference")
        return ref


@dataclass(frozen=True)
class ArtifactPage:
    reference: ArtifactRef
    offset: int
    content_base64: str
    next_cursor: str | None

    def to_dict(self):
        return {
            "reference": self.reference.to_dict(),
            "offset": self.offset,
            "contentBase64": self.content_base64,
            "nextCursor": self.next_cursor,
        }


def _validate_json(value, depth=0):
    if depth > 64:
        raise ArtifactError("artifact_invalid_content")
    if value is None or type(value) in (bool, int, str):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ArtifactError("artifact_invalid_content")
        return
    if type(value) is list:
        for item in value:
            _validate_json(item, depth + 1)
        return
    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise ArtifactError("artifact_invalid_content")
        for item in value.values():
            _validate_json(item, depth + 1)
        return
    raise ArtifactError("artifact_invalid_content")


def _canonical(value):
    _validate_json(value)
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ArtifactError("artifact_invalid_content") from exc


def authority_scope(service, profile=LEGACY_COOPERATIVE):
    """Opaque stable binding from trusted service bootstrap identity."""
    authority = getattr(service, "authority", None)
    context = getattr(service, "authority_context", None)
    mode = getattr(context, "mode", None)
    if authority is None or context is None or mode is None:
        raise ArtifactError("artifact_authority_mismatch")
    payload = {
        "authority": str(authority),
        "deploymentMode": mode.deployment_mode,
        "modeGeneration": mode.generation,
        "modeDigest": mode.digest,
        "profile": profile,
    }
    return "sha256:" + hashlib.sha256(_canonical(payload)).hexdigest()


def artifact_root_for_service(service):
    """Derive a service-private sibling directory; never accepts a request path."""
    store_path = getattr(getattr(service, "context", None), "store", None)
    store_path = getattr(store_path, "path", None)
    if type(store_path) is not str or not store_path or store_path == ":memory:":
        raise ArtifactError("artifact_storage_unavailable")
    path = Path(store_path)
    return path.with_name(path.name + ".artifacts")


def _mkdir_secure(path):
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.lstat()
    except OSError as exc:
        raise ArtifactError("artifact_storage_unavailable") from exc
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o077:
        raise ArtifactError("artifact_storage_unavailable")


def _open_regular(path, flags):
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags | nofollow | cloexec)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            raise ArtifactError("artifact_corrupt")
        return fd
    except ArtifactError:
        raise
    except OSError as exc:
        raise ArtifactError("artifact_not_found") from exc


class ArtifactStore:
    """Content-addressed immutable artifacts with signed, scoped cursors."""

    def __init__(self, root, *, create=False):
        self.root = Path(root)
        self.create = create
        if create:
            _mkdir_secure(self.root)
            self._key = self._load_or_create_key()
        else:
            self._validate_existing_root()
            self._key = self._load_existing_key()

    def _validate_existing_root(self):
        try:
            info = self.root.lstat()
        except OSError as exc:
            raise ArtifactError("artifact_not_found") from exc
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise ArtifactError("artifact_corrupt")

    def _load_existing_key(self):
        key_path = self.root / ".cursor-key"
        fd = _open_regular(key_path, os.O_RDONLY)
        try:
            info = os.fstat(fd)
            if info.st_size != 32 or info.st_mode & 0o077:
                raise ArtifactError("artifact_corrupt")
            key = os.read(fd, 33)
            if len(key) != 32:
                raise ArtifactError("artifact_corrupt")
            return key
        finally:
            os.close(fd)

    def _load_or_create_key(self):
        key_path = self.root / ".cursor-key"
        temporary = self.root / (".cursor-key.tmp-" + secrets.token_hex(16))
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        except OSError as exc:
            raise ArtifactError("artifact_storage_unavailable") from exc
        key = secrets.token_bytes(32)
        try:
            with os.fdopen(fd, "wb", closefd=True) as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, key_path, follow_symlinks=False)
            except FileExistsError:
                return self._load_existing_key()
            return key
        except OSError as exc:
            raise ArtifactError("artifact_storage_unavailable") from exc
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def _blob_path(self, digest):
        if type(digest) is not str or not _DIGEST.fullmatch(digest):
            raise ArtifactError("artifact_invalid_reference")
        return self.root / "sha256" / digest[:2] / digest

    def _prepare_blob_parent(self, path, *, create):
        algorithm_dir = self.root / "sha256"
        if create:
            try:
                algorithm_dir.mkdir(mode=0o700, exist_ok=True)
            except OSError as exc:
                raise ArtifactError("artifact_storage_unavailable") from exc
        try:
            info = algorithm_dir.lstat()
        except OSError as exc:
            raise ArtifactError("artifact_not_found") from exc
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise ArtifactError("artifact_corrupt")
        if create:
            try:
                path.parent.mkdir(mode=0o700, exist_ok=True)
            except OSError as exc:
                raise ArtifactError("artifact_storage_unavailable") from exc
        try:
            info = path.parent.lstat()
        except OSError as exc:
            raise ArtifactError("artifact_not_found") from exc
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise ArtifactError("artifact_corrupt")

    def capture(self, *, profile, kind, resource_id, authority_scope, payload):
        if profile != LEGACY_COOPERATIVE:
            raise ArtifactError("artifact_profile_unsupported")
        if (type(kind) is not str or not _KIND.fullmatch(kind)
                or type(resource_id) is not str or not _RESOURCE.fullmatch(resource_id)
                or type(authority_scope) is not str or not _SCOPE.fullmatch(authority_scope)):
            raise ArtifactError("artifact_invalid_reference")
        envelope = {
            "schema": SCHEMA_VERSION,
            "profile": profile,
            "kind": kind,
            "resourceId": resource_id,
            "authorityScope": authority_scope,
            "payload": payload,
        }
        encoded = _canonical(envelope)
        if len(encoded) > MAX_ARTIFACT_BYTES:
            raise ArtifactError("artifact_too_large")
        digest = hashlib.sha256(encoded).hexdigest()
        path = self._blob_path(digest)
        try:
            self._prepare_blob_parent(path, create=True)
            temporary = path.parent / (".tmp-" + secrets.token_hex(16))
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        except ArtifactError:
            raise
        except OSError as exc:
            raise ArtifactError("artifact_storage_unavailable") from exc
        else:
            try:
                with os.fdopen(fd, "wb", closefd=True) as stream:
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(temporary, path, follow_symlinks=False)
                except FileExistsError:
                    self._verify_existing(path, digest, len(encoded))
            except OSError as exc:
                raise ArtifactError("artifact_storage_unavailable") from exc
            finally:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
        return ArtifactRef(SCHEMA_VERSION, profile, kind, resource_id, authority_scope,
                           digest, len(encoded))

    def _verify_existing(self, path, digest, length):
        fd = _open_regular(path, os.O_RDONLY)
        try:
            info = os.fstat(fd)
            if info.st_size != length or info.st_size > MAX_ARTIFACT_BYTES:
                raise ArtifactError("artifact_corrupt")
            data = bytearray()
            while len(data) <= MAX_ARTIFACT_BYTES:
                block = os.read(fd, min(65536, MAX_ARTIFACT_BYTES + 1 - len(data)))
                if not block:
                    break
                data.extend(block)
            if len(data) != length or hashlib.sha256(data).hexdigest() != digest:
                raise ArtifactError("artifact_corrupt")
        finally:
            os.close(fd)

    def _cursor(self, ref, offset):
        payload = {**ref.to_dict(), "offset": offset}
        body = _canonical(payload)
        signature = hmac.new(self._key, body, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii") + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")

    def _cursor_offset(self, ref, cursor):
        if cursor is None:
            return 0
        if type(cursor) is not str or len(cursor) > 2048 or cursor.count(".") != 1:
            raise ArtifactError("artifact_invalid_cursor")
        body_token, signature_token = cursor.split(".", 1)
        try:
            body = base64.urlsafe_b64decode(body_token + "=" * (-len(body_token) % 4))
            signature = base64.urlsafe_b64decode(signature_token + "=" * (-len(signature_token) % 4))
            value = json.loads(body)
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ArtifactError("artifact_invalid_cursor") from exc
        expected = hmac.new(self._key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected) or type(value) is not dict:
            raise ArtifactError("artifact_invalid_cursor")
        if set(value) != _FIELDS | {"offset"}:
            raise ArtifactError("artifact_invalid_cursor")
        cursor_ref = ArtifactRef.parse({key: value[key] for key in _FIELDS})
        if cursor_ref != ref or type(value.get("offset")) is not int:
            raise ArtifactError("artifact_stale_cursor")
        offset = value["offset"]
        if not 0 < offset < ref.byte_length or offset % MAX_PAGE_BYTES != 0:
            raise ArtifactError("artifact_invalid_cursor")
        if self._cursor(ref, offset) != cursor:
            raise ArtifactError("artifact_invalid_cursor")
        return offset

    def read_page(self, reference, *, authority_scope, resource_id, kind, mode, cursor=None):
        ref = ArtifactRef.parse(reference.to_dict() if isinstance(reference, ArtifactRef) else reference)
        # Enforced-mode rejection happens before opening the artifact directory.
        if mode != "cooperative" or ref.profile != LEGACY_COOPERATIVE:
            raise ArtifactError("artifact_profile_denied")
        if (authority_scope != ref.authority_scope or resource_id != ref.resource_id
                or kind != ref.kind):
            raise ArtifactError("artifact_authority_mismatch")
        offset = self._cursor_offset(ref, cursor)
        path = self._blob_path(ref.digest)
        self._prepare_blob_parent(path, create=False)
        fd = _open_regular(path, os.O_RDONLY)
        try:
            info = os.fstat(fd)
            if info.st_size != ref.byte_length or info.st_size > MAX_ARTIFACT_BYTES:
                raise ArtifactError("artifact_corrupt")
            data = bytearray()
            while len(data) < ref.byte_length:
                block = os.read(fd, min(65536, ref.byte_length - len(data)))
                if not block:
                    raise ArtifactError("artifact_corrupt")
                data.extend(block)
            if hashlib.sha256(data).hexdigest() != ref.digest:
                raise ArtifactError("artifact_corrupt")
        finally:
            os.close(fd)
        try:
            envelope = json.loads(data)
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ArtifactError("artifact_corrupt") from exc
        expected_envelope = {
            "schema": ref.schema, "profile": ref.profile, "kind": ref.kind,
            "resourceId": ref.resource_id, "authorityScope": ref.authority_scope,
        }
        if (type(envelope) is not dict or set(envelope) != set(expected_envelope) | {"payload"}
                or any(envelope.get(key) != value for key, value in expected_envelope.items())
            or _canonical(envelope) != bytes(data)):
            raise ArtifactError("artifact_corrupt")
        page_data = bytes(data[offset:offset + MAX_PAGE_BYTES])
        next_offset = offset + len(page_data)
        next_cursor = self._cursor(ref, next_offset) if next_offset < ref.byte_length else None
        return ArtifactPage(ref, offset, base64.b64encode(page_data).decode("ascii"), next_cursor)


def capture_service_result(service, *, kind, resource_id, payload, profile=LEGACY_COOPERATIVE):
    """Producer hook: create the store/key, then freeze an owner result."""
    if profile == LEGACY_COOPERATIVE:
        mode = getattr(getattr(service, "authority_context", None), "mode", None)
        if mode is None or mode.deployment_mode != "cooperative":
            raise ArtifactError("artifact_profile_denied")
    root = artifact_root_for_service(service)
    store = ArtifactStore(root, create=True)
    return store.capture(profile=profile, kind=kind, resource_id=resource_id,
                         authority_scope=authority_scope(service, profile), payload=payload)


def read_service_result_page(service, reference, *, resource_id, kind, cursor=None):
    """Read one page for an already authority-owned service resource."""
    ref = reference if isinstance(reference, ArtifactRef) else ArtifactRef.parse(reference)
    mode = getattr(getattr(getattr(service, "authority_context", None), "mode", None),
                   "deployment_mode", None)
    if ref.profile == LEGACY_COOPERATIVE and mode != "cooperative":
        raise ArtifactError("artifact_profile_denied")
    if (ref.resource_id != resource_id or ref.kind != kind
            or ref.authority_scope != authority_scope(service, ref.profile)
            or not _service_owns_resource(service, kind, resource_id)):
        raise ArtifactError("artifact_authority_mismatch")
    store = ArtifactStore(artifact_root_for_service(service), create=False)
    return store.read_page(ref, authority_scope=authority_scope(service, ref.profile), resource_id=resource_id,
                           kind=kind, mode=mode, cursor=cursor)


def _service_owns_resource(service, kind, resource_id):
    """Check the current typed domain resource before each artifact page."""
    connection = getattr(getattr(getattr(service, "context", None), "store", None), "connection", None)
    authority = getattr(service, "authority", None)
    if connection is None or authority is None:
        return False
    try:
        if kind == "plan.result":
            row = connection.execute("SELECT authority FROM plans WHERE id=?", (resource_id,)).fetchone()
        elif kind == "run.result":
            row = connection.execute(
                "SELECT p.authority FROM runs r JOIN plans p ON p.id=r.plan_id WHERE r.id=? "
                "UNION ALL SELECT authority FROM receipts WHERE id=? LIMIT 1",
                (resource_id, resource_id),
            ).fetchone()
        elif kind == "receipt.check":
            row = connection.execute("SELECT authority FROM receipts WHERE id=?", (resource_id,)).fetchone()
        else:
            return False
    except Exception:
        return False
    return row is not None and row["authority"] == str(authority)
