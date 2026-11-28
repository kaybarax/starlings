"""Immutable, authority-fenced result artifacts for the service boundary.

Artifacts are canonical JSON envelopes stored by content digest beside the
trusted state database. The service, never the client, selects storage paths
and authority scope. Reads return bounded byte pages and do not invoke owners.
"""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import sys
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


def _validate_managed_stat(info, *, directory):
    """Reject metadata that could expose or alias private artifact state."""
    if info.st_uid != os.geteuid():
        raise ArtifactError("artifact_unsafe_metadata")
    mode = stat.S_IMODE(info.st_mode)
    if directory:
        if (not stat.S_ISDIR(info.st_mode) or mode & 0o077
                or mode & 0o500 != 0o500):
            raise ArtifactError("artifact_unsafe_metadata")
    elif (not stat.S_ISREG(info.st_mode) or mode & 0o077 or mode & 0o400 != 0o400
          or info.st_nlink != 1):
        raise ArtifactError("artifact_unsafe_metadata")


def _directory_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _open_directory(path, *, dir_fd=None):
    fd = None
    try:
        fd = os.open(path, _directory_flags(), dir_fd=dir_fd)
        _validate_managed_stat(os.fstat(fd), directory=True)
        return fd
    except ArtifactError:
        if fd is not None:
            os.close(fd)
        raise
    except OSError as exc:
        if fd is not None:
            os.close(fd)
        raise ArtifactError("artifact_unsafe_metadata") from exc


def _open_state_directory(path):
    # The filesystem root is the traversal anchor. Normalize only the two
    # system temp aliases on macOS, without resolving any configured component.
    parts = path.parts[1:]
    if not parts or ".." in parts:
        raise ArtifactError("artifact_unsafe_metadata")
    if sys.platform == "darwin" and parts[0] in {"tmp", "var"}:
        parts = ("private", *parts)
    fd = os.open("/", _directory_flags())
    try:
        for name in parts:
            child_fd = os.open(name, _directory_flags(), dir_fd=fd)
            os.close(fd)
            fd = child_fd
        _validate_managed_stat(os.fstat(fd), directory=True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_regular_at(directory_fd, name, flags):
    fd = None
    try:
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        info = os.fstat(fd)
        _validate_managed_stat(info, directory=False)
        return fd, info
    except ArtifactError:
        if fd is not None:
            os.close(fd)
        raise
    except OSError as exc:
        if fd is not None:
            os.close(fd)
        raise ArtifactError("artifact_not_found") from exc


def _close_managed_directories(*descriptors):
    failure = None
    for fd in descriptors:
        if fd is None:
            continue
        try:
            _validate_managed_stat(os.fstat(fd), directory=True)
        except ArtifactError as exc:
            failure = failure or exc
        finally:
            os.close(fd)
    if failure is not None:
        raise failure


def _rename_without_replacement(directory_fd, source, destination):
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        symbol, flags = "renameatx_np", 0x00000004  # RENAME_EXCL
    elif sys.platform == "linux":
        symbol, flags = "renameat2", 0x00000001  # RENAME_NOREPLACE
    else:
        raise OSError(errno.ENOTSUP, "exclusive rename unavailable")
    try:
        rename = getattr(libc, symbol)
    except AttributeError as exc:
        raise OSError(errno.ENOTSUP, "exclusive rename unavailable") from exc
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(directory_fd, os.fsencode(source), directory_fd, os.fsencode(destination), flags) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _stage_and_publish(directory_fd, name, data):
    """Publish a complete private file without a second hard link or replacement."""
    temporary = ".tmp-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            info = os.fstat(stream.fileno())
            _validate_managed_stat(info, directory=False)
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise ArtifactError("artifact_unsafe_metadata")
        try:
            _rename_without_replacement(directory_fd, temporary, name)
        except FileExistsError:
            return
        temporary = None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
            except FileNotFoundError:
                pass


class ArtifactStore:
    """Content-addressed immutable artifacts with signed, scoped cursors."""

    def __init__(self, root, *, create=False):
        self.root = Path(root).absolute()
        root_fd = self._open_root(create=create)
        try:
            self._key = self._load_key(root_fd, create=create)
        finally:
            _close_managed_directories(root_fd)

    def _open_root(self, *, create):
        if self.root.name in {"", ".."}:
            raise ArtifactError("artifact_unsafe_metadata")
        try:
            parent_fd = _open_state_directory(self.root.parent)
        except OSError as exc:
            raise ArtifactError("artifact_unsafe_metadata") from exc
        root_fd = None
        try:
            if create:
                try:
                    os.mkdir(self.root.name, 0o700, dir_fd=parent_fd)
                except FileExistsError:
                    pass
            root_fd = _open_directory(self.root.name, dir_fd=parent_fd)
            _validate_managed_stat(os.fstat(parent_fd), directory=True)
            return root_fd
        except ArtifactError:
            if root_fd is not None:
                os.close(root_fd)
            raise
        except OSError as exc:
            if root_fd is not None:
                os.close(root_fd)
            raise ArtifactError("artifact_storage_unavailable") from exc
        finally:
            os.close(parent_fd)

    def _open_blob_directories(self, digest, *, create):
        root_fd = self._open_root(create=False)
        sha_fd = shard_fd = None
        try:
            if create:
                try:
                    os.mkdir("sha256", 0o700, dir_fd=root_fd)
                except FileExistsError:
                    pass
            sha_fd = _open_directory("sha256", dir_fd=root_fd)
            if create:
                try:
                    os.mkdir(digest[:2], 0o700, dir_fd=sha_fd)
                except FileExistsError:
                    pass
            shard_fd = _open_directory(digest[:2], dir_fd=sha_fd)
            for fd in (root_fd, sha_fd, shard_fd):
                _validate_managed_stat(os.fstat(fd), directory=True)
            return root_fd, sha_fd, shard_fd
        except BaseException:
            if shard_fd is not None:
                os.close(shard_fd)
            if sha_fd is not None:
                os.close(sha_fd)
            os.close(root_fd)
            raise

    def _load_key(self, root_fd, *, create):
        try:
            return self._read_key(root_fd)
        except ArtifactError as exc:
            if not create or not isinstance(exc.__cause__, FileNotFoundError):
                raise
        try:
            _stage_and_publish(root_fd, ".cursor-key", secrets.token_bytes(32))
        except OSError as exc:
            raise ArtifactError("artifact_storage_unavailable") from exc
        return self._read_key(root_fd)

    def _read_key(self, root_fd):
        fd, info = _open_regular_at(root_fd, ".cursor-key", os.O_RDONLY)
        try:
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise ArtifactError("artifact_unsafe_metadata")
            if info.st_size != 32:
                raise ArtifactError("artifact_corrupt")
            key = os.read(fd, 33)
            if len(key) != 32:
                raise ArtifactError("artifact_corrupt")
            return key
        finally:
            try:
                info = os.fstat(fd)
                _validate_managed_stat(info, directory=False)
                if stat.S_IMODE(info.st_mode) != 0o600:
                    raise ArtifactError("artifact_unsafe_metadata")
            finally:
                os.close(fd)

    def _blob_path(self, digest):
        if type(digest) is not str or not _DIGEST.fullmatch(digest):
            raise ArtifactError("artifact_invalid_reference")
        return self.root / "sha256" / digest[:2] / digest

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
        root_fd, sha_fd, shard_fd = self._open_blob_directories(digest, create=True)
        try:
            _stage_and_publish(shard_fd, digest, encoded)
            self._verify_existing(shard_fd, digest, len(encoded))
        except OSError as exc:
            raise ArtifactError("artifact_storage_unavailable") from exc
        finally:
            _close_managed_directories(shard_fd, sha_fd, root_fd)
        return ArtifactRef(SCHEMA_VERSION, profile, kind, resource_id, authority_scope,
                           digest, len(encoded))

    def _verify_existing(self, shard_fd, digest, length):
        fd, info = _open_regular_at(shard_fd, digest, os.O_RDONLY)
        try:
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
            try:
                _validate_managed_stat(os.fstat(fd), directory=False)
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

    def read_page(self, reference, *, authority_scope, resource_id, kind, mode, cursor=None,
                  payload_validator=None):
        ref = ArtifactRef.parse(reference.to_dict() if isinstance(reference, ArtifactRef) else reference)
        # Enforced-mode rejection happens before opening the artifact directory.
        if mode != "cooperative" or ref.profile != LEGACY_COOPERATIVE:
            raise ArtifactError("artifact_profile_denied")
        if (authority_scope != ref.authority_scope or resource_id != ref.resource_id
                or kind != ref.kind):
            raise ArtifactError("artifact_authority_mismatch")
        offset = self._cursor_offset(ref, cursor)
        root_fd, sha_fd, shard_fd = self._open_blob_directories(ref.digest, create=False)
        fd = None
        try:
            fd, info = _open_regular_at(shard_fd, ref.digest, os.O_RDONLY)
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
            try:
                envelope = json.loads(data)
            except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
                raise ArtifactError("artifact_corrupt") from exc
            expected_envelope = {
                "schema": ref.schema, "profile": ref.profile, "kind": ref.kind,
                "resourceId": ref.resource_id, "authorityScope": ref.authority_scope,
            }
            try:
                canonical_envelope = _canonical(envelope)
            except ArtifactError as exc:
                raise ArtifactError("artifact_corrupt") from exc
            if (type(envelope) is not dict or set(envelope) != set(expected_envelope) | {"payload"}
                    or canonical_envelope != bytes(data)):
                raise ArtifactError("artifact_corrupt")
            if any(envelope.get(key) != value for key, value in expected_envelope.items()):
                raise ArtifactError("artifact_authority_mismatch")
            if payload_validator is not None:
                try:
                    valid_payload = payload_validator(envelope["payload"])
                except Exception as exc:
                    raise ArtifactError("artifact_authority_mismatch") from exc
                if valid_payload is not True:
                    raise ArtifactError("artifact_authority_mismatch")
            page_data = bytes(data[offset:offset + MAX_PAGE_BYTES])
            next_offset = offset + len(page_data)
            next_cursor = self._cursor(ref, next_offset) if next_offset < ref.byte_length else None
            return ArtifactPage(ref, offset, base64.b64encode(page_data).decode("ascii"), next_cursor)
        finally:
            try:
                if fd is not None:
                    try:
                        _validate_managed_stat(os.fstat(fd), directory=False)
                    finally:
                        os.close(fd)
            finally:
                _close_managed_directories(shard_fd, sha_fd, root_fd)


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
            or ref.authority_scope != authority_scope(service, ref.profile)):
        raise ArtifactError("artifact_authority_mismatch")
    store = ArtifactStore(artifact_root_for_service(service), create=False)
    return store.read_page(ref, authority_scope=authority_scope(service, ref.profile), resource_id=resource_id,
                           kind=kind, mode=mode, cursor=cursor,
                           payload_validator=lambda payload: _service_owns_resource(
                               service, kind, resource_id, payload,
                           ))


def _service_owns_resource(service, kind, resource_id, payload=None):
    """Check the typed owner and immutable operation binding before each page."""
    connection = getattr(getattr(getattr(service, "context", None), "store", None), "connection", None)
    authority = getattr(service, "authority", None)
    if connection is None or authority is None:
        return False
    try:
        method = operation_id = None
        arguments = {}
        operation_bound_kinds = {
            "release.result", "candidate.stage.result", "approval.create.result",
            "approval.revoke.result", "policy.trust.result", "authority.sync.result",
            "authority.publish.result", "authority.discard.result",
        }
        if kind in operation_bound_kinds:
            if type(payload) is not dict:
                return False
            method = payload.get("method")
            operation_id = payload.get("operationId")
            if type(operation_id) is not str or not operation_id:
                return False
            operation = connection.execute(
                "SELECT method,request_json,state FROM operations WHERE id=?", (operation_id,),
            ).fetchone()
            if operation is None or operation["method"] != method or operation["state"] not in {"succeeded", "failed"}:
                return False
            request = json.loads(operation["request_json"])
            arguments = request.get("arguments", {})
            if type(arguments) is not dict:
                return False
        if kind == "plan.result":
            row = connection.execute("SELECT authority FROM plans WHERE id=?", (resource_id,)).fetchone()
        elif kind == "promotion.result":
            row = connection.execute("SELECT authority FROM plans WHERE id=?", (resource_id,)).fetchone()
        elif kind == "run.result":
            row = connection.execute(
                "SELECT p.authority FROM runs r JOIN plans p ON p.id=r.plan_id WHERE r.id=? "
                "UNION ALL SELECT authority FROM receipts WHERE id=? LIMIT 1",
                (resource_id, resource_id),
            ).fetchone()
        elif kind == "receipt.check":
            row = connection.execute("SELECT authority FROM receipts WHERE id=?", (resource_id,)).fetchone()
        elif kind == "recovery.result":
            # Recovery results belong to the concrete batch that the typed
            # recovery owner validated. Recheck that binding on every page.
            row = connection.execute("SELECT authority FROM batches WHERE name=?", (resource_id,)).fetchone()
        elif kind == "candidate.stage.result":
            if (method != "candidate.stage" or arguments.get("batch") != resource_id):
                return False
            row = connection.execute("SELECT authority FROM batches WHERE name=?", (resource_id,)).fetchone()
        elif kind == "approval.create.result":
            if method != "approval.create" or arguments.get("resourceId") != resource_id:
                return False
            row = connection.execute("SELECT authority FROM plans WHERE id=?", (resource_id,)).fetchone()
        elif kind == "approval.revoke.result":
            if method != "approval.revoke":
                return False
            grant = connection.execute("SELECT plan_id FROM approvals WHERE id=?", (arguments.get("resourceId"),)).fetchone()
            if grant is None or grant["plan_id"] != resource_id:
                return False
            row = connection.execute("SELECT authority FROM plans WHERE id=?", (resource_id,)).fetchone()
        elif kind in {"policy.trust.result", "authority.sync.result", "authority.publish.result", "authority.discard.result"}:
            expected_method = kind.removesuffix(".result")
            expected_id = "authority-" + hashlib.sha256(str(authority).encode("utf-8")).hexdigest()
            if method != expected_method or resource_id != expected_id:
                return False
            return payload.get("method") == expected_method
        elif kind == "release.result":
            if method != "release.execute" or operation_id != resource_id:
                return False
            row = connection.execute(
                "SELECT method FROM operations WHERE id=? AND method='release.execute'",
                (resource_id,),
            ).fetchone()
        else:
            return False
    except Exception:
        return False
    if kind == "release.result":
        return row is not None and row["method"] == "release.execute"
    if kind in {"candidate.stage.result", "approval.create.result", "approval.revoke.result"}:
        return row is not None and row["authority"] == str(authority)
    return row is not None and row["authority"] == str(authority)
