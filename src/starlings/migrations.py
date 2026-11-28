"""Private, recoverable helpers for SQLite schema migrations."""

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat


def logical_digest(connection):
    """Hash SQLite's normalized SQL/data dump, not its variable page layout."""
    digest = hashlib.sha256()
    for line in connection.iterdump():
        digest.update(line.encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def _private_backup_dir(database):
    database = Path(database)
    parent = database.parent
    if parent.is_symlink():
        raise ValueError("database parent must not be a symlink")
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("migration backup parent must be an operator-owned private directory")
    directory = parent / "migration-backups"
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    if directory.is_symlink():
        raise ValueError("migration backup directory must not be a symlink")
    info = directory.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("migration backup directory must be operator-owned with mode 0700 or stricter")
    return directory


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_distinct_private_file(source, target):
    source_info = os.stat(source, follow_symlinks=False)
    target_info = os.stat(target, follow_symlinks=False)
    if not stat.S_ISREG(target_info.st_mode) or target_info.st_nlink != 1:
        raise ValueError("migration backup must be a distinct, singly linked regular file")
    if (source_info.st_dev, source_info.st_ino) == (target_info.st_dev, target_info.st_ino):
        raise ValueError("migration backup must be a distinct file from its source")
    if target_info.st_uid != os.getuid() or stat.S_IMODE(target_info.st_mode) & 0o077:
        raise ValueError("migration backup has unsafe ownership or permissions")


def online_backup(connection, database, version, source_digest):
    """Create or verify an immutable SQLite online backup in the state root."""
    database = Path(database)
    directory = _private_backup_dir(database)
    name = f"schema-{version}-{source_digest}.sqlite3"
    target = directory / name
    metadata_path = directory / f"{name}.json"
    source_info = os.stat(database, follow_symlinks=False)
    if not stat.S_ISREG(source_info.st_mode) or source_info.st_nlink != 1:
        raise ValueError("migration source must be a singly linked regular file")
    identity = str(database.resolve(strict=True))
    metadata = {
        "format": 1,
        "source": identity,
        "source_schema": version,
        "source_logical_sha256": source_digest,
        "backup": name,
    }
    if target.exists() or target.is_symlink() or metadata_path.exists() or metadata_path.is_symlink():
        if target.is_symlink() or metadata_path.is_symlink() or not target.is_file() or not metadata_path.is_file():
            raise ValueError("migration backup path collision")
        _validate_distinct_private_file(database, target)
        for item in (target, metadata_path):
            info = item.stat()
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError("existing migration backup has unsafe ownership or permissions")
        try:
            existing = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("migration backup metadata is unreadable") from exc
        if existing != {**metadata, "backup_file_sha256": _sha256_file(target)}:
            raise ValueError("migration backup path collision or digest mismatch")
        return {**existing, "path": str(target)}

    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    metadata_created = False
    try:
        destination = sqlite3.connect(str(target), isolation_level=None)
        try:
            connection.backup(destination)
            destination.execute("PRAGMA integrity_check")
            check = destination.execute("PRAGMA integrity_check").fetchone()
            if check is None or check[0] != "ok":
                raise ValueError("online migration backup failed integrity check")
            backup_digest = logical_digest(destination)
        finally:
            destination.close()
        if backup_digest != source_digest:
            raise ValueError("online migration backup does not match the validated source")
        file_digest = _sha256_file(target)
        complete_metadata = {**metadata, "backup_file_sha256": file_digest}
        mfd = os.open(metadata_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        metadata_created = True
        with os.fdopen(mfd, "w", encoding="utf-8") as stream:
            json.dump(complete_metadata, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        _validate_distinct_private_file(database, target)
        os.chmod(target, 0o600)
        backup_fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(backup_fd)
        finally:
            os.close(backup_fd)
        directory_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return {**complete_metadata, "path": str(target)}
    except BaseException:
        # Only remove paths created by this attempt; never replace an existing backup.
        if metadata_created:
            try:
                metadata_path.unlink()
            except FileNotFoundError:
                pass
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        raise


def readonly_connection(database):
    """Open an existing database without allowing SQLite to create or alter it."""
    uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection
