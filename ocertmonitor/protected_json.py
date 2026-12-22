"""Authenticated, local-only storage for user settings. Never write plaintext."""
import json
import os
import stat
import tempfile
from pathlib import Path

_FORMAT = "ocertmonitor-fernet-v1"


def _cipher(create):
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise OSError("Install cryptography to use protected settings.") from exc

    directory = Path.home() / ".local" / "share" / "owlsec-private"
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise OSError("Private key directory must be owned by the user with mode 0700.")
    key = directory / "ocertmonitor.key"
    if create and not key.exists():
        # Publish a complete key without replacing another process's key.
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
            temp = Path(stream.name)
            try:
                stream.write(Fernet.generate_key())
                stream.flush()
                os.fsync(stream.fileno())
                try:
                    os.link(temp, key)
                except FileExistsError:
                    pass
            finally:
                temp.unlink(missing_ok=True)
    fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise OSError("Private key must be owned by the user with mode 0600.")
        try:
            return Fernet(stream.read(45))
        except ValueError as exc:
            raise OSError("Invalid settings key. Restore the original key.") from exc


def read_private(path):
    try:
        obj = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            raise ValueError
        if "_owl_storage" not in obj and "_owl_ciphertext" not in obj:
            return obj  # Legacy JSON is converted only on an explicit save.
        if obj.get("_owl_storage") != _FORMAT:
            raise ValueError
        data = _cipher(False).decrypt(obj["_owl_ciphertext"].encode("ascii"))
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except Exception as exc:
        raise OSError("Cannot open settings. Check the file, cryptography installation "
                      "and original private key. No settings were overwritten.") from exc


def write_private(path, data):
    path = Path(path)
    if path.is_symlink():
        raise OSError("Refusing to replace a settings symlink.")
    if path.exists() and path.stat().st_size:
        read_private(path)  # Never overwrite unreadable or locked settings.
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    token = _cipher(True).encrypt(payload).decode("ascii")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(json.dumps({"_owl_storage": _FORMAT,
                                     "_owl_ciphertext": token}).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)
