"""Where each program keeps its files (all under runtime/data/).

runtime/data/<program>/   private files of that program only (keys, secrets, shares)
runtime/data/public/      public files anyone may read (founder.pub, public keys, certificates)

A program never reads another program's private folder. The founder only
*writes* a share into a member's folder, which stands for handing it over in
person, and writes the public setup into the server's inbox (the "upload").
"""
import json
from pathlib import Path

from .config import DATA_DIR


def program_dir(name: str) -> Path:
    path = DATA_DIR / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def public_dir() -> Path:
    path = DATA_DIR / "public"
    path.mkdir(parents=True, exist_ok=True)
    return path


def founder_public_key_path() -> Path:
    return public_dir() / "founder.pub"


def public_key_path(name: str) -> Path:
    path = public_dir() / "keys"
    path.mkdir(parents=True, exist_ok=True)
    return path / f"{name}.pem"


def certificate_path(name: str) -> Path:
    path = public_dir() / "certs"
    path.mkdir(parents=True, exist_ok=True)
    return path / f"{name}.json"


def private_key_path(name: str) -> Path:
    return program_dir(name) / "ecdsa_key.pem"


def server_inbox() -> Path:
    path = program_dir("server") / "inbox"
    path.mkdir(parents=True, exist_ok=True)
    return path


def read_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path: Path, value) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(path)
