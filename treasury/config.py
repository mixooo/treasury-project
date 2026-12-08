"""Shared, non-secret project configuration."""
import os
import re
from pathlib import Path

# GROUP = the student ID numbers of every group member, sorted from smallest
# to largest and joined with hyphens (e.g. "19007172-19007305-19008811").
# TODO: replace the placeholder with our real IDs, then run a fresh setup
# (scripts/setup.ps1), because GROUP is inside every certificate and hash.
GROUP = "5-12-23"

HOST = "127.0.0.1"
SERVER_PORT = 5050
MALLORY_PORT = 6000
MAX_FRAME_BYTES = 4 * 1024 * 1024
SOCKET_TIMEOUT_SECONDS = 30

# Everything a run creates (keys, certificates, shares, logs) lives under
# runtime/. The tests point TREASURY_RUNTIME at a temporary folder instead.
RUNTIME_DIR = Path(os.environ.get("TREASURY_RUNTIME", "runtime"))
LOG_DIR = RUNTIME_DIR / "logs"
DATA_DIR = RUNTIME_DIR / "data"

# Certificates expire at the end of 2026 (Overview, "Certificates").
CERT_EXPIRES = "2026-12-31"

# Project parameters. Keep these configurable; do not hard-code t=3 or n=5
# inside protocol algorithms.
DEFAULT_T = 3
DEFAULT_N = 5

# Weakness names from the handout. Each one is switched on with --weak <name>.
WEAKNESS_NAMES = {
    "unsigned-handshake", "fixed-nonce", "short-challenge", "no-nonce",
    "no-proof", "no-share-check", "unsigned-ballots",
}
# The weaknesses this group implements: A1 and A5 (mandatory), A4 (our bonus
# attack), and no-encryption (needed only for the 1_plain.pcapng capture).
IMPLEMENTED_WEAKNESSES = ["no-encryption", "no-nonce", "no-proof", "unsigned-handshake"]


def is_member_name(name) -> bool:
    """Member names are M1, M2, ..., Mn."""
    return isinstance(name, str) and re.fullmatch(r"M[1-9][0-9]*", name) is not None


def member_index(name: str) -> int:
    """M3 -> 3. The index is the x-coordinate of the member's Shamir share."""
    if not is_member_name(name):
        raise ValueError(f"not a member name: {name!r}")
    return int(name[1:])


def validate_group() -> None:
    if not GROUP or GROUP.startswith("REPLACE-"):
        raise RuntimeError("Set GROUP in treasury/config.py before running the project")
