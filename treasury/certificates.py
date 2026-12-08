"""Milestone 1: certificates signed by the founder.

A certificate is {"group", "name", "public_key" (P-256, PEM), "expires"} plus
"sig": the founder's ECDSA signature on the canonical bytes of the other four
fields. A program accepts a certificate only if
  1. the founder's signature verifies,
  2. group equals our GROUP,
  3. the name is the one it expects, and
  4. it has not expired.
"""
from dataclasses import dataclass, asdict
from datetime import date
from typing import Callable, Union

from .config import GROUP
from .keys import public_key_from_pem, sign, verify

CERT_FIELDS = ("group", "name", "public_key", "expires")


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str, group: str = GROUP) -> Certificate:
    """The founder signs canonical_json(the four fields). `group` is only
    overridden to build the 'certificate from another group' test case."""
    cert = Certificate(group=group, name=name, public_key=public_key_pem, expires=expires)
    cert.sig = sign(founder_private_key, cert.unsigned_fields())
    return cert


def check_certificate(certificate, founder_public_key,
                      expected_name: Union[str, Callable[[str], bool]]) -> tuple[bool, str]:
    """Run the four checks. Returns (ok, reason) so the caller can log why."""
    if not isinstance(certificate, dict) or any(k not in certificate for k in CERT_FIELDS):
        return False, "certificate is missing fields"
    fields = {k: certificate[k] for k in CERT_FIELDS}
    if not verify(founder_public_key, fields, certificate.get("sig")):
        return False, "founder signature on certificate INVALID (not signed by our founder)"
    if fields["group"] != GROUP:
        return False, f"certificate group {fields['group']} is not our GROUP {GROUP}"
    name = fields["name"]
    name_ok = expected_name(name) if callable(expected_name) else name == expected_name
    if not name_ok:
        wanted = "a member name" if callable(expected_name) else expected_name
        return False, f"certificate name {name!r} is not the expected {wanted!r}"
    try:
        expires = date.fromisoformat(fields["expires"])
    except (TypeError, ValueError):
        return False, "certificate expiry date is not valid"
    if expires < date.today():
        return False, f"certificate expired on {fields['expires']}"
    try:
        public_key_from_pem(fields["public_key"])
    except ValueError:
        return False, "certificate public key is not a P-256 key"
    return True, f"certificate OK (group {GROUP}, name {name})"


def verify_certificate(certificate: dict, founder_public_key, expected_name) -> bool:
    return check_certificate(certificate, founder_public_key, expected_name)[0]


def certificate_public_key(certificate: dict):
    return public_key_from_pem(certificate["public_key"])
