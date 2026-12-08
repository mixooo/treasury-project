"""The founder: sets everything up once, then leaves.

  python -m treasury.founder init                     founder P-256 key; publishes founder.pub
  python -m treasury.founder certify --n 5            signs a certificate for server, M1..Mn
  python -m treasury.founder deal --t 3 --n 5 --vault vault_treasure.txt
                                                      shares, signed commitments, the vault;
                                                      then erases s, a_j, u and r
  python -m treasury.founder fake-cert --kind other-signer --subject M1
                                                      bad certificates for the "refused" demo

The server and the members create their own key pairs (`keygen`) before
`certify`; the founder only ever sees their public keys.
"""
import argparse
import sys
from pathlib import Path

from .certificates import create_certificate
from .config import CERT_EXPIRES, DEFAULT_N, DEFAULT_T, GROUP, validate_group
from .group import Q, hx, random_exponent, short
from .keys import generate_keypair, load_private_key, public_key_to_pem, save_private_key, sign
from .logging_utils import get_logger
from .sharing import make_commitments, make_shares, verification_key
from .storage import (certificate_path, founder_public_key_path, private_key_path, program_dir,
                      public_key_path, server_inbox, write_json)
from .vault import lock_vault

log = None


def cmd_init(args) -> None:
    key = generate_keypair()
    save_private_key(key, private_key_path("founder"))
    founder_public_key_path().write_text(public_key_to_pem(key.public_key()), encoding="ascii")
    log.info("created founder P-256 key pair; published %s", founder_public_key_path())


def _founder_key():
    path = private_key_path("founder")
    if not path.exists():
        sys.exit("run `python -m treasury.founder init` first")
    return load_private_key(path)


def cmd_certify(args) -> None:
    key = _founder_key()
    names = ["server"] + [f"M{i}" for i in range(1, args.n + 1)]
    for name in names:
        pub_path = public_key_path(name)
        if not pub_path.exists():
            sys.exit(f"no public key for {name}: run its keygen command first")
        cert = create_certificate(key, name, pub_path.read_text(encoding="ascii"), args.expires)
        write_json(certificate_path(name), cert.to_dict())
        log.info("certificate for %s: group %s, expires %s, sig=%s", name, GROUP, args.expires,
                 short(cert.sig))


def cmd_deal(args) -> None:
    t, n = args.t, args.n
    if not 1 <= t <= n:
        sys.exit("require 1 <= t <= n")
    key = _founder_key()
    vault_file = Path(args.vault)
    plaintext = vault_file.read_bytes()

    # 1. Sharing: random s and a_1..a_{t-1}; f(x) = s + a_1 x + ... ; s_i = f(i).
    s = random_exponent()
    coefficients, shares = make_shares(s, t, n)
    # 2. Commitments C_j = g^{a_j}; h = C_0 = g^s is the vault's public key.
    commitments = make_commitments(coefficients)
    h = commitments[0]
    log.info("sharing: t=%d n=%d, polynomial of degree %d; commitments %s",
             t, n, t - 1, " ".join(f"C{j}={short(C)}" for j, C in enumerate(commitments)))

    # Hand each member its share (a file only for that member: "in person").
    for i in range(1, n + 1):
        share = shares[i]
        if args.bad_share_for == f"M{i}":
            share = (share + 1) % Q  # only used to show the member's share check works
            log.info("TEST: giving M%d a share that does NOT match the commitments", i)
        write_json(program_dir(f"M{i}") / "share.json",
                   {"group": GROUP, "i": i, "t": t, "n": n, "share": hx(share)})
        log.info("share for M%d handed over (h_%d=%s); the share itself is never logged",
                 i, i, short(verification_key(i, commitments)))

    # 4. The vault: m = g^u, (c1, c2) = (g^r, m h^r), file under HKDF(m).
    ct, nonce, encrypted = lock_vault(plaintext, h)
    setup = {
        "group": GROUP, "t": t, "n": n,
        "commitments": [hx(C) for C in commitments],
        "vault": {"c1": hx(ct.c1), "c2": hx(ct.c2), "nonce": nonce.hex(),
                  "ciphertext": encrypted.hex(), "filename": vault_file.name},
    }
    setup["sig"] = sign(key, {k: v for k, v in setup.items() if k != "sig"})
    write_json(server_inbox() / "setup.json", setup)
    log.info("vault locked: c1=%s c2=%s, %d-byte file encrypted with AES-256-GCM; "
             "signed setup uploaded to the server", short(ct.c1), short(ct.c2), len(encrypted))

    # Erase s, a_1..a_{t-1} and the shares. (u, m and r never left lock_vault.)
    del s, coefficients, shares
    log.info("erased s, a_1..a_%d, u and r: from now on s exists nowhere", t - 1)


def cmd_fake_cert(args) -> None:
    """Bad certificates for the 'refused' demo (Milestone 1, show live)."""
    subject_pem = public_key_path(args.subject).read_text(encoding="ascii")
    if args.kind == "other-signer":
        evil = generate_keypair()  # not the founder
        cert = create_certificate(evil, args.subject, subject_pem, args.expires)
    elif args.kind == "other-group":
        cert = create_certificate(_founder_key(), args.subject, subject_pem, args.expires,
                                  group="00000000-11111111-22222222")
    else:  # wrong-name: a correctly signed certificate, but with someone else's name
        wrong = "M1" if args.subject == "server" else "server"
        cert = create_certificate(_founder_key(), wrong, subject_pem, args.expires)
    out = Path(args.out) if args.out else program_dir(args.subject) / f"fake_{args.kind}.json"
    write_json(out, cert.to_dict())
    log.info("wrote %s certificate for %s's key to %s", args.kind, args.subject, out)


def main():
    global log
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p = sub.add_parser("certify")
    p.add_argument("--n", type=int, default=DEFAULT_N)
    p.add_argument("--expires", default=CERT_EXPIRES)
    p = sub.add_parser("deal")
    p.add_argument("--t", type=int, default=DEFAULT_T)
    p.add_argument("--n", type=int, default=DEFAULT_N)
    p.add_argument("--vault", default="vault_treasure.txt")
    p.add_argument("--bad-share-for", default=None, help=argparse.SUPPRESS)
    p = sub.add_parser("fake-cert")
    p.add_argument("--kind", required=True, choices=["other-signer", "other-group", "wrong-name"])
    p.add_argument("--subject", required=True, help="whose public key goes in it, e.g. M1 or server")
    p.add_argument("--expires", default=CERT_EXPIRES)
    p.add_argument("--out", default=None)
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    {"init": cmd_init, "certify": cmd_certify, "deal": cmd_deal,
     "fake-cert": cmd_fake_cert}[args.cmd](args)


if __name__ == "__main__":
    main()
