"""A club member (M1..Mn). Every command runs in the member's own terminal.

  python -m treasury.member keygen --name M1
  python -m treasury.member register --name M1
  python -m treasury.member login --name M1 [--mode interactive|noninteractive]
  python -m treasury.member spend --name M1 --amount 50 --reason pizza
  python -m treasury.member ledger --name M1
  python -m treasury.member check-share --name M3
  python -m treasury.member open-vault --name M1
  python -m treasury.member jobs --name M1
  python -m treasury.member decrypt --name M3 --job 1 [--cheat]
  python -m treasury.member propose-vote --name M1 --amount 200 --reason "club trip"
  python -m treasury.member vote --name M2 --vote 1 --choice yes
  python -m treasury.member close-vote --name M1 --vote 1
  python -m treasury.member vote-status --name M1 --vote 1

Every command except keygen opens a new connection: the signed handshake, then
the zero-knowledge login (except for register), then signed requests.
"""
import argparse
import socket
import sys

from .channel import ChannelError, Link, member_handshake
from .config import (HOST, IMPLEMENTED_WEAKNESSES, SERVER_PORT, SOCKET_TIMEOUT_SECONDS,
                     is_member_name, member_index, validate_group)
from .framing import ProtocolError
from .group import G, P, hx, short, unhx
from .keys import (generate_keypair, load_private_key, load_public_key, public_key_to_pem,
                   save_private_key, verify)
from .logging_utils import get_logger
from .login import make_noninteractive_proof, new_commitment, register_login_secret, respond
from .opening import make_decryption_share
from .requests import sign_request
from .sharing import verification_key
from .storage import (certificate_path, founder_public_key_path, private_key_path, program_dir,
                      public_key_path, read_json, write_json)
from .voting import encrypt_vote, sign_ballot


class MemberError(Exception):
    pass


class Member:
    def __init__(self, args, log):
        self.args = args
        self.name = args.name
        self.log = log
        self.weak = set(args.weak)
        self.dir = program_dir(self.name)

    # ------------------------------------------------------------ files
    def private_key(self):
        return load_private_key(private_key_path(self.name))

    def certificate(self) -> dict:
        return read_json(self.args.cert or certificate_path(self.name))

    def login_secret(self) -> tuple[int, int]:
        """x_M lives only in this member's folder. Created once, then reused."""
        path = self.dir / "login_secret.json"
        if path.exists():
            data = read_json(path)
            return unhx(data["x_M"]), unhx(data["X_M"])
        x_M, X_M = register_login_secret()
        write_json(path, {"x_M": hx(x_M), "X_M": hx(X_M)})
        return x_M, X_M

    def next_seq(self) -> int:
        path = self.dir / "seq.json"
        last = read_json(path)["last"] if path.exists() else 0
        write_json(path, {"last": last + 1})
        return last + 1

    # ------------------------------------------------------------ Milestone 1
    def connect(self) -> Link:
        sock = socket.create_connection((self.args.host, self.args.port), timeout=SOCKET_TIMEOUT_SECONDS)
        try:
            return member_handshake(sock, self.certificate(), self.private_key(),
                                    load_public_key(founder_public_key_path()), self.log, self.weak)
        except Exception:
            sock.close()
            raise

    def register(self, link: Link) -> None:
        _, X_M = self.login_secret()
        link.send({"type": "register", "X_M": hx(X_M)})
        reply = link.recv()
        if not reply.get("ok"):
            raise MemberError(f"registration refused: {reply.get('error')}")
        self.log.info("registered login key X_M=%s (%s)", short(X_M),
                      "first registration" if reply.get("first") else "already registered before")

    def login(self, link: Link) -> None:
        x_M, X_M = self.login_secret()
        if self.args.mode == "interactive":
            k, R = new_commitment()
            link.send({"type": "login", "mode": "interactive", "R": hx(R)})
            challenge = link.recv()
            if challenge.get("type") != "challenge":
                raise MemberError(f"login refused: {challenge.get('error')}")
            e = unhx(challenge["e"])
            z = respond(k, e, x_M)
            link.send({"type": "login-response", "z": hx(z)})
            result = link.recv()
            self.log.info("login (interactive): R=%s e=%s z=%s -> server says %s",
                          short(R), short(e), short(z), "OK" if result.get("ok") else "FAILED")
        else:
            link.send({"type": "login", "mode": "noninteractive"})
            nonce = link.recv()
            if nonce.get("type") != "nonce":
                raise MemberError(f"login refused: {nonce.get('error')}")
            N = unhx(nonce["N"])
            R, e, z = make_noninteractive_proof(self.name, x_M, X_M, N, "no-nonce" in self.weak)
            link.send({"type": "login-proof", "R": hx(R), "z": hx(z)})
            result = link.recv()
            self.log.info("login (non-interactive): N=%s R=%s e=%s z=%s -> server says %s",
                          short(N), short(R), short(e), short(z), "OK" if result.get("ok") else "FAILED")
        if not result.get("ok"):
            raise MemberError("login FAILED")

    def session(self) -> Link:
        link = self.connect()
        try:
            self.login(link)
        except Exception:
            link.close()
            raise
        return link

    def request(self, link: Link, op: str, body: dict) -> dict:
        seq = self.next_seq()
        link.send(sign_request(self.private_key(), self.name, seq, op, body))
        reply = link.recv()
        if not reply.get("ok"):
            self.log.info("request seq %d %s: server REFUSED: %s", seq, op, reply.get("error"))
            raise MemberError(f"{op} refused: {reply.get('error')}")
        self.log.info("request seq %d %s: signed and accepted", seq, op)
        return reply

    # ------------------------------------------------------------ Milestone 2
    def fetch_setup(self, link: Link) -> dict:
        """The founder's commitments, via the server, checked against founder.pub."""
        setup = self.request(link, "get-setup", {})["setup"]
        founder_pub = load_public_key(founder_public_key_path())
        if not verify(founder_pub, {k: v for k, v in setup.items() if k != "sig"}, setup.get("sig")):
            raise MemberError("the commitments are NOT signed by the founder")
        return setup

    def my_share(self) -> int:
        path = self.dir / "share.json"
        if not path.exists():
            raise MemberError(f"{self.name} has no share (founder deal hands them out)")
        return unhx(read_json(path)["share"])

    def check_share(self, link: Link, setup: dict) -> tuple[int, int]:
        """g^{s_i} must equal h_i = C_0 * C_1^i * C_2^(i^2) ...; otherwise complain and refuse."""
        i = member_index(self.name)
        s_i = self.my_share()
        commitments = [unhx(C) for C in setup["commitments"]]
        h_i = verification_key(i, commitments)
        g_si = pow(G, s_i, P)
        if g_si != h_i:
            self.log.info("share check: g^s_%d=%s but h_%d=%s: MISMATCH -> sending a signed complaint, "
                          "refusing to take part", i, short(g_si), i, short(h_i))
            self.request(link, "complaint", {"reason": f"share of {self.name} does not match the commitments"})
            raise MemberError("my share does not match the founder's commitments")
        self.log.info("share check: g^s_%d=%s = h_%d=%s: OK", i, short(g_si), i, short(h_i))
        return s_i, h_i

    def decrypt(self, link: Link, job_id: int) -> dict:
        setup = self.fetch_setup(link)
        s_i, h_i = self.check_share(link, setup)
        job = self.request(link, "get-job", {"job": job_id})["job"]
        if job["status"] != "collecting":
            raise MemberError(f"job #{job_id} is already {job['status']}")
        c1 = unhx(job["c1"])
        i = member_index(self.name)
        share = make_decryption_share(s_i, i, c1, h_i)
        d = share["d"]
        if self.args.cheat:
            d = d * G % P
            self.log.info("CHEATING: sending d_%d * g = %s instead of d_%d = %s", i, short(d), i, short(share["d"]))
        body = {"job": job_id, "d": hx(d)}
        if "no-proof" in self.weak:
            self.log.info("decryption share for job #%d (%s): d_%d=%s, WEAK no-proof: no proof sent",
                          job_id, job["kind"], i, short(d))
        else:
            body.update({"T1": hx(share["T1"]), "T2": hx(share["T2"]), "z": hx(share["z"])})
            self.log.info("decryption share for job #%d (%s): d_%d=%s T1=%s T2=%s e=%s z=%s",
                          job_id, job["kind"], i, short(d), short(share["T1"]), short(share["T2"]),
                          short(share["e"]), short(share["z"]))
        seq = self.next_seq()
        link.send(sign_request(self.private_key(), self.name, seq, "decryption-share", body))
        reply = link.recv()
        if reply.get("accepted"):
            self.log.info("server accepted my share; job #%d is %s %s", job_id, reply.get("status"),
                          reply.get("result") or "")
        else:
            self.log.info("server REJECTED my share: %s", reply.get("error"))
        return reply


# ------------------------------------------------------------ commands

def run_command(m: Member, args) -> None:
    log = m.log
    cmd = args.cmd
    if cmd == "keygen":
        key = generate_keypair()
        save_private_key(key, private_key_path(m.name))
        public_key_path(m.name).write_text(public_key_to_pem(key.public_key()), encoding="ascii")
        log.info("created %s's P-256 key pair; public key in %s", m.name, public_key_path(m.name))
        return
    if cmd == "register":
        link = m.connect()
        try:
            m.register(link)
        finally:
            link.close()
        return

    link = m.session()
    try:
        if cmd == "login":
            log.info("logged in; nothing else to do")
        elif cmd == "spend":
            reply = m.request(link, "spend", {"amount": args.amount, "reason": args.reason})
            log.info("spend %d (%s) is ledger entry #%d", args.amount, args.reason, reply["entry"])
        elif cmd == "ledger":
            for e in m.request(link, "ledger", {})["ledger"]:
                log.info("ledger #%d: %s seq %d spend %d (%s)", e["entry"], e["member"], e["seq"],
                         e["amount"], e["reason"])
        elif cmd == "check-share":
            m.check_share(link, m.fetch_setup(link))
        elif cmd == "open-vault":
            job = m.request(link, "open-vault", {})["job"]
            log.info("opening job #%d created: members now run `decrypt --job %d`", job, job)
        elif cmd == "jobs":
            for j in m.request(link, "list-jobs", {})["jobs"]:
                log.info("job #%d %s (vote %s): %s, accepted %s, rejected %s", j["id"], j["kind"],
                         j["vote"], j["status"], j["accepted"], j["rejected"])
        elif cmd == "decrypt":
            m.decrypt(link, args.job)
        elif cmd == "propose-vote":
            vote = m.request(link, "propose-vote", {"amount": args.amount, "reason": args.reason})["vote"]
            log.info("vote #%d opened: members now run `vote --vote %d --choice yes|no`", vote, vote)
        elif cmd == "vote":
            setup = m.fetch_setup(link)
            h = unhx(setup["commitments"][0])
            v = 1 if args.choice == "yes" else 0
            c1, c2 = encrypt_vote(v, h)
            sig = sign_ballot(m.private_key(), m.name, args.vote, c1, c2)
            log.info("ballot for vote #%d: my vote %s encrypted as c1=%s c2=%s, ballot signed",
                     args.vote, args.choice, short(c1), short(c2))
            reply = m.request(link, "ballot", {"vote": args.vote, "c1": hx(c1), "c2": hx(c2),
                                               "ballot_sig": sig})
            if "job" in reply:
                log.info("all ballots are in: tally job #%d created; 3 members run `decrypt --job %d`",
                         reply["job"], reply["job"])
        elif cmd == "close-vote":
            job = m.request(link, "close-vote", {"vote": args.vote})["job"]
            log.info("vote #%d closed: tally job #%d created", args.vote, job)
        elif cmd == "vote-status":
            reply = m.request(link, "vote-status", {"vote": args.vote})
            log.info("vote #%d: %s, voters %s", args.vote, reply["vote"], reply["voters"])
    finally:
        link.close()


def main() -> None:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--name", required=True, help="M1 .. Mn")
    common.add_argument("--host", default=HOST)
    common.add_argument("--port", type=int, default=SERVER_PORT, help="6000 to go through Mallory")
    common.add_argument("--weak", action="append", default=[], choices=IMPLEMENTED_WEAKNESSES)
    common.add_argument("--mode", default="interactive", choices=["interactive", "noninteractive"],
                        help="login mode")
    common.add_argument("--cert", default=None, help="use another certificate file (refusal demo)")

    parser = argparse.ArgumentParser(description="Treasury member")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("keygen", "register", "login", "ledger", "check-share", "open-vault", "jobs"):
        sub.add_parser(name, parents=[common])
    p = sub.add_parser("spend", parents=[common])
    p.add_argument("--amount", type=int, required=True)
    p.add_argument("--reason", required=True)
    p = sub.add_parser("decrypt", parents=[common])
    p.add_argument("--job", type=int, required=True)
    p.add_argument("--cheat", action="store_true", help="send d_i * g instead of d_i (attack A5)")
    p = sub.add_parser("propose-vote", parents=[common])
    p.add_argument("--amount", type=int, required=True)
    p.add_argument("--reason", required=True)
    p = sub.add_parser("vote", parents=[common])
    p.add_argument("--vote", type=int, required=True)
    p.add_argument("--choice", required=True, choices=["yes", "no"])
    for name in ("close-vote", "vote-status"):
        p = sub.add_parser(name, parents=[common])
        p.add_argument("--vote", type=int, required=True)
    args = parser.parse_args()
    if not hasattr(args, "cheat"):
        args.cheat = False
    validate_group()
    if not is_member_name(args.name):
        parser.error("--name must be M1, M2, ...")
    log = get_logger(args.name)
    try:
        run_command(Member(args, log), args)
    except (MemberError, ChannelError, ProtocolError, OSError) as exc:
        log.info("STOPPED: %s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
