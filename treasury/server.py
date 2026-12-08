"""The treasury server.

  python -m treasury.server keygen            create the server's own P-256 key pair
  python -m treasury.server run [--weak NAME] listen on 127.0.0.1:5050

For every connection: the signed handshake (Milestone 1), then the member may
register its login key, log in (interactive or non-interactive), and send
signed requests. Requests drive Milestones 2 and 3: opening the vault from t
decryption shares, and tallying encrypted votes.

State that must survive a restart (registrations, last seq per member, the
ledger, opening jobs, votes) is kept in runtime/data/server/state.json.
"""
import argparse
import socket
import sys
import threading
from datetime import datetime

from cryptography.exceptions import InvalidTag

from .channel import ChannelError, server_handshake
from .config import (HOST, IMPLEMENTED_WEAKNESSES, SERVER_PORT, SOCKET_TIMEOUT_SECONDS,
                     member_index, validate_group)
from .framing import ProtocolError
from .group import hx, is_group_element, short, unhx
from .keys import (generate_keypair, load_private_key, load_public_key, public_key_to_pem,
                   save_private_key, verify)
from .logging_utils import get_logger
from .login import login_hash, new_challenge, verify_schnorr
from .opening import combine_decryption_shares, elgamal_decrypt, verify_decryption_share
from .requests import check_request
from .sharing import verification_key
from .storage import (certificate_path, founder_public_key_path, private_key_path, program_dir,
                      public_key_path, read_json, server_inbox, write_json)
from .vault import unlock_vault
from .voting import find_total, multiply_ballots, verify_ballot


class BadMessage(Exception):
    """A malformed or unacceptable message: reply with an error, keep the connection."""


def fresh_state() -> dict:
    return {"registered": {}, "last_seq": {}, "ledger": [], "jobs": {}, "votes": {},
            "next_job": 1, "next_vote": 1, "complaints": []}


class TreasuryServer:
    def __init__(self, weak: set, log, cert_file=None):
        self.weak = weak
        self.log = log
        self.key = load_private_key(private_key_path("server"))
        self.cert = read_json(cert_file or certificate_path("server"))
        self.founder_pub = load_public_key(founder_public_key_path())
        self.dir = program_dir("server")
        self.state_path = self.dir / "state.json"
        self.state = read_json(self.state_path) if self.state_path.exists() else fresh_state()
        self.lock = threading.RLock()
        self.issued_nonces = set()  # login nonces N handed out and not yet used
        self._setup_cache = (None, None)

    # ------------------------------------------------------------ helpers
    def save(self) -> None:
        write_json(self.state_path, self.state)

    def load_setup(self) -> dict:
        """The founder's signed setup (commitments + vault), checked against founder.pub."""
        path = server_inbox() / "setup.json"
        if not path.exists():
            raise BadMessage("the founder has not run `deal` yet")
        mtime = path.stat().st_mtime
        if self._setup_cache[0] == mtime:
            return self._setup_cache[1]
        setup = read_json(path)
        if not verify(self.founder_pub, {k: v for k, v in setup.items() if k != "sig"}, setup.get("sig")):
            raise BadMessage("setup.json is not signed by the founder")
        self._setup_cache = (mtime, setup)
        return setup

    # ------------------------------------------------------------ networking
    def serve(self, host: str, port: int) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((host, port))
            listener.listen()
            listener.settimeout(1.0)  # so Ctrl+C works on Windows
            mode = ", ".join(f"--weak {w}" for w in sorted(self.weak)) or "secure"
            self.log.info("listening on %s:%d (%s)", host, port, mode)
            while True:
                try:
                    conn, address = listener.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self.handle_connection, args=(conn, address),
                                 daemon=True).start()

    def handle_connection(self, conn: socket.socket, address) -> None:
        conn.settimeout(SOCKET_TIMEOUT_SECONDS)
        try:
            link, name, member_pub = server_handshake(conn, self.cert, self.key, self.founder_pub,
                                                      self.log, self.weak)
        except (ChannelError, ProtocolError, OSError, KeyError, ValueError, TypeError) as exc:
            self.log.info("handshake from port %d REJECTED: %s; connection closed", address[1], exc)
            conn.close()
            return
        session = {"name": name, "pub": member_pub, "logged_in": False}
        try:
            while True:
                msg = link.recv()
                if not isinstance(msg, dict):
                    raise ChannelError("message is not a JSON object")
                try:
                    reply = self.dispatch(link, session, msg)
                except BadMessage as exc:
                    reply = {"type": "error", "ok": False, "error": str(exc)}
                link.send(reply)
                if reply.get("close"):
                    break
        except ChannelError as exc:
            if "closed by peer" in str(exc):
                self.log.info("connection from %s ended", name)
            else:
                self.log.info("connection from %s CLOSED: %s", name, exc)
        except (OSError, ProtocolError) as exc:
            self.log.info("connection from %s lost: %s", name, exc)
        finally:
            link.close()

    def dispatch(self, link, session: dict, msg: dict) -> dict:
        kind = msg.get("type")
        if kind == "register":
            return self.on_register(session, msg)
        if kind == "login":
            return self.on_login(link, session, msg)
        if kind == "request":
            return self.on_request(session, msg)
        raise BadMessage(f"unknown message type {kind!r}")

    # ------------------------------------------------------------ Milestone 1: registration and login
    def on_register(self, session: dict, msg: dict) -> dict:
        name = session["name"]
        try:
            X_M = unhx(msg.get("X_M"))
        except ValueError as exc:
            raise BadMessage(str(exc))
        if not is_group_element(X_M):
            self.log.info("register %s: X_M=%s is not a group element, rejected", name, short(X_M))
            raise BadMessage("X_M is not a group element")
        with self.lock:
            registered = self.state["registered"]
            if name in registered:
                self.log.info("register %s: already registered with X_M=%s; keeping the first one",
                              name, short(unhx(registered[name])))
                return {"type": "registered", "ok": True, "first": False}
            registered[name] = hx(X_M)
            self.save()
        self.log.info("register %s: X_M=%s stored", name, short(X_M))
        return {"type": "registered", "ok": True, "first": True}

    def on_login(self, link, session: dict, msg: dict) -> dict:
        name = session["name"]
        X_M_hex = self.state["registered"].get(name)
        if X_M_hex is None:
            self.log.info("login %s: not registered, rejected", name)
            return {"type": "login-result", "ok": False, "error": "not registered", "close": True}
        X_M = unhx(X_M_hex)
        mode = msg.get("mode")
        try:
            if mode == "interactive":
                R = unhx(msg.get("R"))
                e = new_challenge()  # 128 random bits
                link.send({"type": "challenge", "e": hx(e)})
                z = unhx(link.recv().get("z"))
                ok = verify_schnorr(R, z, e, X_M)
                self.log.info("login %s (interactive): R=%s e=%s z=%s  g^z = R*X^e: %s",
                              name, short(R), short(e), short(z), "OK" if ok else "FAILED")
            elif mode == "noninteractive":
                N = new_challenge()
                with self.lock:
                    self.issued_nonces.add(N)
                link.send({"type": "nonce", "N": hx(N)})
                proof = link.recv()
                R, z = unhx(proof.get("R")), unhx(proof.get("z"))
                with self.lock:  # each N is accepted only once
                    fresh = N in self.issued_nonces
                    self.issued_nonces.discard(N)
                no_nonce = "no-nonce" in self.weak
                e = login_hash(name, X_M, R, N, weak_no_nonce=no_nonce)
                ok = fresh and verify_schnorr(R, z, e, X_M)
                how = "e=H(login, name, X_M, R) WEAK no-nonce: N NOT in the hash" if no_nonce \
                    else "e=H(login, name, X_M, R, N)"
                self.log.info("login %s (non-interactive): N=%s R=%s %s=%s z=%s  g^z = R*X^e: %s",
                              name, short(N), short(R), how, short(e), short(z),
                              "OK" if ok else "FAILED")
            else:
                raise BadMessage(f"unknown login mode {mode!r}")
        except (ValueError, AttributeError) as exc:
            self.log.info("login %s: malformed login message (%s), rejected", name, exc)
            ok = False
        session["logged_in"] = ok
        return {"type": "login-result", "ok": ok, "close": not ok}

    # ------------------------------------------------------------ Milestone 1: signed requests
    def on_request(self, session: dict, msg: dict) -> dict:
        name, op, seq = session["name"], msg.get("op"), msg.get("seq")
        if not session["logged_in"]:
            self.log.info("request %s seq %s %s: not logged in, rejected", name, seq, op)
            raise BadMessage("log in first")
        with self.lock:
            last = self.state["last_seq"].get(name, 0)
            ok, reason = check_request(session["pub"], name, msg, last)
            if not ok:
                self.log.info("request %s seq %s %s %s: %s, rejected", name, seq, op,
                              _brief(msg.get("body")), reason)
                return {"type": "response", "ok": False, "seq": seq, "error": reason}
            self.state["last_seq"][name] = seq
            self.save()
        handler = getattr(self, "op_" + str(op).replace("-", "_"), None)
        if handler is None:
            self.log.info("request %s seq %s %s: signature OK, but unknown operation", name, seq, op)
            return {"type": "response", "ok": False, "seq": seq, "error": f"unknown op {op}"}
        try:
            with self.lock:
                result = handler(session, seq, msg["body"])
        except BadMessage as exc:
            self.log.info("request %s seq %s %s: signature OK, but refused: %s", name, seq, op, exc)
            return {"type": "response", "ok": False, "seq": seq, "error": str(exc)}
        except (KeyError, ValueError, TypeError) as exc:
            self.log.info("request %s seq %s %s: signature OK, but bad body (%s)", name, seq, op, exc)
            return {"type": "response", "ok": False, "seq": seq, "error": f"bad body: {exc}"}
        return {"type": "response", "ok": result.pop("ok", True), "seq": seq, **result}

    def op_spend(self, session, seq, body) -> dict:
        amount, reason = body["amount"], str(body["reason"])
        if not isinstance(amount, int) or amount <= 0:
            raise BadMessage("amount must be a positive whole number")
        ledger = self.state["ledger"]
        entry = {"entry": len(ledger) + 1, "member": session["name"], "seq": seq, "op": "spend",
                 "amount": amount, "reason": reason, "time": datetime.now().isoformat(timespec="seconds")}
        ledger.append(entry)
        self.save()
        self.log.info("request %s seq %d spend %d (%s): signature OK, added to ledger as entry #%d",
                      session["name"], seq, amount, reason, entry["entry"])
        return {"entry": entry["entry"]}

    def op_ledger(self, session, seq, body) -> dict:
        self.log.info("request %s seq %d ledger: signature OK, sent %d entries",
                      session["name"], seq, len(self.state["ledger"]))
        return {"ledger": self.state["ledger"]}

    # ------------------------------------------------------------ Milestone 2: the vault
    def op_get_setup(self, session, seq, body) -> dict:
        setup = self.load_setup()
        self.log.info("request %s seq %d get-setup: signature OK, sent the founder's signed "
                      "commitments (t=%d, n=%d)", session["name"], seq, setup["t"], setup["n"])
        return {"setup": setup}

    def op_complaint(self, session, seq, body) -> dict:
        reason = str(body.get("reason", ""))
        self.state["complaints"].append({"member": session["name"], "reason": reason})
        self.save()
        self.log.info("COMPLAINT from %s (signed, seq %d): %s", session["name"], seq, reason)
        return {}

    def _new_job(self, kind: str, c1: int, c2: int, vote=None) -> dict:
        setup = self.load_setup()
        job_id = self.state["next_job"]
        self.state["next_job"] += 1
        job = {"id": job_id, "kind": kind, "c1": hx(c1), "c2": hx(c2), "vote": vote,
               "t": setup["t"], "status": "collecting", "shares": {}, "accepted": [],
               "rejected": [], "result": None}
        self.state["jobs"][str(job_id)] = job
        self.save()
        return job

    def op_open_vault(self, session, seq, body) -> dict:
        vault = self.load_setup()["vault"]
        job = self._new_job("vault", unhx(vault["c1"]), unhx(vault["c2"]))
        self.log.info("request %s seq %d open-vault: signature OK; opening job #%d created for "
                      "c1=%s c2=%s, waiting for %d decryption shares",
                      session["name"], seq, job["id"], short(vault["c1"]), short(vault["c2"]), job["t"])
        return {"job": job["id"]}

    def op_list_jobs(self, session, seq, body) -> dict:
        jobs = [{k: j[k] for k in ("id", "kind", "status", "vote", "accepted", "rejected", "t")}
                for j in self.state["jobs"].values()]
        return {"jobs": jobs}

    def op_get_job(self, session, seq, body) -> dict:
        job = self._job(body["job"])
        return {"job": {k: job[k] for k in ("id", "kind", "status", "c1", "vote", "accepted", "t", "result")}}

    def _job(self, job_id) -> dict:
        job = self.state["jobs"].get(str(job_id))
        if job is None:
            raise BadMessage(f"no job #{job_id}")
        return job

    def op_decryption_share(self, session, seq, body) -> dict:
        name = session["name"]
        job = self._job(body["job"])
        if job["status"] != "collecting":
            raise BadMessage(f"job #{job['id']} is already {job['status']}")
        if name in job["accepted"]:
            raise BadMessage(f"{name} already sent a share for job #{job['id']}")
        setup = self.load_setup()
        i = member_index(name)  # the share index comes from the certificate, not the message
        if i > setup["n"]:
            raise BadMessage(f"{name} has no share (n={setup['n']})")
        c1, d = unhx(job["c1"]), unhx(body["d"])
        if "no-proof" in self.weak:
            if not is_group_element(d):
                raise BadMessage("d is not a group element")
            self.log.info("decryption share from %s for job #%d: d=%s  WEAK no-proof: accepted "
                          "WITHOUT any proof", name, job["id"], short(d))
        else:
            commitments = [unhx(C) for C in setup["commitments"]]
            h_i = verification_key(i, commitments)
            try:
                T1, T2, z = unhx(body["T1"]), unhx(body["T2"]), unhx(body["z"])
                ok, e = verify_decryption_share(i, c1, h_i, d, T1, T2, z)
            except (KeyError, ValueError):
                ok, e, T1, T2, z = False, 0, 0, 0, 0
            if not ok:
                job["rejected"].append(name)
                self.save()
                self.log.info("decryption share from %s for job #%d: d=%s h_%d=%s proof FAILED, "
                              "rejected (%d of %d valid shares so far)", name, job["id"], short(d), i,
                              short(h_i), len(job["accepted"]), job["t"])
                return {"ok": False, "accepted": False, "status": job["status"], "error": "proof FAILED"}
            self.log.info("decryption share from %s for job #%d: d=%s T1=%s T2=%s e=%s z=%s  "
                          "g^z = T1*h_%d^e OK, c1^z = T2*d^e OK, accepted (%d of %d)",
                          name, job["id"], short(d), short(T1), short(T2), short(e), short(z), i,
                          len(job["accepted"]) + 1, job["t"])
        job["shares"][str(i)] = hx(d)
        job["accepted"].append(name)
        if len(job["shares"]) >= job["t"]:
            self._finish_job(job, setup)
        self.save()
        return {"accepted": True, "status": job["status"], "result": job["result"]}

    def _finish_job(self, job: dict, setup: dict) -> None:
        shares = {int(i): unhx(d) for i, d in job["shares"].items()}
        D, lambdas = combine_decryption_shares(shares)
        m = elgamal_decrypt(unhx(job["c2"]), D)
        members = ", ".join(f"M{i}" for i in sorted(shares))
        self.log.info("job #%d: combining shares of %s: %s  D=prod d_i^lambda_i=%s  m=c2*D^-1=%s",
                      job["id"], members, " ".join(f"lambda_{i}={short(l)}" for i, l in lambdas.items()),
                      short(D), short(m))
        if job["kind"] == "vault":
            vault = setup["vault"]
            try:
                plaintext = unlock_vault(m, bytes.fromhex(vault["nonce"]), bytes.fromhex(vault["ciphertext"]))
            except InvalidTag:
                job["status"] = "failed"
                job["result"] = {"error": "the vault did not open"}
                self.log.info("job #%d: VAULT DID NOT OPEN: AES-GCM check failed for m=%s. Shares of %s "
                              "were combined, and nothing tells us which one was wrong.",
                              job["id"], short(m), members)
                return
            out = self.dir / f"opened_{vault['filename']}"
            out.write_bytes(plaintext)
            first_line = plaintext.decode("utf-8", "replace").strip().splitlines()[0][:60] if plaintext else ""
            job["status"] = "opened"
            job["result"] = {"file": out.name, "bytes": len(plaintext), "first_line": first_line}
            self.log.info("job #%d: VAULT OPENED with %s: %d bytes written to %s; first line: %r",
                          job["id"], members, len(plaintext), out, first_line)
        else:
            vote = self.state["votes"][str(job["vote"])]
            T = find_total(m, setup["n"])
            if T is None:
                job["status"] = "failed"
                vote["status"] = "failed"
                job["result"] = {"error": "the total is not in 0..n"}
                self.log.info("job #%d: tally of vote #%d did NOT decrypt to any T in 0..%d: a share was wrong",
                              job["id"], vote["id"], setup["n"])
                return
            passed = T >= setup["t"]  # "passes if T is at least 3" (3 = t in the project)
            vote["status"] = "passed" if passed else "rejected"
            vote["yes"] = T
            job["status"] = "opened"
            job["result"] = {"yes": T, "ballots": len(vote["ballots"]), "passed": passed}
            self.log.info("vote #%d result: g^T=%s -> T=%d yes out of %d ballots -> spend %d (%s) %s",
                          vote["id"], short(m), T, len(vote["ballots"]), vote["amount"], vote["reason"],
                          "PASSES" if passed else "is REJECTED")

    # ------------------------------------------------------------ Milestone 3: the vote
    def op_propose_vote(self, session, seq, body) -> dict:
        self.load_setup()  # the vote is encrypted under the vault key h
        amount, reason = body["amount"], str(body["reason"])
        if not isinstance(amount, int) or amount <= 0:
            raise BadMessage("amount must be a positive whole number")
        vote_id = self.state["next_vote"]
        self.state["next_vote"] += 1
        self.state["votes"][str(vote_id)] = {"id": vote_id, "proposer": session["name"], "amount": amount,
                                             "reason": reason, "status": "open", "ballots": {}}
        self.save()
        self.log.info("request %s seq %d propose-vote spend %d (%s): signature OK; vote #%d opened",
                      session["name"], seq, amount, reason, vote_id)
        return {"vote": vote_id}

    def op_ballot(self, session, seq, body) -> dict:
        name = session["name"]
        vote = self.state["votes"].get(str(body["vote"]))
        if vote is None:
            raise BadMessage(f"no vote #{body['vote']}")
        if vote["status"] != "open":
            raise BadMessage(f"vote #{vote['id']} is {vote['status']}")
        if name in vote["ballots"]:
            raise BadMessage(f"{name} already voted in vote #{vote['id']}: one ballot per member")
        c1, c2 = unhx(body["c1"]), unhx(body["c2"])
        if not (is_group_element(c1) and is_group_element(c2)):
            raise BadMessage("ballot values are not group elements")
        if not verify_ballot(session["pub"], name, vote["id"], c1, c2, body.get("ballot_sig")):
            self.log.info("ballot from %s for vote #%d: c1=%s c2=%s ballot signature FAILED, rejected",
                          name, vote["id"], short(c1), short(c2))
            raise BadMessage("ballot signature FAILED")
        vote["ballots"][name] = {"c1": hx(c1), "c2": hx(c2)}
        n = self.load_setup()["n"]
        self.log.info("ballot from %s for vote #%d: c1=%s c2=%s ballot signature OK, accepted "
                      "(%d of %d ballots); the vote itself stays encrypted",
                      name, vote["id"], short(c1), short(c2), len(vote["ballots"]), n)
        result = {"ballots": len(vote["ballots"])}
        if len(vote["ballots"]) >= n:
            result["job"] = self._close_vote(vote)
        self.save()
        return result

    def op_close_vote(self, session, seq, body) -> dict:
        vote = self.state["votes"].get(str(body["vote"]))
        if vote is None or vote["status"] != "open":
            raise BadMessage("no open vote with that number")
        if not vote["ballots"]:
            raise BadMessage("no ballots yet")
        job_id = self._close_vote(vote)
        self.save()
        return {"job": job_id}

    def _close_vote(self, vote: dict) -> int:
        ballots = [(unhx(b["c1"]), unhx(b["c2"])) for b in vote["ballots"].values()]
        C = multiply_ballots(ballots)
        vote["status"] = "tallying"
        job = self._new_job("tally", C.c1, C.c2, vote=vote["id"])
        vote["job"] = job["id"]
        self.log.info("vote #%d closed with %d ballots: C1=prod c1=%s C2=prod c2=%s; decryption job #%d "
                      "created (only the total will be decrypted)",
                      vote["id"], len(ballots), short(C.c1), short(C.c2), job["id"])
        return job["id"]

    def op_vote_status(self, session, seq, body) -> dict:
        vote = self.state["votes"].get(str(body["vote"]))
        if vote is None:
            raise BadMessage("no vote with that number")
        return {"vote": {k: v for k, v in vote.items() if k != "ballots"},
                "voters": sorted(vote["ballots"])}


def _brief(body) -> str:
    if isinstance(body, dict) and "amount" in body:
        return f"{body.get('amount')}"
    return ""


def cmd_keygen(args, log) -> None:
    key = generate_keypair()
    save_private_key(key, private_key_path("server"))
    public_key_path("server").write_text(public_key_to_pem(key.public_key()), encoding="ascii")
    log.info("created the server's P-256 key pair; public key in %s", public_key_path("server"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury server")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    run = sub.add_parser("run")
    run.add_argument("--host", default=HOST)
    run.add_argument("--port", type=int, default=SERVER_PORT)
    run.add_argument("--weak", action="append", default=[], choices=IMPLEMENTED_WEAKNESSES)
    run.add_argument("--cert", default=None, help="use another certificate file (refusal demo)")
    args = parser.parse_args()
    validate_group()
    log = get_logger("server")
    if args.cmd == "keygen":
        cmd_keygen(args, log)
        return
    for path in (private_key_path("server"), founder_public_key_path(), certificate_path("server")):
        if not path.exists():
            sys.exit(f"missing {path}: run the setup first (scripts/setup.ps1)")
    server = TreasuryServer(set(args.weak), log, args.cert)
    try:
        server.serve(args.host, args.port)
    except KeyboardInterrupt:
        log.info("stopped")


if __name__ == "__main__":
    main()
