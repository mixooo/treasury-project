"""Mallory: the attacker in the Milestone 1 attack demonstrations.

This program exists only to show that the SECURE protocol defeats two textbook
attacks. It runs on 127.0.0.1 against our own treasury, started by us with a
--weak flag. Each demo has two halves: the weakened build (the attack works)
and the real build (the exact check that stops it fires).

  python -m treasury.mallory A1          relay on port 6000 between a member and
                                         the server. Under --weak unsigned-handshake
                                         it completes its own key agreement with
                                         each side and can read the member's
                                         login and requests. Under the real build
                                         the member rejects it, because Mallory
                                         cannot produce the server's signature on
                                         the Y she chose.

  python -m treasury.mallory A4 --as M1  replay the (R, z) recorded during A1 as a
                                         login for M1. Works only under
                                         --weak no-nonce; the real build rejects it
                                         because the server's one-time N is inside
                                         the login hash.

The cheating-member attack (A5) needs no Mallory: it is a member run with
`decrypt ... --cheat` (see treasury/member.py).
"""
import argparse
import socket
import sys
import threading

from cryptography.hazmat.primitives.asymmetric import ec

from .channel import (ChannelError, SecureChannel, derive_directional_keys, load_point,
                      new_ephemeral)
from .config import HOST, MALLORY_PORT, SERVER_PORT, SOCKET_TIMEOUT_SECONDS, validate_group
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .group import short, unhx
from .logging_utils import get_logger
from .storage import program_dir, read_json, write_json

log = None
SERVER = (HOST, SERVER_PORT)


def recorded_path():
    return program_dir("mallory") / "recorded_login.json"


# ---------------------------------------------------------------- A1

def _own_side(sock, peer_first_msg, is_server_side):
    """Agree a key with one side using Mallory's own ephemeral value.

    This only completes when nobody signs the handshake (the weakened build).
    In the real build the peer checks a signature Mallory cannot produce, and
    closes the connection here -- which is exactly the point of the demo.
    """
    secret, point = new_ephemeral()
    if is_server_side:
        send_json(sock, {"cert": peer_first_msg["cert"], "X": point})
        reply = recv_json(sock)
        if reply is None or reply.get("sig") is not None:
            raise ChannelError("server expects a signed handshake: secure build stopped Mallory")
        peer_point, name = reply["Y"], peer_first_msg["cert"]["name"]
        send_json(sock, {"sig": None})  # handshake message 3 to the server
        shared = secret.exchange(ec.ECDH(), load_point(peer_point))
        k_ms, k_sm = derive_directional_keys(shared, name, point, peer_point)
        return SecureChannel(k_ms, k_sm), name, point, peer_point
    name = peer_first_msg["cert"]["name"]
    their_X = peer_first_msg["X"]
    send_json(sock, {"cert": _server_cert(), "Y": point, "sig": None})
    third = recv_json(sock)
    if third is None or third.get("sig") is not None:
        raise ChannelError("member expects a signed handshake: secure build stopped Mallory")
    shared = secret.exchange(ec.ECDH(), load_point(their_X))
    k_ms, k_sm = derive_directional_keys(shared, name, their_X, point)
    return SecureChannel(k_sm, k_ms), name, their_X, point


def _server_cert():
    from .storage import certificate_path
    return read_json(certificate_path("server"))


def _read_clear(channel, payload):
    try:
        return channel.decrypt(payload)
    except ChannelError:
        return None


def handle_a1(member_sock):
    """One member connection: relay to the server, reading what crosses Mallory."""
    try:
        first = recv_json(member_sock)
        member_chan, name, mX, _ = _own_side(member_sock, first, is_server_side=False)
        server_sock = socket.create_connection(SERVER, timeout=SOCKET_TIMEOUT_SECONDS)
        server_chan, _, sX, _ = _own_side(server_sock, first, is_server_side=True)
    except (ChannelError, ProtocolError, OSError, KeyError, TypeError) as exc:
        log.info("A1: handshake with %s failed: %s", HOST, exc)
        return
    log.info("A1: in the middle of %s. The member's X=%s differs from the X the server sees=%s",
             name, short(mX[2:]), short(sX[2:]))
    _pump(member_sock, server_sock, member_chan, server_chan, name)


def _pump(member_sock, server_sock, member_chan, server_chan, name):
    """Relay frames both ways. On the member->server side, read the plaintext."""
    def member_to_server():
        try:
            while True:
                frame = recv_frame(member_sock)
                if frame is None:
                    break
                clear = _read_clear(member_chan, frame)
                if clear is not None:
                    _note(name, clear)
                    send_frame(server_sock, server_chan.encrypt(clear))
                else:
                    send_frame(server_sock, frame)
        except (OSError, ProtocolError, ChannelError):
            pass
        finally:
            server_sock.close()

    def server_to_member():
        try:
            while True:
                frame = recv_frame(server_sock)
                if frame is None:
                    break
                clear = _read_clear(server_chan, frame)
                send_frame(member_sock, member_chan.encrypt(clear) if clear is not None else frame)
        except (OSError, ProtocolError, ChannelError):
            pass
        finally:
            member_sock.close()

    t1 = threading.Thread(target=member_to_server, daemon=True)
    t2 = threading.Thread(target=server_to_member, daemon=True)
    t1.start(); t2.start(); t1.join(); t2.join()


def _note(name, clear):
    """Log the cleartext Mallory recovered, and record a login for the A4 replay."""
    import json
    try:
        msg = json.loads(clear.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return
    kind = msg.get("type")
    if kind == "login-proof":
        write_json(recorded_path(), {"name": name, "R": msg.get("R"), "z": msg.get("z")})
        log.info("A1: READ %s login proof R=%s z=%s (recorded for the A4 replay demo)",
                 name, short(unhx(msg["R"])), short(unhx(msg["z"])))
    elif kind == "login-response":
        log.info("A1: READ %s login response z=%s", name, short(unhx(msg["z"])))
    elif kind == "request":
        log.info("A1: READ %s request seq %s op %s body %s (signed, so Mallory cannot change it)",
                 name, msg.get("seq"), msg.get("op"), msg.get("body"))
    else:
        log.info("A1: READ %s message type %s", name, kind)


# ---------------------------------------------------------------- A4

def handle_a4(name):
    """Replay the (R, z) recorded during A1 as a fresh login for `name`.

    Mallory holds `name`'s certificate (it is public) and the recorded proof,
    but not the login secret. She connects to the server, presents the
    certificate with no handshake signature (so this only gets past an
    unsigned handshake), and replays (R, z). The server rejects it in the real
    build, because its one-time N is bound into the login hash and never
    repeats.
    """
    from .storage import certificate_path
    rec = read_json(recorded_path()) if recorded_path().exists() else None
    if not rec or rec.get("name") != name:
        sys.exit(f"no recorded login for {name}; run the A1 demo first")
    cert = read_json(certificate_path(name))
    sock = socket.create_connection(SERVER, timeout=SOCKET_TIMEOUT_SECONDS)
    try:
        secret, point = new_ephemeral()
        send_json(sock, {"cert": cert, "X": point})
        reply = recv_json(sock)
        if reply is None or reply.get("sig") is not None:
            log.info("A4: the server signed its handshake and expects mine (which I cannot make without "
                     "%s's key): secure build, replay blocked at the handshake", name)
            return
        send_json(sock, {"sig": None})  # handshake message 3 (only an unsigned handshake accepts this)
        shared = secret.exchange(ec.ECDH(), load_point(reply["Y"]))
        k_ms, k_sm = derive_directional_keys(shared, name, point, reply["Y"])
        chan = SecureChannel(k_ms, k_sm)
        send_frame(sock, chan.encrypt(b'{"type":"login","mode":"noninteractive"}'))
        nonce_msg = chan.decrypt(recv_frame(sock))
        import json
        N = json.loads(nonce_msg)["N"]
        log.info("A4: server sent N=%s; replaying recorded R=%s z=%s", short(unhx(N)),
                 short(unhx(rec["R"])), short(unhx(rec["z"])))
        proof = ('{"type":"login-proof","R":"%s","z":"%s"}' % (rec["R"], rec["z"])).encode()
        send_frame(sock, chan.encrypt(proof))
        result = json.loads(chan.decrypt(recv_frame(sock)))
        if result.get("ok"):
            log.info("A4: server says login OK for %s -- REPLAY SUCCEEDED (weak no-nonce)", name)
        else:
            log.info("A4: server says login FAILED for %s -- replay rejected (secure: N is in the hash)", name)
    except (ChannelError, ProtocolError, OSError) as exc:
        log.info("A4: replay stopped: %s", exc)
    finally:
        sock.close()


# ---------------------------------------------------------------- entry point

def run_a1_listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, MALLORY_PORT))
        listener.listen()
        listener.settimeout(1.0)
        log.info("A1: on %s:%d, relaying to the server on %d. Point a member at --port %d.",
                 HOST, MALLORY_PORT, SERVER_PORT, MALLORY_PORT)
        while True:
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except KeyboardInterrupt:
                break
            conn.settimeout(SOCKET_TIMEOUT_SECONDS)
            threading.Thread(target=handle_a1, args=(conn,), daemon=True).start()


def main():
    global log
    parser = argparse.ArgumentParser(description="Treasury attack demonstrations (localhost)")
    parser.add_argument("attack", choices=["A1", "A4"])
    parser.add_argument("--as", dest="who", default="M1", help="which member to replay (A4)")
    args = parser.parse_args()
    validate_group()
    log = get_logger("mallory")
    if args.attack == "A1":
        try:
            run_a1_listener()
        except KeyboardInterrupt:
            log.info("A1: stopped")
    else:
        handle_a4(args.who)


if __name__ == "__main__":
    main()
