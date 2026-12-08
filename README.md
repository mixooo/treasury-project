# Treasury Project

A student club's treasury security system, built on the official starter, with
three milestones and their attacks. Everything runs on `127.0.0.1`.

- **Milestone 1** — secure channel and login: founder-signed P-256
  certificates, a signed ephemeral ECDH handshake, AES-256-GCM frames with
  per-direction counters, zero-knowledge (Schnorr) login, signed requests.
- **Milestone 2** — the treasury key: Shamir 3-of-5 sharing with Feldman
  commitments, an ElGamal vault, Chaum-Pedersen decryption proofs, Lagrange
  combination. Any 3 members open the vault; the key is never rebuilt.
- **Milestone 3** — the private vote: additively homomorphic ballots that are
  multiplied together, with only the total decrypted.

See `DESIGN.md` for the value table, message flows and the one-line attack
summaries.

## Setup

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

Set `GROUP` in `treasury/config.py` to the group's student IDs, sorted and
joined with `-`. Then run a fresh setup, which deletes `runtime/` and recreates
every key, certificate, share and the vault (this is the examiner's "fresh
start"):

```powershell
.\scripts\setup.ps1            # defaults to t=3, n=5
.\scripts\setup.ps1 -T 2 -N 4  # other thresholds the examiner may ask for
```

## Run the system

Each program runs in its own terminal. Start the server first:

```powershell
python -m treasury.server run
```

### Milestone 1

```powershell
python -m treasury.member register --name M1
python -m treasury.member register --name M2
python -m treasury.member spend --name M1 --amount 50 --reason pizza --mode interactive
python -m treasury.member spend --name M2 --amount 30 --reason snacks --mode noninteractive
python -m treasury.member ledger --name M1
```

Refused-certificate demo (server signature wrong, another group, wrong name):

```powershell
python -m treasury.founder fake-cert --kind other-signer --subject M1
python -m treasury.member spend --name M1 --amount 5 --reason test --cert runtime\data\M1\fake_other-signer.json
```

### Milestone 2 — open the vault

```powershell
python -m treasury.member register --name M3
python -m treasury.member register --name M5
python -m treasury.member check-share --name M3
python -m treasury.member open-vault --name M1        # creates opening job #1
python -m treasury.member decrypt --name M1 --job 1
python -m treasury.member decrypt --name M3 --job 1
python -m treasury.member decrypt --name M5 --job 1   # vault opens on the 3rd share
```

Open again with M2, M4, M5 for the same file; two members alone leave the job
at "collecting".

### Milestone 3 — the vote

```powershell
python -m treasury.member propose-vote --name M1 --amount 200 --reason "club trip"
python -m treasury.member vote --name M1 --vote 1 --choice yes
python -m treasury.member vote --name M2 --vote 1 --choice yes
python -m treasury.member vote --name M3 --vote 1 --choice no
python -m treasury.member vote --name M4 --vote 1 --choice yes
python -m treasury.member vote --name M5 --vote 1 --choice no   # 5th ballot closes the vote -> tally job
python -m treasury.member jobs --name M1                        # find the tally job number
python -m treasury.member decrypt --name M1 --job <J>
python -m treasury.member decrypt --name M3 --job <J>
python -m treasury.member decrypt --name M5 --job <J>           # reveals only the total
```

## Attacks

Every attack is shown weak first, then secure. Full step-by-step runs, with the
weakness flags and what to point at, are in `scripts/`:

```powershell
.\scripts\attack_A1.ps1   # unsigned handshake, man in the middle (mandatory)
.\scripts\attack_A5.ps1   # cheating member, missing decryption proof (mandatory)
.\scripts\attack_A4.ps1   # replayed login (our bonus attack)
```

| Attack | Weakness flag | What it shows |
|---|---|---|
| A1 | `--weak unsigned-handshake` | Mallory on port 6000 reads M1's login and requests; the secure handshake makes M1 reject her |
| A5 | `--weak no-proof` | A cheating member breaks the vault silently; with proofs the server rejects the cheat and opens with another member |
| A4 | `--weak no-nonce` | Mallory replays a recorded login; with N in the hash the server rejects the replay |

A5 needs no Mallory program: the cheat is `decrypt ... --cheat`.

## Tests

```powershell
python -m unittest discover -s tests -v
```

34 tests cover the group, certificates, the channel counters, login, sharing,
threshold decryption, the vault and the vote.

## Wireshark captures

Capture on the loopback adapter with the filter
`tcp.port == 5050 || tcp.port == 6000`. The six captures and how to make each
one are listed in `DESIGN.md`. Keep the matching `runtime/logs/*.log` with each
capture.

## Layout

```text
treasury/
  config.py      GROUP, ports, t/n, weakness names
  group.py       the 2048-bit group p, q, g (RFC 3526 group 14)
  encoding.py    canonical JSON and the hash H
  keys.py        P-256 keys and ECDSA signatures
  certificates.py founder-signed certificates
  channel.py     signed handshake, ECDH, AES-GCM frames
  login.py       Schnorr zero-knowledge login
  requests.py    signed requests with sequence numbers
  sharing.py     Shamir sharing and Feldman commitments
  opening.py     decryption shares, Chaum-Pedersen proofs, Lagrange
  vault.py       the ElGamal vault and AES-GCM file
  voting.py      homomorphic ballots and the tally
  storage.py     per-program files under runtime/data/
  founder.py     founder: keys, certs, shares, vault, erase
  server.py      the treasury server
  member.py      a club member M1..Mn
  mallory.py     the A1 and A4 attack demonstrations
```
