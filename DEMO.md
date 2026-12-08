# Live demo crib sheet (15 minutes)

One laptop, several terminals, all in `D:\TreasuryProject` with the venv active:

```powershell
.venv\Scripts\activate
```

`$py` below is just `python`. Keep one terminal for the server and one per
member. Start Wireshark on the loopback adapter with filter
`tcp.port == 5050 || tcp.port == 6000` before the parts that need a capture.

---

## 0. Fresh start (examiner watches)

```powershell
.\scripts\setup.ps1
```

This deletes `runtime\`, makes the founder key, every program's key, the signed
certificates, the 3-of-5 shares and commitments, and the encrypted vault, then
erases `s`. Point out: the founder log line "erased s ... from now on s exists
nowhere." For another threshold: `.\scripts\setup.ps1 -T 2 -N 4`.

Start the server (leave it running):

```powershell
python -m treasury.server run
```

---

## 1. Milestone 1 — secure channel and login

```powershell
python -m treasury.member register --name M1
python -m treasury.member register --name M2
python -m treasury.member spend --name M1 --amount 50 --reason pizza --mode interactive
python -m treasury.member spend --name M2 --amount 30 --reason snacks --mode noninteractive
python -m treasury.member ledger --name M1
```

Point at: the handshake "signature OK", the login line `g^z = R*X^e: OK`, and
both spends in the ledger. In Wireshark, the 3 handshake messages are readable
(GROUP in both certs, X, Y), everything after is ciphertext with the nonce
counter 0,1,2,…

Refused certificates (run each; the server closes the connection):

```powershell
python -m treasury.founder fake-cert --kind other-signer --subject M1
python -m treasury.member spend --name M1 --amount 5 --reason x --cert runtime\data\M1\fake_other-signer.json
python -m treasury.founder fake-cert --kind other-group --subject M1
python -m treasury.member spend --name M1 --amount 5 --reason x --cert runtime\data\M1\fake_other-group.json
python -m treasury.founder fake-cert --kind wrong-name --subject M1
python -m treasury.member spend --name M1 --amount 5 --reason x --cert runtime\data\M1\fake_wrong-name.json
```

---

## 2. Milestone 2 — open the vault

```powershell
python -m treasury.member register --name M3
python -m treasury.member register --name M5
python -m treasury.member check-share --name M3
python -m treasury.member open-vault --name M1
python -m treasury.member decrypt --name M1 --job 1
python -m treasury.member decrypt --name M3 --job 1
python -m treasury.member decrypt --name M5 --job 1
```

Point at: each share's proof "accepted (k of 3)", then "VAULT OPENED with
M1, M3, M5." Show it opens again with a different three (register M4 first):

```powershell
python -m treasury.member register --name M4
python -m treasury.member open-vault --name M2
python -m treasury.member decrypt --name M2 --job 2
python -m treasury.member decrypt --name M4 --job 2
python -m treasury.member decrypt --name M5 --job 2
```

Two members cannot: open a job, send only two shares, show it stays
"collecting." Note: no file holds `s` (search `runtime\data`), and the server
only ever computes `m`, never `s`.

---

## 3. Milestone 3 — the private vote

```powershell
python -m treasury.member propose-vote --name M1 --amount 200 --reason "club trip"
python -m treasury.member vote --name M1 --vote 1 --choice yes
python -m treasury.member vote --name M2 --vote 1 --choice yes
python -m treasury.member vote --name M3 --vote 1 --choice yes
python -m treasury.member vote --name M4 --vote 1 --choice no
python -m treasury.member vote --name M5 --vote 1 --choice no
python -m treasury.member jobs --name M1          # note the tally job number, e.g. 3
python -m treasury.member decrypt --name M1 --job 3
python -m treasury.member decrypt --name M3 --job 3
python -m treasury.member decrypt --name M5 --job 3
```

Point at: the server log has no vote in the clear, only `C1`, `C2`, and the
final `T=3 yes -> PASSES`.

---

## 4. Attacks (each: weak, then secure)

Stop the server first; each script runs its own. Record Wireshark where noted.

```powershell
.\scripts\attack_A1.ps1   # mandatory: MITM. Capture 3_A1_mitm.pcapng on the weak half.
.\scripts\attack_A5.ps1   # mandatory: cheating member. Shown with the program logs.
.\scripts\attack_A4.ps1   # bonus: login replay. Capture 5_A4_replay.pcapng on the weak half.
```

For each, read out the four steps: goal + weakness, run it, show the damage,
then the secure run and the exact log line that stops Mallory.

- A1 fix: `channel.py` `member_handshake` — "server signature ... MISSING or INVALID -> closing".
- A5 fix: `opening.py` `verify_decryption_share` — "proof FAILED, rejected", then opens with another member.
- A4 fix: `login.py` `login_hash` — N inside the hash, "g^z = R*X^e: FAILED".

---

## 5. Examiner's new inputs — where to go

| Ask | Do this |
|---|---|
| "Change one character in this signed request, show reject" | edit a byte of the body before sending; server logs "signature FAILED" |
| "Recover my key from two nonce-reusing signatures" | not implemented (we chose A4, not A2) — explain the formula from the guide |
| "Open with 2 of 4 / 4 of 5" | `.\scripts\setup.ps1 -T 2 -N 4`, then open with the right number |
| "Make M4 cheat while opening" | `decrypt --name M4 --job J --cheat` |
| "Replay this login" | `attack_A4.ps1`, or re-send a captured (R,z) |
| "Which packet carries the login?" | Wireshark: the frame right after the 3 handshake messages |
| "Where does GROUP enter this hash / certificate?" | `encoding.py` H (ICS505, GROUP, ...) and `certificates.py` fields |

Every member should be able to open any file above and explain the lines.
```
