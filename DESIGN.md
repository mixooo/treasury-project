# Treasury Project — Design Sheet

## Group

GROUP = `5-12-23` (placeholder — replace with the three members' student IDs,
sorted smallest to largest and joined with `-`, in `treasury/config.py`).

| Member | Name | Student ID |
|---|---|---|
| 1 | _fill in_ | _fill in_ |
| 2 | _fill in_ | _fill in_ |
| 3 | _fill in_ | _fill in_ |

Parameters: t = 3, n = 5. The group is RFC 3526 group 14 (2048-bit p),
q = (p−1)/2, g = 4. Signatures and the channel use P-256.

## Every value: who chooses it, who knows it, public or secret

| Value | Who chooses it | Who knows it | Created | Public / secret |
|---|---|---|---|---|
| Founder P-256 key | founder | founder (public key: everyone) | setup | private key secret |
| founder.pub | founder | everyone | setup | public |
| Program P-256 key (server, M1..M5) | each program | that program (public: everyone) | setup | private key secret |
| Certificate | founder signs | everyone | setup | public |
| GROUP | the team | everyone | before setup | public |
| Ephemeral x, y (handshake) | member / server | that side only, erased after | each connection | secret, short-lived |
| X, Y (= xP, yP) | member / server | both sides (and the wire) | each connection | public |
| Session keys (AES) | derived by HKDF | the two endpoints | each connection | secret |
| Login secret x_M | each member | that member only | first run | secret |
| X_M = g^x_M | each member | member + server | registration | public |
| Login k, R, z | member | member (k secret); R, z on the wire | each login | k secret; R, z public |
| Challenge e / nonce N | server | server + member | each login | public |
| Vault secret s | founder | nobody after setup | setup, then erased | secret, then gone |
| Polynomial a_1, a_2 | founder | founder, erased after setup | setup | secret, then gone |
| Share s_i | founder (= f(i)) | member i only | setup | secret |
| Commitments C_0, C_1, C_2 | founder | everyone | setup | public |
| Vault key h = C_0 = g^s | derived | everyone | setup | public |
| Verification key h_i | derived | everyone | setup | public |
| Vault m, u, r | founder | nobody after setup | setup, then erased | secret, then gone |
| Vault (c_1, c_2), file | founder | everyone (via server) | setup | public (ciphertext) |
| Decryption share d_i, proof | member i | server + wire | each opening | public |
| Ballot (c_1, c_2), vote v | each member | v secret to the member; c_1,c_2 public | each vote | v secret; ciphertext public |

## Message flows

### Milestone 1 — handshake, login, request

```
member -> server : {cert_M, X}
server -> member : {cert_S, Y, sig_S["hs-server", GROUP, name, X, Y]}
member -> server : {sig_M["hs-member", GROUP, name, X, Y]}
         both derive AES keys by ECDH + HKDF; all later frames AES-256-GCM

member -> server : register {X_M}                             (once)
member -> server : login {mode}
server -> member : challenge e        (interactive)  |  nonce N (non-interactive)
member -> server : {z}  with R sent earlier  | {R, z}, e = H("login", name, X_M, R, N)
server           : accept iff g^z = R * X_M^e

member -> server : {op, seq, body, sig_M["request", GROUP, name, seq, op, body]}
server           : accept iff signature valid and seq > last seq
```

### Milestone 2 — open the vault

```
founder (setup): s, a_1, a_2 -> shares s_i = f(i); C_j = g^{a_j}; h = C_0
                 m = g^u; (c_1, c_2) = (g^r, m h^r); file under HKDF(m); erase s, a_j, u, r
member          : check g^{s_i} = h_i, else signed complaint
member -> server: open-vault  ->  opening job
member -> server: d_i = c_1^{s_i} with proof (T_1, T_2, z), e = H("dec", i, c_1, h_i, d_i, T_1, T_2)
server          : accept iff g^z = T_1 h_i^e and c_1^z = T_2 d_i^e
server (3 shares): D = prod d_i^{lambda_i}; m = c_2 * D^{-1}; decrypt the file
```

### Milestone 3 — the vote

```
member -> server: propose-vote -> vote number
member -> server: ballot (c_1, c_2) = (g^r, g^v h^r), sig_M["ballot", GROUP, name, vote#, c_1, c_2]
server          : one ballot per member; C_1 = prod c_1, C_2 = prod c_2
3 members       : decrypt (C_1, C_2) with proofs (as Milestone 2) -> g^T
server          : find T in 0..n; request passes iff T >= t
```

## Attacks (goal · weakness · fix)

| Attack | Mallory's goal | Weakness (`--weak`) | The fix |
|---|---|---|---|
| A1 (mandatory) | Read M1's login and requests as a man in the middle | `unsigned-handshake` | The server signs ["hs-server", X, Y]; M1 checks it and closes if it is missing or wrong (`channel.py`, `member_handshake`) |
| A5 (mandatory) | A member breaks the opening without being caught | `no-proof` | Each d_i carries a Chaum-Pedersen proof; the server rejects an invalid proof and opens with another member (`opening.py`, `verify_decryption_share`) |
| A4 (bonus) | Log in as M1 by replaying a recorded (R, z) | `no-nonce` | The server's one-time N is inside e = H("login", name, X_M, R, N), so a replay computes the wrong e (`login.py`, `login_hash`) |

## Wireshark captures

Loopback adapter, filter `tcp.port == 5050 || tcp.port == 6000`. Keep the
`runtime/logs/*.log` from the same run with each capture.

| File | How | What to point at |
|---|---|---|
| `1_plain.pcapng` | M1 connects, logs in, one spend, all with `--weak no-encryption` | R, z and the request readable in clear |
| `2_secure.pcapng` | The same run, secure | 3 handshake messages (GROUP in both certs, X, Y), then only ciphertext with nonce counter 0,1,2,… |
| `3_A1_mitm.pcapng` | `attack_A1.ps1` weak half | Two connections (M1↔6000, Mallory↔5050); the X M1 sends differs from the X the server receives |
| `5_A4_replay.pcapng` | `attack_A4.ps1` | Mallory logging in as M1 while M1 is not running |
| `6_replayed_frame.pcapng` | resend one captured encrypted frame | the repeated nonce counter and the server closing the connection |

(Capture 4 is for A3, which this group did not choose.)
