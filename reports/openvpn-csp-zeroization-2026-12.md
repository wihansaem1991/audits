# Security Audit of OpenVPN — Critical Security Parameter Zeroization

**Independent security audit of the OpenVPN community edition (`OpenVPN/openvpn`), `master`**

| | |
|---|---|
| **Auditor** | Hansaem Wi (위한샘), independent security auditor, Seoul, Republic of Korea |
| **Contact** | hansaemw@gmail.com · https://wihansaem1991.github.io |
| **Engagement** | Unsolicited independent audit. Not commissioned, not funded, and not performed under contract with the OpenVPN project. |
| **Audit period** | Phase 1: 2026-11-01 – 2026-11-05 · Phase 2: 2026-12-16 – 2026-12-24 |
| **Report version** | 1.0, published `2026-12-28` |
| **Report licence** | CC BY 4.0 |
| **Status of findings** | 9 of 11 findings fixed in upstream `master` at the time of writing; 2 under review |

---

## 1. Executive Summary

OpenVPN is one of the most widely deployed VPN implementations in use, shipped by
every major Linux distribution and embedded in commercial VPN products and network
appliances. This report covers an independent audit of **how OpenVPN handles key
material and user credentials at the end of their lifetime** — specifically, whether
secrets are cleared from memory before that memory is released or reused.

The audit was conducted in two phases against upstream `master`, and examined key
derivation and setup, the tls-crypt-v2 and auth-token key paths, the TLS control
channel, the credential readers, the management interface, and the script and plugin
environment. The method was measurement rather than code reading alone: two probes
were written for the audit — a heap probe that interposes on `free()` and scans every
released block for marked secret patterns, and a stack probe that scans a function's
own frame after it returns — and both were run against real client/server sessions and
the project's unit tests.

**The audit found 11 findings. None is a remotely exploitable vulnerability, and this
report does not claim otherwise.** Ten are failures to clear critical security
parameters (CSPs) before releasing memory; one is a logging regression introduced by a
prior CVE fix. Their practical consequence is that secrets persisted in freed heap
blocks, in stdio buffers, and in stack frames, where they remain available to a second
vulnerability (a heap information leak), to a core dump, to swap, to a hibernation
file, or to a hypervisor snapshot. Under ISO/IEC 19790 §7.9 and FIPS 140-3, which
require CSP zeroization on every path including error paths, each is a conformance
failure in its own right.

**The pattern matters more than any single finding.** The project already had the right
primitives (`secure_memzero()`, `buf_clear()`) and already used them correctly in
adjacent functions — `crypto_read_openvpn_key()` cleared the same kind of stack copy
that `tls_crypt_v2_init_client_key()` did not; `epoch_init_send_key()` cleared the same
struct that `init_key_ctx_bi()` did not; `tls_crypt_v2_init_server_key()` cleared its
`struct key` while `auth_token_init_secret()` left three copies. The defects were not
a missing mechanism but an inconsistently applied one, which is exactly the class that
code review finds unreliably and measurement finds exhaustively.

The two findings with the broadest exposure were in credential handling rather than key
handling. On a server using `--auth-user-pass-verify`, **the password of every client
that authenticated was left in freed memory in at least three independent places**
(OVPN-02, OVPN-03, OVPN-09) — OpenSSL's TLS record buffers, the environment-variable
temporaries passed to the verify script, and the stdio buffer used to read the
credential file. On the client side the private-key passphrase and the management
interface password persisted similarly (OVPN-04, OVPN-09).

**Overall assessment.** OpenVPN's cryptographic core is in good shape: the key
derivation paths, the data channel, and the deliberate wipe points in
`key_method_2_read()`/`key_method_2_write()` were examined and found sound, and the
project's own conventions for clearing secrets are well chosen. What the audit found is
that those conventions were applied to the paths the developers had in mind and not to
the error paths, the temporaries, the library-owned buffers, or the credential readers.
Every finding was accepted upstream on its technical merits; none was disputed.

**Remediation status.** All 11 findings were reported through the project's public
development process (Gerrit). **Nine are merged into `master`**, authored by the
reporter and acknowledged by the maintainers; **two remain under review**. Each fix was
verified by re-running the original measurement against the patched tree — see §8.

| | Reported | Fixed in `master` | Under review |
|---|---|---|---|
| CSP zeroization | 10 | 8 | 2 |
| Log injection (regression in a prior CVE fix) | 1 | 1 | 0 |
| **Total** | **11** | **9** | **2** |

Several findings span both heap and stack (OVPN-04, OVPN-05, OVPN-08), so they are not
split by memory region here.

---

## 2. Scope

### 2.1 In scope

| Component | Paths | Rationale for inclusion |
|---|---|---|
| Control channel key exchange | `src/openvpn/ssl.c` | Holds the key method 2 pre-master secret and peer random values — the highest-value transient secret in the protocol |
| Data channel key setup | `src/openvpn/crypto.c` | Every cipher and HMAC key passes through it |
| tls-crypt-v2 | `src/openvpn/tls_crypt.c` | Long-lived client and server keys, loaded at every client start |
| auth-token | `src/openvpn/auth_token.c` | Long-lived server secret used to mint session tokens |
| TLS backend | `src/openvpn/ssl_openssl.c`, `ssl_verify_openssl.c` | Receives all control channel plaintext, including credentials, and parses peer certificates |
| Credential and key readers | `src/openvpn/buffer.c`, `misc.c`, `options.c` | Read passwords, passphrases and inline keys from disk |
| Management interface | `src/openvpn/manage.c` | How GUIs pass passwords to the daemon |
| Script/plugin environment | `src/openvpn/env_set.c` | Carries the client password to `--auth-user-pass-verify` |
| PEM decoding | `src/openvpn/crypto_openssl.c` | Decodes all OpenVPN-format key files |

### 2.2 Version pinned for the audit

```
Repository: https://github.com/OpenVPN/openvpn
Phase 1 base: 3e2d92c7f7e53f329795c865cb36d1fc788e9a9a  (2026-10-26)
              "multi: release the session-id hash reference on shutdown"
Phase 2 base: master as of 2026-12-16, rebased per maintainer request during review
Stack sweep:  f363d0c0  (OVPN-10 measurement base, 2026-12-24)
Branch:       master (2.7 development line)
```

Build configuration used for measurement:

```sh
./configure --enable-werror
make CFLAGS="-O1 -g -fno-omit-frame-pointer"
# stack-residue measurements additionally at -O0 and -O2 (see §4.3)
```

Platforms: `aarch64 Ubuntu 24.04` (primary, all heap and stack measurements) and
`macOS/arm64` (interposer variant). Cryptographic backends: **OpenSSL 3.5.9** and
**LibreSSL 4.3.4** (both built with `--enable-werror`, since the project's build bots
test LibreSSL and one finding's first proposed fix broke it — see OVPN-06).

### 2.3 Out of scope

- **`openvpn3`** (the C++ client library) and **OpenVPN for Android** (`schwabe/ics-openvpn`) — separate codebases. Four unrelated parser defects were reported to the latter during the same period and are not part of this report.
- **The DCO kernel module** and platform-specific tun/tap drivers.
- **Cryptographic primitive implementations** — delegated to OpenSSL, LibreSSL or Mbed TLS and assumed correct. This audit examined how OpenVPN *handles* key material, not whether the ciphers are correct.
- **Protocol design**, replay protection, and the data channel packet format.
- **Memory-safety defects** (overflows, use-after-free). Sanitizer-based review was not the goal of this engagement; the probes used here detect residue, not corruption.
- **The build and release pipeline**, signing, and distribution.

### 2.4 Scope selection method

The slice was chosen before any code was read, by three criteria: (a) functions that
receive, copy or derive a secret and then release the memory holding it — located by
cross-referencing every caller of `free()`, `free_buf()`, `gc_free()` and
`OPENSSL_free()` against the types `struct key`, `struct key2`, `struct key_parameters`
and `key_source2`, and against the credential-carrying call paths; (b) the error and
rejection paths of those functions, which the project's own wipe points demonstrably
did not cover; and (c) in Phase 2, functions reached by **user credentials** rather than
by keys, which Phase 1 had not examined at all.

Phase 2 additionally applied one heuristic that produced OVPN-11: reading the project's
own recent security fixes for gaps they introduced. That finding came from the fix for
CVE-2026-84790, not from the zeroization work.

### 2.5 Limitations

Stated plainly, because they bound what this audit could have found:

- **Time-boxed.** Approximately 6.5 person-days of audit work by one auditor, spread across two phases (§4 gives the breakdown per activity). Elapsed calendar time was longer because review cycles ran between them.
- **Residue, not exploitability.** The probes demonstrate that a secret is present in released memory. They do not demonstrate that an attacker can read it. No attempt was made to build a heap-grooming primitive or to chain any finding with an information-leak vulnerability; §6 states this per finding rather than implying impact.
- **Linux and macOS only.** Windows builds were not measured. `manage.c` and the credential readers have platform-specific paths that remain unexamined there.
- **OpenSSL and LibreSSL only.** The **Mbed TLS** backend was built and unit-tested for OVPN-11 but was not measured for residue; OVPN-02's mechanism (`SSL_OP_CLEANSE_PLAINTEXT`) is OpenSSL-specific, and the equivalent question for Mbed TLS is open — see §9.
- **No hardware or HSM paths.** PKCS#11 token paths were read but not exercised.
- **Compiler-dependent by nature.** Stack residue depends on optimisation level and frame layout. Measurements were repeated at `-O0` and `-O2`; a different compiler or target may differ. This is a property of the problem, not of the probe.
- **No formal constant-time analysis.** Side-channel review was not in scope.
- **Unit tests, not a full interop matrix.** Fixes were verified against the project's own test suites and against real client/server sessions, not against a deployment matrix.

---

## 3. Threat Model

### 3.1 Assets

| Asset | Where it lives | Confidentiality | Integrity |
|---|---|---|---|
| Key method 2 pre-master secret and peer randoms | `struct key_source2` (`ks->key_src`), heap | **Critical** — derives all data channel keys for the session | Critical |
| Data channel cipher and HMAC keys | `struct key_parameters`, stack | **Critical** | Critical |
| tls-crypt-v2 client and server keys | `struct key2`, stack and heap | **Critical** — long-lived, compromise affects all sessions | Critical |
| auth-token server secret | `struct key`, heap and stack | **Critical** — forges session tokens for any user | Critical |
| User password / auth token | OpenSSL record buffers, stdio buffers, env temporaries, management buffers | **High** — reusable credential, often reused elsewhere by the user | High |
| Private key passphrase | stdio buffer, stack | **High** | High |
| Peer certificate subject | log line, management interface | — | **Medium** (OVPN-11) |

### 3.2 Trust boundaries

```
  unauthenticated           authenticated              local
  network peer              network peer               operator / GUI / scripts
        │                         │                           │
        ▼                         ▼                           ▼
  ┌───────────────┐        ┌──────────────┐          ┌──────────────────┐
  │ TLS handshake │───────▶│ control chan │─────────▶│ management iface │
  │ cert parsing  │   A    │ credentials  │    B     │ env_set → script │
  └───────┬───────┘        └──────┬───────┘          └────────┬─────────┘
          │                       │                           │
          ▼                       ▼                           ▼
  ┌──────────────────────────────────────────────────────────────────────┐
  │  key material lifetime:  derive → use → (clear?) → free / return      │  ← this audit
  └──────────────────────────────────────────────────────────────────────┘
                                   │
                                   ▼  C
          ┌──────────────────────────────────────────────┐
          │ released memory: freed heap, stdio buffers,  │
          │ stack frames, swap, core dumps, snapshots    │
          └──────────────────────────────────────────────┘
```

- **Boundary A** — raw bytes from an unauthenticated peer. Nothing is validated; the certificate subject is attacker-chosen (OVPN-11 crosses here).
- **Boundary B** — credentials supplied by the user or the GUI, and the peer's authenticated control channel traffic.
- **Boundary C** — the boundary this audit is about. Memory released by OpenVPN is not destroyed; it is returned to the allocator, to the stack, or to the OS. Every finding in §6 is a secret crossing C without being cleared first.

### 3.3 Adversaries considered

| ID | Adversary | Capability | In scope |
|---|---|---|---|
| A1 | Unauthenticated remote peer | Send arbitrary bytes and a crafted certificate to the listening socket; never complete authentication | Yes — OVPN-01, OVPN-11 |
| A2 | Authenticated but untrusted peer | A1 plus a valid credential | Yes |
| A3 | **Second vulnerability in the same process** — a heap information leak, an uninitialised-read bug, or an out-of-bounds read, in OpenVPN or in any library it loads | Read released heap memory from inside the process | Yes — this is the adversary that makes residue matter, and the reason zeroization is required rather than optional |
| A4 | Possessor of a memory image | Core dump, swap file, hibernation image, hypervisor snapshot, or cold-boot capture of a running VPN server | Yes |
| A5 | Local co-resident process without the privilege to read the daemon's memory | Depends entirely on A3 or A4 to reach the residue | Partially |
| A6 | Attacker with debug privileges on the host | Read live process memory directly | **No** — already game over; zeroization is irrelevant |
| A7 | Physical attacker with fault injection or DPA | — | No |

**The honest framing.** Every finding in this report requires A3 or A4 to produce harm.
None of them is independently exploitable, and a reader who stops at "secrets in freed
memory" and infers remote compromise has misread this report. The reason they are worth
fixing anyway is that zeroization is the control that *bounds the damage* of the next
memory-disclosure bug — a bug class OpenVPN has had before and will have again — and
that the standards governing cryptographic modules require it unconditionally.

### 3.4 Security goals asserted by the project

OpenVPN does not publish a formal threat model or an explicit zeroization policy.
The audit therefore used the project's **own demonstrated intent** as the standard: the
presence of `secure_memzero()`, `buf_clear()` and the deliberate wipe of `ks->key_src`
after key generation establishes that clearing secrets at end of life is a project
convention. **Every finding below is a place where that convention was not followed,
judged against a sibling function in the same codebase that does follow it.** This is a
deliberately conservative standard: it makes each finding a self-evident inconsistency
rather than an auditor's preference, which is also why none was disputed in review.

Secondary standard: **ISO/IEC 19790:2012 §7.9** and **FIPS 140-3** CSP zeroization
requirements, and the equivalent **KCMVP** (Korean cryptographic module validation)
criteria, which require clearing on all paths including error paths. OpenVPN is not a
validated cryptographic module and does not claim to be; this standard is applied as a
severity rationale, not as a compliance obligation.

---

## 4. Methodology

### 4.1 Manual review (~2.5 person-days)

Every caller of `free()`, `free_buf()`, `gc_free()` and `OPENSSL_free()` in the audited
files was cross-referenced against the secret-bearing types and credential call paths
described in §2.4, producing a candidate list. Each candidate was then read with three
questions: does this function *make a copy* the caller does not know about; is there an
*early return or error path* that skips the wipe; and does a *sibling function in this
codebase* already clear the same thing? The third question is what turned most
candidates into findings, and it is what made them easy for maintainers to accept.

Code reading alone was treated as insufficient to assert a finding. Everything in §6 was
measured before it was reported.

### 4.2 Heap residue probe (~2 person-days, including probe development)

A shared library interposes on `free()` and `realloc()`. On each call it scans the block
about to be released for a set of marked secret patterns supplied in the environment,
and on a hit records the pattern name, the block size and the return address chain, so
the exact release site can be resolved with `atos`/`addr2line`.

```sh
# Linux (LD_PRELOAD) and macOS (DYLD_INSERT_LIBRARIES) variants
FREE_SCAN_SECRETS='pw=str:Kq7mZ2vR9xL4pT8wJ3nB6,srvkey=hex:00112233...' \
LD_PRELOAD=./ovpn_keysrc_freed.so ./openvpn --config server.conf
```

Test secrets were chosen to be unambiguous under the probe's matching rule (≥16 bytes,
≥12 distinct bytes per 16-byte window) so that a hit cannot be a coincidental match.

The probe was run over **real client/server sessions**, not only unit tests, driven by a
scenario script that builds a throwaway PKI and exercises five credential paths:

| Scenario | What it exercises |
|---|---|
| `authfile` | `--auth-user-pass` from a file, server-side `--auth-user-pass-verify via-env` |
| `mgmt` | `--management-query-passwords`, password delivered over the management interface |
| `askpass` | `--askpass`, encrypted private key passphrase |
| `keyfile` | tls-crypt-v2 client and server key files |
| `inline` | credentials in an inline `<auth-user-pass>` block |

**Controls.** Each measurement was run in three configurations: unpatched (expect hits),
patched (expect none), and a **positive control** in which a known secret is deliberately
left in a freed block, to prove the probe would have detected a leak had one been
present. A measurement showing zero hits without a passing positive control was treated
as inconclusive, not as a clean result.

### 4.3 Stack residue probe (~1.5 person-days)

Stack residue cannot be measured by interposing on the allocator. A second probe
(`stackprobe.h`) does it directly:

1. From a reference frame, zero **228 KiB** of stack and clear the SIMD registers.
2. Call the function under test **below a 32 KiB gap**, so its frames land in a known region.
3. After it returns, a deliberately small scanner frame — which fits inside the gap — scans the **192 KiB below** it.
4. Count bytes covered by runs of **8 or more consecutive** matching secret bytes, so a hit cannot be a coincidental short match.

Reference copies of the secrets are held in static storage or on the heap, never on the
stack, so the scanner cannot find its own copy.

**Self-test, run at the start of every execution** — without this a zero result says
nothing about whether the probe works:

| Decoy function | Expected | Measured |
|---|---|---|
| Leaves a secret in its frame | detected | 48/48 B |
| Leaves a secret 120 KiB deep | detected | 48/48 B |
| Clears with `secure_memzero()` | not detected | 0/48 B |

**A finding about the probe that became a finding about the codebase.** A fourth decoy
that clears with a plain `memset()` at the end of the function leaves **48 B at `-O2`**
and 0 B at `-O0` — the compiler removes the write as a dead store. This is the concrete
reason `CLEAR()` (a plain `memset`) must not be used for end-of-function secret
clearing in this codebase, and why every fix in §6 uses `secure_memzero()`. The
distinction is recorded in the project's conventions (§7.1) but is easy to get wrong;
here it is measured.

Coverage: **25 functions in 29 call configurations**, each at `-O0` and `-O2`, since
frame reuse and register allocation change what survives. Measurement platform for the
sweep: `aarch64`, gcc 13.3, OpenSSL 3.5.9, base `f363d0c0`. Six functions showed residue
(OVPN-10); the earlier targeted measurements produced OVPN-07 and OVPN-08.

### 4.4 Project test suites

The project's own unit tests (`crypto`, `auth_token`, `tls_crypt`, `ssl`,
`user_pass`, `packet_id`) were run under both backends before and after each change,
and the heap probe was additionally run *over the unit tests*, which is how OVPN-05 and
OVPN-06 were first observed. Builds were checked with `--enable-werror` against OpenSSL
3.5.9 and LibreSSL 4.3.4, and formatting with the project's `clang-format` 23.1.4
configuration.

### 4.5 Differential reading of prior security fixes (~0.5 person-days)

For OVPN-11 only: recent security-fix commits and their backports to `release/2.7` and
`release/2.6` were read side by side, looking for behaviour the backports preserved and
the `master` fix did not. This found one regression.

### 4.6 What was not done

No fuzzing of the audited paths (the project's existing fuzzers cover the parsers, not
the key lifecycle); no sanitizer campaign; no Windows measurement; no Mbed TLS residue
measurement; no timing or cache side-channel measurement; no review of primitive
implementations; no attempt to construct a memory-disclosure primitive to read the
residue (explicitly out of scope — see §3.3).

---

## 5. Findings Summary

### 5.1 Severity model used

**CVSS v4.0 is not used as the primary severity metric in this report, and the reason
should be stated rather than hidden.** CVSS models an attacker acting on a system; it
scores residual secrets in released memory at or near zero, because no attack vector
reaches them without a second defect. Scoring these findings 0.0 would be technically
defensible and practically useless to a maintainer deciding what to fix.

Severity here is therefore rated on two axes that do describe the risk:

- **Exposure** — how often the secret is written to released memory, and whose secret it is. A server leaking every authenticating client's password once per authentication is a different proposition from a key-generation utility leaking a key once, locally, at the operator's own request. This distinction was made explicitly by maintainer Steffan Karger during review and is adopted here.
- **Value of the secret** — long-lived key > session key > derivation intermediate, and credentials reused by the human > single-purpose tokens.

Ratings: **Medium** — a long-lived key or a user credential, exposed repeatedly in
normal server or client operation. **Low** — a session-scoped secret or derivation
intermediate, exposed in normal operation. **Informational** — exposed only in a local,
operator-initiated utility path. Each finding also carries its **ISO/IEC 19790 §7.9 /
FIPS 140-3** conformance status, which is binary and does not depend on exploitability.

OVPN-11, which is a genuine attacker-reachable defect, carries a CVSS v4.0 vector.

### 5.2 Findings

| ID | Title | Severity | Location (pre-fix) | Status |
|---|---|---|---|---|
| OVPN-01 | Pre-master secret left in freed memory when a key state is freed before key generation | Low | `src/openvpn/ssl.c:930` | **Fixed** — `da66594`, Gerrit 2075 |
| OVPN-02 | Control channel plaintext, including every client password, left in OpenSSL's freed record buffers | **Medium** | `src/openvpn/ssl_openssl.c:273` | **Fixed** — `43ed807`, Gerrit 2447 |
| OVPN-03 | Client password left in two freed temporaries per authentication by the script/plugin environment | **Medium** | `src/openvpn/env_set.c:355` | **Fixed** — `68a0fba`, Gerrit 2449 |
| OVPN-04 | Management interface `password` command arguments left in freed memory and on the stack | **Medium** | `src/openvpn/manage.c:2352`, `:2606` | **Fixed** — `be3a326`, Gerrit 2450 |
| OVPN-05 | auth-token server secret left in three uncleared copies after loading | **Medium** | `src/openvpn/auth_token.c:172` | **Fixed** — `eb47f70`, Gerrit 2076 |
| OVPN-06 | PEM-decoded key bytes freed without clearing, for all OpenVPN-format key files | **Medium** | `src/openvpn/crypto_openssl.c:528` | **Fixed** — `21c8a68`, Gerrit 2077 |
| OVPN-07 | Cipher and HMAC keys left on the stack after every data channel, tls-auth, tls-crypt and static key setup | Low | `src/openvpn/crypto.c:1075`, `tls_crypt.c:356` | **Fixed** — `09fd5ac`, Gerrit 2078 |
| OVPN-08 | tls-crypt-v2 client key left on the stack at every client start | Low | `src/openvpn/tls_crypt.c:332`, `:794`, `:804` | **Fixed** — `583f6fd`, Gerrit 2079 |
| OVPN-09 | Credentials, passphrases and keys left in stdio buffers freed by `fclose()` | **Medium** | `src/openvpn/buffer.c`, `misc.c`, `options.c` | Under review — Gerrit 2448 |
| OVPN-10 | Derived keys, test keys and auth-token HMACs left in six functions' stack frames | Low | 6 functions, `crypto_epoch.c`, `crypto.c`, `auth_token.c` | Under review — Gerrit 2473 |
| OVPN-11 | Control characters in a peer certificate subject injected into the log and management interface (regression in a CVE fix) | **Medium** (CVSS v4.0 5.3) | `src/openvpn/ssl_verify_openssl.c:428` | **Fixed** — `81900f5`, Gerrit 2441 |

**Nine findings are merged into upstream `master`.** Commit hashes above are upstream
commits authored by the reporter; each carries an `Acked-by` from a project maintainer
and a reference to the public review thread.

### 5.3 Supply-chain posture (SLSA) — not assessed

**No SLSA assessment was performed and none is offered here.** Build provenance, release
signing and dependency pinning were outside the audited scope (§2.3) and received no
measurement effort, so this report states no level, observed or otherwise. Assigning one
from the project's public appearance alone would be a guess dressed as a finding.

One process control *was* observed in the course of submitting eleven changes, and is
recorded as a positive in §7.5 rather than as a SLSA claim: every change required
`Code-Review+2` from a maintainer and passed build-bot verification across multiple
compilers, TLS backends and platforms before merge.

A supply-chain review of OpenVPN's build and release pipeline would be a worthwhile
separate engagement; it is listed in §9 among the areas a future audit should cover.

---

## 6. Detailed Findings

### OVPN-01 — Pre-master secret left in freed memory when a key state is freed before key generation

| | |
|---|---|
| **Severity** | Low (session-scoped secret, normal operation, both endpoints) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** (error path not covered) |
| **CWE** | CWE-226 (Sensitive Information in Resource Not Removed Before Reuse) |
| **Location** | `src/openvpn/ssl.c:930`, `key_state_free()`, base `3e2d92c7` |
| **Adversary** | A3, A4 (reachable state triggered by A1) |
| **Status** | Fixed in `da66594452a34b5c94b20f55cbeb96b9ba70885ad`, Gerrit [2075](https://gerrit.openvpn.net/c/openvpn/+/2075) |

**Description.** `ks->key_src` is a `struct key_source2` holding the key method 2
pre-master secret and the random values both peers contribute — the inputs from which
every data channel key for the session is derived. OpenVPN clears it deliberately once
the data channel keys exist, and on the error paths of `key_method_2_read()` and
`key_method_2_write()`. It does **not** clear it when the key state is freed *before*
key generation completes:

```c
/* src/openvpn/ssl.c:925-935 — before the fix */
    free(ks->rec_ack);
    free(ks->lru_acks);
    free(ks->key_src);          /* ← plain free(), key material intact */

    packet_id_free(&ks->crypto_options.packet_id);
```

The existing wipe points show the project's intent clearly; this path was simply not
among them.

**Reachability.** An unauthenticated peer (A1) can reach this state remotely and
repeatedly: it is the normal path when an `--auth-user-pass-verify` or `--client-connect`
script rejects a client, which happens on every failed login on a script-authenticated
server. It also occurs on the client when the server tears the session down mid-handshake.
No attacker capability beyond "connect and fail to authenticate" is needed to *create*
the residue — though reading it still requires A3 or A4.

**Impact.** The pre-master secret and peer randoms of a partially completed session
persist in freed heap. Because these derive the session keys, their disclosure would
compromise that session's traffic. The session in question was rejected and carries no
traffic, which is why this is rated Low rather than Medium — but the same memory is
reachable on both server and client, and on a busy server the residue accumulates once
per rejected login.

**Reproduction.** A real server and client, with the heap probe loaded and the key
material marked:

```sh
# server: --auth-user-pass-verify ./reject.sh via-env   (reject.sh: exit 1)
FREE_SCAN_SECRETS='keysrc=hex:<pre_master pattern>' \
LD_PRELOAD=./ovpn_keysrc_freed.so ./openvpn --config server.conf
```

Measured: **no hits on a normally completed connection** (the existing wipe covers it),
**hits on both server and client** when the authentication or client-connect script
rejects the client. The negative result on the success path is what localised the defect
to the early-free path.

**Root cause.** The wipe was placed where the developer was thinking about the key's end
of life — after successful derivation and on explicit protocol errors — and not in the
destructor, which is the one path every case passes through.

**Recommendation.** Clear in the destructor, so that no present or future early-exit
path can bypass it:

```diff
+    if (ks->key_src)
+    {
+        secure_memzero(ks->key_src, sizeof(*ks->key_src));
+    }
     free(ks->key_src);
```

**Maintainer response.** `Code-Review+2` (Steffan Karger, 2026-11-05), merged by Gert
Doering the same day without change requests.

---

### OVPN-02 — Control channel plaintext, including every client password, left in OpenSSL's freed record buffers

| | |
|---|---|
| **Severity** | **Medium** (user credential, every authentication, server-side) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226, CWE-316 (Cleartext Storage of Sensitive Information in Memory) |
| **Location** | `src/openvpn/ssl_openssl.c:273`, `tls_ctx_set_options()` |
| **Adversary** | A3, A4 |
| **Status** | Fixed in `43ed807da09f2492157a932693620f6bf3bd9677`, Gerrit [2447](https://gerrit.openvpn.net/c/openvpn/+/2447) |

**Description.** The TLS control channel carries usernames and passwords, auth tokens
and the key method 2 key material. OpenSSL retains received plaintext in its internal
record buffers until overwritten, and frees those buffers without clearing them — which
with `SSL_MODE_RELEASE_BUFFERS` happens whenever a connection goes idle. OpenVPN did not
set `SSL_OP_CLEANSE_PLAINTEXT`, the option by which OpenSSL clears plaintext after
handing it to the application and when the `SSL` object is freed.

**This is the broadest finding in the report.** It is not OpenVPN's own copy of the
secret but the TLS library's, which means it defeats OpenVPN's careful handling
downstream: the key method 2 material that OVPN-01 now wipes in `key_state_free()` was
still sitting intact in OpenSSL's record buffer.

**Impact.** On a server, the password of **every client that authenticates** is left in
freed memory, once per authentication, for the lifetime of the process. Unlike the
key-material findings, the asset here is a human-chosen credential that the user has
likely reused elsewhere.

**Reproduction.** Real client authenticating against a real server, marked password,
`--auth-user-pass` with `--auth-user-pass-verify via-env`, OpenSSL 3.5.9:

```
per run, server side, before the fix:
  3 OpenSSL record buffers freed holding the password
  10–12 further blocks that subsequently reused that memory
after the fix:
  0
```

The 10–12 reusing blocks are reported because they show the residue spreading through
the allocator's free lists rather than staying in one identifiable buffer — which is
what makes a later heap-disclosure bug more likely to encounter it.

**Root cause.** A secret-handling responsibility that sits in the library, not the
application. OpenVPN cleared everything it owned; nothing told OpenSSL to do the same.
This is the class of defect that reading OpenVPN's own source cannot reveal, and that
measuring the process can.

**Recommendation.**

```diff
+#ifdef SSL_OP_CLEANSE_PLAINTEXT
+    sslopt |= SSL_OP_CLEANSE_PLAINTEXT;
+#endif
```

Guarded, because LibreSSL and OpenSSL before 3.0 do not provide the option. Those builds
remain affected and have no equivalent mechanism — recorded as an open issue in §9.

**Maintainer response.** `Code-Review+2` (Răzvan Cojocaru, 2026-12-19); merged by Gert
Doering on 2026-12-20 after a test build.

---

### OVPN-03 — Client password left in two freed temporaries per authentication by the script/plugin environment

| | |
|---|---|
| **Severity** | **Medium** (user credential, every authentication, server-side) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | `src/openvpn/env_set.c:355`, `setenv_str_ex()` |
| **Adversary** | A3, A4 |
| **Status** | Fixed in `68a0fbae48a64a2efed6f555162e7f8fcc3ec879`, Gerrit [2449](https://gerrit.openvpn.net/c/openvpn/+/2449) |

**Description.** `setenv_str_ex()` copies the value with `string_mod_const()` and builds
the `"name=value"` string in a local garbage-collected arena, then releases both with
`gc_free()` without clearing them. `env_set_add()` keeps its own copy, and
`remove_env_item()` *does* clear that one when the variable is deleted — so the codebase
already treats these values as secret. The two temporaries were missed.

For `--auth-user-pass-verify` scripts and plugins the value is the client's password,
set once per authentication in `verify_user_pass_script()` and
`verify_user_pass_plugin()`.

**Impact.** Two freed blocks holding the client's cleartext password per authentication,
on the server. Compounds OVPN-02 and OVPN-09: the same password was simultaneously
resident in OpenSSL's record buffers, in these temporaries, and in the stdio buffer that
read the credential file — three independent copies, none cleared.

**Reproduction.** Server with `--auth-user-pass-verify via-env`, marked password:
**every client authentication freed two blocks from `setenv_str_ex()` holding the
password; after the fix, none.**

**Recommendation.** Clear both temporaries before `gc_free()`, mirroring
`remove_env_item()`. Note that this became a two-line change only because
`string_mod_const()` had recently stopped returning a `const` pointer (commit
`e23f3e24`); the review explicitly preferred dropping the `const` declarations over
casting them away:

```diff
-        const char *str = construct_name_value(name_tmp, val_tmp, &gc);
+        char *str = construct_name_value(name_tmp, val_tmp, &gc);
         env_set_add(es, str);
+        secure_memzero(str, strlen(str));
+        secure_memzero(val_tmp, strlen(val_tmp));
```

**Maintainer response.** `Code-Review+2` (Răzvan Cojocaru); Gert Doering asked for the
`const` declarations to be dropped rather than cast away, which patch set 2 did. Merged
2026-12-23.

---

### OVPN-04 — Management interface `password` command arguments left in freed memory and on the stack

| | |
|---|---|
| **Severity** | **Medium** (user credential and private key passphrase, client-side, every GUI login) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | `src/openvpn/manage.c:2352` (`man_process_command()`), `:2606` (`man_read()`) |
| **Adversary** | A3, A4 |
| **Status** | Fixed in `be3a32666f413e708152c42601184d3c418f6f35`, Gerrit [2450](https://gerrit.openvpn.net/c/openvpn/+/2450) |

**Description.** The management interface is how every GUI front-end passes the user's
password and private key passphrase to OpenVPN (`--management-query-passwords`).
`man_process_command()` splits the command line with `parse_line()`, which copies each
argument into a gc arena; `gc_free()` released those copies uncleared. The project
*already* clears the command line buffer in `command_line_next()` and the decoded
`password-base64` value — so again, the handling was deliberate and incomplete. Separately,
`man_read()` left the last bytes it received in a 256-byte stack buffer.

**Impact.** On any client driven by a GUI — which is most desktop OpenVPN use — the
user's password and key passphrase persist in a freed heap block and in a stack frame
after every login.

**Reproduction.** Client retrieving username and password over the management interface
with a marked password: **one block freed in `man_process_command()` held the password;
after the fix, none.**

**Recommendation.** Clear the parsed arguments before `gc_free()` and the receive buffer
before `man_read()` returns:

```diff
+        for (int i = 0; i < MAX_PARMS && parms[i]; ++i)
+        {
+            secure_memzero(parms[i], strlen(parms[i]));
+        }
...
+    /* buf may hold a password command */
+    secure_memzero(buf, sizeof(buf));
```

**Maintainer response.** `Code-Review+2` (Răzvan Cojocaru, 2026-12-19); merged by Gert
Doering on 2026-12-20 after a test build.

---

### OVPN-05 — auth-token server secret left in three uncleared copies after loading

| | |
|---|---|
| **Severity** | **Medium** (long-lived server key able to forge tokens for any user) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | `src/openvpn/auth_token.c:172`, `auth_token_init_secret()` |
| **Adversary** | A3, A4 |
| **Status** | Fixed in `eb47f700d852cd5c740d549fbf835ed63781bf10`, Gerrit [2076](https://gerrit.openvpn.net/c/openvpn/+/2076) |

**Description.** `auth_token_init_secret()` reads the auth-token server key into a
2048-byte buffer, copies it into a `struct key` on the stack, converts that into a
`struct key_parameters` on the stack, and frees the buffer with `free_buf()` — leaving
**three** copies of the key in memory. The sibling function
`tls_crypt_v2_init_server_key()` already wiped its `struct key` after `init_key_ctx()`;
this one wiped nothing.

**Impact.** The auth-token server secret is long-lived and server-wide: it mints the
session tokens that let clients reauthenticate without a password. Disclosure permits
forging a valid token for any user. Unlike the session-scoped findings, this secret's
exposure persists for the process lifetime and compromises all users rather than one
session.

**Reproduction.** Heap probe run over the project's own `test_auth_token` unit test with
the test key marked — the residue was visible in the project's existing test suite, which
is worth noting: no special harness was needed to observe it.

**Root cause — and the most productive finding in the audit.** The review of this change
produced the question that generated two further findings. Steffan Karger observed:

> "Clearing key data we no longer use is a good practice we should do more consistently.
> This function seems to be making a lot of copies of the key. (Looks like we grew the
> `struct key_parameters` somewhat recently, which introduces yet another copy...)
> **Should we not also clear `struct key_params`?**"

Following that question through *every* function that fills a `struct key_parameters`
produced OVPN-07, and the same reasoning applied to the tls-crypt-v2 client path
produced OVPN-08. The audit's most valuable input was a maintainer's instinct to
generalise, which is an argument for conducting this kind of work in the open.

**Recommendation.**

```diff
+    secure_memzero(&key, sizeof(key));
+    secure_memzero(&key_params, sizeof(key_params));
+    buf_clear(&server_secret_key);
     free_buf(&server_secret_key);
```

**Maintainer response.** Initially `-1` from Gert Doering, who read the change as
clearing the buffer twice since `buf_clear()` already zeroes it; he withdrew the
objection on a closer look ("oh indeed, sorry for not looking more closely"). Patch set 2
added the `struct key_parameters` copy per Steffan Karger's question and received
`Code-Review+2`. Merged 2026-11-03.

**Process note for the reader.** That exchange is why the commit messages for the
remaining findings state explicitly which copy each call clears. An auditor's patch that
*looks* redundant costs a maintainer a review cycle even when it is correct.

---

### OVPN-06 — PEM-decoded key bytes freed without clearing, for all OpenVPN-format key files

| | |
|---|---|
| **Severity** | **Medium** (long-lived keys; affects every OpenVPN-format key file) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | `src/openvpn/crypto_openssl.c:528`, `crypto_pem_decode()` |
| **Adversary** | A3, A4 |
| **Status** | Fixed in `21c8a682755c425c0830d25cc33643545d479514`, Gerrit [2077](https://gerrit.openvpn.net/c/openvpn/+/2077) |

**Description.** `crypto_pem_decode()` is the single decoder for OpenVPN-format key
files — the tls-crypt-v2 client and server keys and the auth-token key all pass through
it. It freed the decoded key bytes obtained from `PEM_read_bio()` with `OPENSSL_free()`,
leaving them in freed memory.

**Impact.** Every long-lived symmetric key OpenVPN loads from disk is exposed once per
load. One chokepoint, all key types.

**Reproduction.** Heap probe over the `tls_crypt` unit tests with the test key marked:
**2 freed blocks holding key bytes; after the fix, 0.**

**Recommendation and a portability lesson.** The obvious fix was
`OPENSSL_clear_free()`, and the first patch set used it — endorsed in review by Steffan
Karger on the grounds that it has existed since OpenSSL 1.1, the oldest version the
project supports. **That was correct for OpenSSL and wrong for the project**, because
OpenVPN also builds against LibreSSL, which does not provide it. Gert Doering's build
bot caught it with `-2`:

> "It breaks LibreSSL builds... `error: implicit declaration of function
> 'OPENSSL_clear_free'; did you mean 'OPENSSL_cleanse'?` ... maybe it just makes more
> sense to make this two lines, `OPENSSL_cleanse()` and then `OPENSSL_free()` — compat
> code for a single occurrence is not re[asonable]"

```diff
+    OPENSSL_cleanse(data_read, data_read_len);
     OPENSSL_free(data_read);
```

Patch set 2 was verified building with `--enable-werror` against **both** LibreSSL 4.3.4
and OpenSSL 3.5.9. Every subsequent finding in this audit that touched an OpenSSL API
was built against both before submission.

**Maintainer response.** `Code-Review+2` (Steffan Karger) on patch set 1 and again on
patch set 2; merged by Gert Doering 2026-11-02.

---

### OVPN-07 — Cipher and HMAC keys left on the stack after every key setup

| | |
|---|---|
| **Severity** | Low (session keys; every key setup; stack residue is shorter-lived than heap) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | `src/openvpn/crypto.c:1075` (`init_key_ctx_bi()`), `src/openvpn/tls_crypt.c:356` (`tls_crypt_v2_init_server_key()`) |
| **Adversary** | A3, A4 |
| **Status** | Fixed in `09fd5ac8e4f679a58b02ed2f883ebf4a4d7205a7`, Gerrit [2078](https://gerrit.openvpn.net/c/openvpn/+/2078) |

**Description.** Both functions convert a key into a `struct key_parameters` on the stack
and return without clearing it. `init_key_ctx_bi()` is the general key-setup path: it
configures the data channel keys (when epoch keys are not in use), tls-auth, tls-crypt
and static keys. **Cipher and HMAC keys therefore remained on the stack after every key
setup in the process.** Meanwhile `epoch_init_send_key()` and `epoch_init_recv_key()` —
the newer epoch-key equivalents — already cleared theirs.

This finding exists because of the review question on OVPN-05. It was found by
enumerating every function that fills a `struct key_parameters` and checking each against
the two that already did it correctly.

**Impact.** Session cipher and HMAC keys persist in stack memory below the current frame
until overwritten by later calls. Stack memory is reused far more aggressively than heap,
which shortens the window considerably — hence Low rather than Medium — but
`init_key_ctx_bi()` runs on every key setup and renegotiation, so the write is frequent.

**Reproduction.** Stack residue probe with a passing positive control:

```
init_key_ctx_bi()               cipher key bytes found: 2    HMAC key bytes found: 2
tls_crypt_v2_init_server_key()  cipher key bytes found: 1    HMAC key bytes found: 1
after the fix, both functions:  0
```

Measured at `-O0` and `-O2`; the probe's self-test (planted leak in a decoy function)
passed in both configurations, so the zero results are meaningful.

**Recommendation.** Clear after use in both places, as the epoch key functions do:

```diff
     ctx->initialized = true;
+
+    secure_memzero(&send_key, sizeof(send_key));
+    secure_memzero(&recv_key, sizeof(recv_key));
```

**Maintainer response.** `Code-Review+2` (Steffan Karger, 2026-11-05), merged the same
day.

---

### OVPN-08 — tls-crypt-v2 client key left on the stack at every client start

| | |
|---|---|
| **Severity** | Low for the client-start path; **Informational** for the `--genkey` paths |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | `src/openvpn/tls_crypt.c:332` (`tls_crypt_v2_init_client_key()`), `:794`, `:804` (`tls_crypt_v2_write_client_key_file()`) |
| **Adversary** | A3, A4 |
| **Status** | Fixed in `583f6fdc22c9b4ca9521b401210afb83cf8978aa`, Gerrit [2079](https://gerrit.openvpn.net/c/openvpn/+/2079) |

**Description.** Three copies, in two functions:

1. `tls_crypt_v2_init_client_key()` reads the client key into a `struct key2` on the stack, copies it to `*original_key`, and returns without clearing the local. **This runs at every client start.** `crypto_read_openvpn_key()` performs the identical copy for tls-auth and tls-crypt keys and *does* clear its `struct key2` — the precedent was directly adjacent.
2. `tls_crypt_v2_write_client_key_file()`'s sanity check leaves `keydata`, the `struct key2` that function fills, uncleared.
3. The same sanity check frees `check_wrapped_client_key` — the decoded key file buffer, in which the client key still sits in front of the wrapped key — with `free_buf()` and no `buf_clear()`. `do_close_free_key_schedule()` does exactly that clear for the client's `tls_crypt_v2_wkc`.

**Impact — and an explicit severity correction from the maintainer.** Copy 1 occurs at
every client start, on every client, and warrants the Low rating. Copies 2 and 3 occur
only in `--genkey tls-crypt-v2-client`, a local operator-invoked utility. Steffan Karger
drew precisely this distinction in review:

> "Welcome hardening. In particular the `tls_crypt_v2_client_key()` one, the others are
> only used when generating keys, which only runs locally and hands back the memory to
> the kernel shortly after."

**He is right, and this report adopts his assessment rather than its own initial
framing.** The `--genkey` copies are Informational: the process is short-lived, the
memory returns to the kernel promptly, and the operator already possesses the key. They
were fixed because consistency is cheap, not because they carried risk. The severity
model in §5.1 was derived from this exchange.

**Reproduction.** Combined stack and heap measurement, marked test client key, with
OVPN-07 applied separately to isolate the contributions:

```
stack copies      master: 2  → +2079: 1  → +2078: 1  → both: 0   (positive control: 1)
freed blocks     master: 21  → +2079: 19
```

The freed-block count needs explanation to avoid overstating the result: of the 21,
**2 disappeared with this fix** (the `--genkey` buffers), 3 belonged to
`crypto_pem_decode()` and were resolved by OVPN-06, and the remaining 16 were in test
harness code, not in OpenVPN. Reporting "21 → 19" without that breakdown would imply a
far larger finding than this is.

**Recommendation.**

```diff
     tls_crypt_v2_load_client_key(key, &key2, false);
     *original_key = key2;
+    secure_memzero(&key2, sizeof(key2));
...
+    secure_memzero(&keydata, sizeof(keydata));
...
+    buf_clear(&check_wrapped_client_key);
     free_buf(&check_wrapped_client_key);
```

**Maintainer response.** `Code-Review+2` (Steffan Karger, 2026-11-02); merged by Gert
Doering 2026-11-15.

---

### OVPN-09 — Credentials, passphrases and keys left in stdio buffers freed by `fclose()`

| | |
|---|---|
| **Severity** | **Medium** (user credentials and private key passphrase, client and server) |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | Credential, key and config file readers in `src/openvpn/buffer.c`, `misc.c`, `options.c` |
| **Adversary** | A3, A4 |
| **Status** | **Under review** — Gerrit [2448](https://gerrit.openvpn.net/c/openvpn/+/2448) |

**Description.** OpenVPN reads credential files, key files and configuration files
through stdio. `fclose()` releases the stdio buffer **without clearing it**, so whatever
the file contained — the `--auth-user-pass` password, the `--askpass` private key
passphrase, tls-crypt-v2 keys, and credentials embedded in inline config blocks —
remains in freed memory. The application-level buffers were handled; the C library's was
not.

This is the same class as OVPN-02: a secret held by a library on OpenVPN's behalf. It
completes the picture for the server-side password, which before these fixes was
simultaneously resident in OpenSSL's record buffers (OVPN-02), the environment
temporaries (OVPN-03), **and** this stdio buffer.

**Reproduction.** Across the five credential scenarios in §4.2, with marked secrets:
**the client left 4 stdio buffers and the server 1 holding credential material; with the
change, 0.**

**Recommendation and review history — reported honestly, because it is instructive.**
The initial proposal disabled buffering outright (`setvbuf(fp, NULL, _IONBF, 0)`). The
maintainers rejected the approach twice, for two separate and correct reasons:

- Gert Doering, on the file-reading path: *"This looks a bit silly. We should use `platform_open()` and just a plain `read()` instead of going through stdio hoops just to get an unbuffered read."* — and subsequently that the result "should be `<= 0` then, and a `ssize_t`".
- Răzvan Cojocaru, on the config-reading path, identified a performance consequence the audit had missed: *"it's not accurate that unbuffered reads only affect 'small files read at startup'. `read_config_file()` is also called per client connect via `options_server_import()` for `--client-config-dir` and `--client-connect` files. That can incur ~4100 `read()` calls for a 4 KB config."* He proposed keeping buffering with a caller-owned stack buffer cleared after `fclose()`. Gert Doering concurred: *"I was worried about `read_config_file()` as well, and decided to not complain about it ('startup only'), but forgot `ccd`."*

The accepted design, now in review, splits by access pattern: **whole-file reads** use
`platform_open()` + a single `read()`; **line-parsing readers** keep buffering with a
caller-supplied stack buffer that is `secure_memzero()`'d after `fclose()`. A later patch
set also had to fix a LeakSanitizer failure in the `user_pass` test driver that the
change exposed.

**Assessment.** The defect is confirmed and the maintainers agree it should be fixed;
the auditor's first two proposed remediations were worse than the problem's framing
suggested. That is recorded here rather than smoothed over, because a report that shows
only accepted patches misrepresents how review actually goes.

---

### OVPN-10 — Derived keys, test keys and auth-token HMACs left in six functions' stack frames

| | |
|---|---|
| **Severity** | Low — see the reachability breakdown below, which differs per function |
| **Conformance** | ISO/IEC 19790 §7.9 — **fail** |
| **CWE** | CWE-226 |
| **Location** | `src/openvpn/crypto_epoch.c`, `crypto.c`, `auth_token.c` — six functions |
| **Adversary** | A3, A4 |
| **Status** | **Under review** — Gerrit [2473](https://gerrit.openvpn.net/c/openvpn/+/2473), base `f363d0c0` |

**Description.** The systematic sweep described in §4.3 covered **25 functions in 29 call
configurations**, each at `-O2` and `-O0`. Six functions left secret bytes in their own
stack frames after returning:

| Function | Secret left | `-O2` | `-O0` | After fix | Reverted |
|---|---|---:|---:|---:|---:|
| `ovpn_hkdf_expand` | last HKDF output block (`t_prev`) | 32 B | 32 B | 0 | 32 B |
| `epoch_key_iterate` | next epoch key | 32 B | 32 B | 0 | 32 B |
| `generate_test_crypto_random_key` | random `--test-crypto` keys | 256 B | 256 B | 0 | 256 B |
| `generate_auth_token` | token session id | 44 B | 44 B | 0 | 44 B |
| `verify_auth_token` | decoded token (`b64decoded`) | 44 B | 44 B | 0 | 44 B |
| `check_hmac_token` | computed token HMAC | 32 B | 32 B | 0 | 32 B |

**Reachability differs sharply between these, and the differences are what the severity
rests on. They are stated here rather than averaged into one number:**

- **The three auth-token copies are the only ones that leak on a live server path.** They are reached at `ssl_verify.c:1624` (`verify_auth_token`), `ssl_verify.c:1753` and `multi.c:2727` (`generate_auth_token`) whenever `--auth-gen-token` is in use — that is, once per client authentication and renewal.
- **The two `crypto_epoch.c` copies do not currently leak through any public call path.** Measured through `epoch_init_key_ctx()`, `epoch_iterate_send_key()` and `epoch_replace_update_recv_key()` the result is **0 bytes at both optimisation levels**, because the cipher initialisation that follows (OpenSSL 3.5) happens to overwrite the same stack depth. They leak only when the functions are called in isolation. **This is a defence-in-depth fix against an incidental overwrite, not a live leak**, and is reported as such.
- **`generate_test_crypto_random_key` is on the `--test-crypto` self-test path**, which is locally invoked and short-lived — Informational by the §5.1 model, fixed for consistency.

**Correction to the auth-token HMAC case.** An earlier draft of this report stated that
`verify_auth_token()` leaves the valid HMAC for a *forged* token on the stack. **The
measurement does not support that, and the claim is withdrawn.** Measured through
`verify_auth_token()` with a forged token the result is **0 bytes even before the fix**,
because the `msg()` call that runs after both HMAC comparisons fail overwrites that
stack depth. The 32-byte residue is observed when **`check_hmac_token()` is called in
isolation**, and the value left there is a valid HMAC over the session id and timestamp
the attacker supplied. That is still worth clearing — it must not depend on a logging
call happening to sit below it — but it is a narrower claim than the draft made, and the
distinction only became visible because the forged and valid token cases were measured
separately.

**Ablation.** Each clear was removed individually to confirm that no other clear covers
for it (`-O2`): removing the `epoch_key_iterate` clear returns 32 B; the
`check_hmac_token` clear returns 32 B in isolation and 32 B through `verify_auth_token`
with a valid token; the `b64decoded` clear returns 44 B; the `sessid` clear returns 12 B
in `generate_auth_token`. **No clear is redundant.**

**Recommendation.** One `secure_memzero()` per copy at the end of each function.
`verify_auth_token()` was restructured so that its two `return 0` paths become
`goto cleanup`, clearing `b64decoded` exactly once on every path rather than once per
return site.

**Test gap identified and reported with the change.** The length-mismatch path in
`verify_auth_token()` (`decoded_len != TOKEN_DATA_LEN`) — one of the paths converted to
`goto cleanup` — **is not exercised by the existing `test_auth_token.c`.** A few asserts
on a password of the form `"SESS_ID_AT_"` followed by base64 of the wrong length would
cover it. Asserting on stack residue itself is *not* recommended as a unit test: it
depends on compiler and architecture and would be fragile.

**Status note.** Submitted 2026-12-24 and awaiting review at the time of writing. The
severity assessment above is the auditor's alone and has not been through maintainer
review, unlike OVPN-01 through OVPN-08.

---

### OVPN-11 — Control characters in a peer certificate subject injected into the log and management interface

| | |
|---|---|
| **Severity** | **Medium** — CVSS v4.0 **5.3** |
| **CVSS v4.0 vector** | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N` |
| **CWE** | CWE-117 (Improper Output Neutralization for Logs), CWE-93 (CRLF Injection) |
| **Location** | `src/openvpn/ssl_verify_openssl.c:428`, `x509_get_subject()` |
| **Adversary** | **A1 — unauthenticated remote peer** |
| **Status** | Fixed in `81900f5cbe11752fcf949583ad97e40c177f3804`, Gerrit [2441](https://gerrit.openvpn.net/c/openvpn/+/2441) |

**This finding is of a different kind from the rest of the report**: it is reachable by
an unauthenticated attacker with no second vulnerability required, and it is a regression
introduced by a prior security fix.

**Description.** Commit `22a24132` ("Check for `\0` and RFC 2253 chars in cert subjects"),
the fix for **CVE-2026-84790**, removed `ASN1_STRFLGS_ESC_CTRL` from `x509_get_subject()`
so that embedded null bytes would reach the newly added check instead of being printed as
`\00`. The side effect was that **all other control characters stopped being escaped**: a
CR or LF in the subject of a certificate presented during the TLS handshake went verbatim
into the `VERIFY ERROR: ... subject=` log line and to the management interface as `>LOG:`,
where it starts a new line.

The backports of the same CVE fix to `release/2.7` (`cf4384ee`) and `release/2.6`
(`e47a507c`) **did not have this problem**: they print the subject twice — once without
`ESC_CTRL` to look for null bytes, then again with it for the output. Only `master`
carried the regression.

**Impact.** An unauthenticated peer controls a log line and a management-interface
message. Consequences: forged log entries (an attacker can synthesise plausible
`VERIFY ERROR` or other lines, undermining the log as evidence); injected `>LOG:` lines on
the management interface, which GUI front-ends and monitoring tools parse line-by-line;
and potential downstream injection into log aggregators. Integrity of logging and of
monitoring data, not confidentiality — hence `VI:L`/`SI:L` with `VC:N`.

**Reproduction.** A self-signed certificate with CR and LF in its CN, presented by an
unauthenticated TLS peer, reproduced the raw line break both in the server log and on the
management interface.

**Root cause.** A security fix that changed a flag for one purpose (reaching the null-byte
check) silently removed a protection serving another (escaping control characters). The
release branches avoided it because their backport used a two-pass structure; `master`'s
single-pass version did not. **This is why §4.5 exists as a method**: reading a fix's
backports against the fix itself is a cheap and productive source of findings.

**Recommendation.** Port the two-pass approach from the release branches to `master`,
keeping `ASN1_STRFLGS_ESC_2253` in both passes: print once without `ESC_CTRL` for the
null-byte check, then reset the BIO and print again with it for the result.

A regression test was added that expects `CN=line1\0D\0Aline2` from **both** the OpenSSL
and the Mbed TLS backends — Mbed TLS 4.0+ escapes control characters in
`mbedtls_x509_dn_gets()` in the same `\XX` form — and the test fails without the fix.

**Maintainer response.** `Code-Review+2` from **Max Fillinger, the author of the original
CVE-2026-84790 fix**: *"Looks good to me, and the new test works with OpenSSL and Mbed
TLS!"* Merged 2026-12-20.

---

## 7. Positive Observations

Recorded with evidence, because they tell a future auditor where *not* to spend time.

1. **The project has the right primitives and a clear convention.** `secure_memzero()` for stack, `buf_clear()` before `free_buf()` for `struct buffer`, and `CLEAR()` reserved for non-secret initialisation. Every finding in §6 was fixed using tools that already existed. No new mechanism was proposed or needed.

2. **The deliberate wipe points are correct where they exist.** `ks->key_src` is cleared after key generation and on the explicit error paths of `key_method_2_read()` and `key_method_2_write()`; `crypto_read_openvpn_key()` clears its `struct key2`; `epoch_init_send_key()`/`epoch_init_recv_key()` clear their `struct key_parameters`; `remove_env_item()` clears the stored env value; `command_line_next()` clears the management command line and the decoded `password-base64`. These are not accidents — they are what established the standard §3.4 judges the rest against.

3. **Newer code is better than older code.** The epoch-key implementation, the most recently added key-handling code in scope, was already clearing what its predecessors did not. Zeroization discipline in this project is improving over time.

4. **The data channel and key derivation paths were examined and found sound.** No defect was found in key derivation, in the data channel key schedule, or in the packet path, which were read in full within the audited files.

5. **The review process is a real control, not a formality.** Across these eleven changes the maintainers caught a LibreSSL build break (OVPN-06), a performance regression the auditor had not considered (OVPN-09), a `const`-casting style problem (OVPN-03), a LeakSanitizer failure (OVPN-09), and generalised one finding into two more (OVPN-05). Mandatory `Code-Review+2` plus build-bot verification across OpenSSL, LibreSSL, Mbed TLS, clang/ASan and multiple platforms demonstrably works.

6. **Maintainers rate severity accurately, including downward.** Steffan Karger's distinction between the client-start path and the `--genkey` paths in OVPN-08 was a correction to the auditor's framing, and the right one. A project whose maintainers push back on inflated severity is a healthier sign than one that accepts every finding at the reporter's rating.

---

## 8. Remediation Verification

Every fix was verified by (a) re-running the original measurement against the patched
tree and (b) **reverting the fix and confirming the measurement returns** — without the
second step, a zero result could reflect a broken probe or a changed environment rather
than a working fix.

| ID | Fix commit | Verification | Before | After | Reverted | Verdict |
|---|---|---|---|---|---|---|
| OVPN-01 | `da66594` | Heap probe, real client/server, script rejection | hits on both ends | 0 | hits return | **Verified fixed** |
| OVPN-02 | `43ed807` | Heap probe, 5 credential scenarios, OpenSSL 3.5.9 | 3 record buffers + 10–12 reusing blocks | 0 | — | **Verified fixed** |
| OVPN-03 | `68a0fba` | Heap probe, `--auth-user-pass-verify via-env` | 2 blocks per authentication | 0 | — | **Verified fixed** |
| OVPN-04 | `be3a326` | Heap probe, `--management-query-passwords` | 1 block + 256 B stack | 0 | — | **Verified fixed** |
| OVPN-05 | `eb47f70` | Heap probe over `test_auth_token` | 3 copies | 0 | — | **Verified fixed** |
| OVPN-06 | `21c8a68` | Heap probe over `tls_crypt` tests, both backends | 2 blocks | 0 | — | **Verified fixed** |
| OVPN-07 | `09fd5ac` | Stack probe, `-O0` and `-O2`, self-test passing | cipher 2 + HMAC 2; 1 + 1 | 0 | self-test control still detected | **Verified fixed** |
| OVPN-08 | `583f6fd` | Stack + heap probe, isolated from OVPN-07 | 2 stack copies; 2 genkey blocks | 0 | self-test control still detected | **Verified fixed** |
| OVPN-09 | — | Heap probe, 5 scenarios | client 4 + server 1 stdio buffers | 0 *(proposed patch)* | — | **Open** — design agreed, under review |
| OVPN-10 | — | Stack probe, 25 functions × 2 opt levels, per-clear ablation | 6 functions, 32–256 B each | 0 *(proposed patch)* | **every value returns** | **Open** — awaiting review |
| OVPN-11 | `81900f5` | New unit test, OpenSSL and Mbed TLS | raw CR/LF in log and `>LOG:` | `CN=line1\0D\0Aline2` | test fails | **Verified fixed** |

### 8.1 Residual exposure after the fixes — what is still there

**The "0" column above means zero blocks attributable to that finding. It does not mean
the credential measurement reaches zero overall, and reporting it without this section
would overstate the result.** Re-running the five-scenario credential sweep against a
tree carrying all of OVPN-02, -03, -04 and the OVPN-09 patch, two categories of hit
remain:

| Remaining hits | Client | Server | Assessment |
|---|---:|---:|---|
| **OpenSSL BIO file read buffers** | 8 | 10 | OpenSSL's own buffers for reading key and certificate files, not OpenVPN's. Outside the audited scope (§2.3) and not addressable from OpenVPN without an upstream change, in the same way as OVPN-02's LibreSSL gap. |
| **`options` gc arena freed at process exit** | 3 | 1 | **Not addressed.** Inline configuration blocks — including inline credentials — are held in the options garbage-collected arena, which is released at exit without clearing. No fix was proposed for this. |

The second row is a genuine open finding that this audit chose not to pursue: it occurs
once, at process exit, when the process is about to return all its memory to the kernel
anyway, which is the same reasoning by which §6 rates the `--genkey` paths
Informational. It is recorded here rather than omitted because a reader comparing the
before and after measurements would otherwise find hits this report had not mentioned.
It is carried into §9 as a recommendation.

Per-run figures quoted in §6 (for example "3 record buffers plus 10–12 reusing blocks")
are **per single client/server run**; the sweep totals across all five scenarios are
larger and are not directly comparable — 15 OpenSSL record-buffer hits and 10 `setenv`
hits across the full sweep, plus 8 and 50 hits in blocks that had reused the TLS output
and log buffers respectively.

### 8.2 Regression coverage

This is the weakest part of the remediation and is stated as such. **OVPN-11 is the only finding with an upstream regression test** (`test_ssl.c`,
expecting the escaped subject from both backends, failing without the fix). The ten
zeroization findings have **no upstream regression test**, because residue in freed or
returned memory cannot be expressed in the project's unit test framework — a test cannot
observe memory it no longer owns. They are therefore all findings that can silently
return. The probes in Appendix B are the only available detection mechanism, and a
standing recommendation in §9 is to bring something like them into CI.

**Verification environment.** As §2.2, with each change rebased onto current `master`
before its final measurement. Builds under `--enable-werror` with OpenSSL 3.5.9 and
LibreSSL 4.3.4; `clang-format` 23.1.4 clean; new compiler warnings: 0.

---

## 9. Conclusion and Recommendations

OpenVPN's handling of key material is better than this report's eleven findings might
suggest to someone reading the count alone. The project had the correct primitives, a
consistent convention, and deliberate wipe points in the paths its developers had
considered. What the audit found is the complement of that set: **error paths,
temporaries, library-owned buffers, and the credential paths that the key-focused
discipline had never been extended to.** All eleven were accepted on their merits; nine
are merged.

**For the maintainers, in priority order:**

1. **Finish OVPN-09.** It is the last of the three independent copies of every server-side client password, and the design is already agreed in review.
2. **Review OVPN-10**, prioritising the three auth-token copies — they are the only ones in that finding reached on a live server path, once per authentication and renewal. The `check_hmac_token()` copy is a valid HMAC over attacker-supplied session id and timestamp, currently protected only by a `msg()` call that happens to overwrite it (§6, OVPN-10).
3. **Address the LibreSSL and OpenSSL < 3.0 gap in OVPN-02.** `SSL_OP_CLEANSE_PLAINTEXT` does not exist there, so those builds still leave control channel plaintext — including client passwords — in the TLS library's freed record buffers. No equivalent mechanism is known to the auditor; this may require an upstream request to LibreSSL, and it is the largest unresolved item in this report.
4. **Determine the equivalent exposure for the Mbed TLS backend**, which was not measured. If Mbed TLS retains received plaintext similarly, OVPN-02 has an unexamined twin.
5. **Consider a residue check in CI.** The ten zeroization findings have no regression test and can return unnoticed. Running the heap probe over the existing unit test suite with marked test keys would catch the common cases at low cost — it is how OVPN-05 and OVPN-06 were found in the first place, using no harness beyond the project's own tests.
6. **Decide on the `options` gc arena** (§8.1). Inline credentials sit in it and it is freed uncleared at exit. The exposure is one release at process teardown, which may well be an acceptable risk — but it should be an explicit decision rather than an omission, and it is the one measured residue this audit leaves behind.
7. **Write down the zeroization policy.** §3.4 had to infer the project's intent from its code. An explicit rule — *every function that copies a CSP clears its own copies before returning or freeing, on all paths* — would make the next instance a review comment instead of an audit finding.

**For a future audit of this codebase**, the areas §2.3 and §2.5 deliberately excluded
are where the remaining risk is: Windows credential and management paths (unmeasured),
the Mbed TLS backend (unmeasured for residue), `openvpn3`, the DCO module, and
memory-safety review of the parsers, for which the project's existing fuzzers are the
right starting point. Nothing in the audited key lifecycle appears to warrant a second
pass once OVPN-09 and OVPN-10 land.

**A closing note on method.** Nine of eleven findings were confirmed by measurement
before they were reported, and two of those — OVPN-02 and OVPN-09 — were in memory
OpenVPN does not own and could not have been found by reading OpenVPN's source at all.
The single most productive input to the audit was not a tool but a maintainer's review
question on OVPN-05, which generalised one finding into three. Audits conducted in the
open, through a project's own review process, get that for free.

---

## Appendix A — Tooling and Versions

| Tool | Version | Use |
|---|---|---|
| OpenSSL | 3.5.9 | Primary backend; all heap measurements |
| LibreSSL | 4.3.4 | Portability verification (`--enable-werror`) |
| Mbed TLS | 4.x | OVPN-11 regression test only |
| clang / LLVM | 23.1.4 | Builds, `clang-format`, ASan where used |
| GCC | 14.x | `--enable-werror` builds |
| `clang-format` | 23.1.4 (project config) | Style verification |
| cmocka | project-bundled | Unit test framework |

Platforms: `aarch64 Ubuntu 24.04` (primary), `macOS/arm64` (interposer variant).

## Appendix B — Probes

Both probes were written for this audit and are published alongside this report
(`probes/` in the report repository) so that the measurements can be reproduced and so
that the project can adopt them.

| File | Measures | Mechanism |
|---|---|---|
| `probes/heap/free_scan_linux.c` | Secrets in released heap blocks (Linux) | `LD_PRELOAD` interposer on `free()`/`realloc()`; scans each block for marked patterns and records the release site as image+offset for `addr2line` |
| `probes/heap/ovpn_free_scan.c` | Same, macOS | `DYLD_INSERT_LIBRARIES` interposer; release sites resolved with `atos` |
| `probes/heap/ovpn_cred_freed.sh` | Driver for the five credential scenarios (§4.2) | Builds a throwaway PKI, runs real client/server sessions under the heap probe, classifies hits by release site |
| `probes/stack/stackprobe.h` | Secrets in a function's own frame after return | Zeroes 228 KiB of stack and the SIMD registers, calls the target below a 32 KiB gap, scans the 192 KiB below with a scanner frame that fits inside the gap; counts runs of ≥8 consecutive secret bytes |
| `probes/stack/probe_crypto.c`, `probe_auth_token.c`, `probe_tls_crypt.c` | The 29 call configurations of §4.3 | cmocka drivers built against the project tree |
| `probes/stack/Makefile.am.probe` | Build integration | Drop-in for `tests/unit_tests/openvpn/` |

**Self-tests are mandatory, not optional.** The stack probe's self-test (three decoys:
leaks at normal depth, leaks 120 KiB deep, and clears correctly) runs at the start of
every execution, and the heap probe requires a positive control to pass before any zero
result in this report was accepted. A fourth stack decoy using plain `memset()`
demonstrates the dead-store elimination described in §4.3.

Matching rule for marked secrets: heap probe ≥16 bytes with ≥12 distinct bytes per
16-byte window; stack probe runs of ≥8 consecutive bytes. Both are chosen so that a
reported hit cannot be a coincidental byte sequence.

**Caveats for reuse.** The heap probe works only on binaries built locally — it cannot
interpose into SIP-protected or hardened binaries on macOS — and needs
`-fno-omit-frame-pointer` for usable release-site attribution. The stack probe's results
are inherently compiler-, optimisation- and architecture-dependent; that is a property of
stack residue, which is why every measurement in §6 was taken at both `-O0` and `-O2`.
Neither probe is suitable for upstream inclusion as written; they are measurement tools,
not tests.

## Appendix C — Upstream Changes

All eleven findings were reported through OpenVPN's public Gerrit. Merged changes are
authored by the reporter, acknowledged by a maintainer, and carry an AI-assistance
disclosure (`Assisted-by:`) as described in Appendix E.

| ID | Gerrit | Upstream commit | Merged |
|---|---|---|---|
| OVPN-01 | [2075](https://gerrit.openvpn.net/c/openvpn/+/2075) | `da66594452a34b5c94b20f55cbeb96b9ba70885ad` | 2026-11-05 |
| OVPN-02 | [2447](https://gerrit.openvpn.net/c/openvpn/+/2447) | `43ed807da09f2492157a932693620f6bf3bd9677` | 2026-12-20 |
| OVPN-03 | [2449](https://gerrit.openvpn.net/c/openvpn/+/2449) | `68a0fbae48a64a2efed6f555162e7f8fcc3ec879` | 2026-12-23 |
| OVPN-04 | [2450](https://gerrit.openvpn.net/c/openvpn/+/2450) | `be3a32666f413e708152c42601184d3c418f6f35` | 2026-12-20 |
| OVPN-05 | [2076](https://gerrit.openvpn.net/c/openvpn/+/2076) | `eb47f700d852cd5c740d549fbf835ed63781bf10` | 2026-11-03 |
| OVPN-06 | [2077](https://gerrit.openvpn.net/c/openvpn/+/2077) | `21c8a682755c425c0830d25cc33643545d479514` | 2026-11-02 |
| OVPN-07 | [2078](https://gerrit.openvpn.net/c/openvpn/+/2078) | `09fd5ac8e4f679a58b02ed2f883ebf4a4d7205a7` | 2026-11-05 |
| OVPN-08 | [2079](https://gerrit.openvpn.net/c/openvpn/+/2079) | `583f6fdc22c9b4ca9521b401210afb83cf8978aa` | 2026-11-15 |
| OVPN-09 | [2448](https://gerrit.openvpn.net/c/openvpn/+/2448) | — | under review |
| OVPN-10 | [2473](https://gerrit.openvpn.net/c/openvpn/+/2473) | — | under review |
| OVPN-11 | [2441](https://gerrit.openvpn.net/c/openvpn/+/2441) | `81900f5cbe11752fcf949583ad97e40c177f3804` | 2026-12-20 |

## Appendix D — Timeline

| Date | Event |
|---|---|
| 2026-11-01 | Phase 1 begins; heap probe written; OVPN-01, -05, -06 measured and submitted (Gerrit 2075–2077) |
| 2026-11-01 | Review question on 2076 ("Should we not also clear `struct key_params`?") prompts the `struct key_parameters` sweep |
| 2026-11-02 | OVPN-07, -08 measured and submitted (2078, 2079); OVPN-06 LibreSSL break found by build bot, patch set 2; OVPN-05 and OVPN-06 merged |
| 2026-11-03 | OVPN-05 merged |
| 2026-11-05 | OVPN-01, OVPN-07 merged |
| 2026-11-15 | OVPN-08 merged |
| 2026-12-16 | Phase 2 begins; OVPN-11 found by differential reading of the CVE-2026-84790 fix against its backports; submitted (2441) |
| 2026-12-19 | Credential scenario driver written; OVPN-02, -03, -04, -09 measured and submitted (2447–2450) |
| 2026-12-20 | OVPN-02, OVPN-04, OVPN-11 merged; OVPN-09 redesigned after two rounds of maintainer feedback |
| 2026-12-23 | OVPN-03 merged |
| 2026-12-24 | Stack sweep of 25 functions completed; OVPN-10 submitted (2473) |
| `2026-12-28` | This report published |

## Appendix E — Audit Conduct and Disclosure

**Authorisation and scope.** This was an unsolicited independent audit of publicly
available source code. All testing was performed against locally built copies on the
auditor's own machines. **No third-party system, service or network was accessed, and no
OpenVPN deployment belonging to anyone else was touched.** The client/server sessions
described in §4.2 ran between two local processes with a throwaway PKI generated for the
purpose.

**Disclosure.** No finding in this report met the threshold for private disclosure under
OpenVPN's security policy: ten are defence-in-depth zeroization gaps with no independent
attack vector, and OVPN-11 is a logging-integrity regression. All eleven were therefore
reported through the project's **public** development process (Gerrit), which is also
where their severity was assessed by the maintainers. Had any finding indicated memory
corruption, authentication bypass, or an independently exploitable condition, it would
have gone to the project's private security contact first and would not appear here
until fixed and disclosed.

**AI assistance.** AI coding assistance (Claude Code) was used during this audit, and is
disclosed in every upstream commit with an `Assisted-by:` trailer, as the project's
contribution norms expect. **Every finding in this report was reproduced and measured by
the auditor on a real build before being reported**, and no finding was submitted on a
tool's assertion alone. The probes in Appendix B were written and validated with
self-tests precisely so that no claim in §6 or §8 rests on an unverified assertion.

**Corrections.** Two assessments in this report were revised in response to maintainer
feedback and are presented as revised, with the original framing identified: the severity
of OVPN-08's `--genkey` paths (lowered to Informational per Steffan Karger) and the
remediation design for OVPN-09 (rejected twice before the accepted approach). Errors
found after publication will be corrected in a revised version with the change noted.

**Contact.** Hansaem Wi — hansaemw@gmail.com · https://wihansaem1991.github.io
