# Security audits

Independent open-source security audits by **Hansaem Wi (위한샘)** — cryptography,
cryptographic module validation, and network/protocol security.

Each report is written to be reproducible: findings are measured rather than asserted,
the probes used are published alongside the report, and every remediation is verified by
re-running the original measurement against the patched tree and by reverting the fix to
confirm the measurement returns.

## Reports

| Report | Target | Findings | Upstream status |
|---|---|---|---|
| [OpenVPN — Critical Security Parameter Zeroization](reports/openvpn-csp-zeroization-2026-12.md) | `OpenVPN/openvpn` `master` (2.7 development line) | 11 | 9 merged into `master`, 2 under review |

## Probes

Measurement tools written for these audits, in [`probes/`](probes/). They are
measurement instruments, not tests, and are not suitable for upstream inclusion as
written.

- [`probes/heap/`](probes/heap/) — `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` interposers on `free()` and `realloc()` that scan each released block for marked secret patterns and report the release site, plus the scenario driver used to exercise real client/server credential paths.
- [`probes/stack/`](probes/stack/) — a stack-residue probe that zeroes a region of stack, calls the function under test below a known gap, and scans the frames it used for leftover secrets.

Both carry self-tests with deliberately leaking decoy functions. **A zero result from
either probe is meaningless unless its self-test passes in the same run**, and no
measurement in these reports was accepted without one.

## Scope and conduct

All testing is performed against locally built copies of publicly available source code.
No third-party system, service or deployment is accessed.

Findings are disclosed through each project's own process. Anything indicating memory
corruption, authentication bypass or an independently exploitable condition goes to the
project's private security contact first and is not published here until fixed and
disclosed. Defence-in-depth findings with no independent attack vector are reported in
the open, which is where the reports in this repository come from.

AI coding assistance (Claude Code) is used in this work and is disclosed in every
upstream commit. Every finding is reproduced and measured by the auditor on a real build
before it is reported.

## Contact

Hansaem Wi — hansaemw@gmail.com
Contribution and advisory dashboard: https://wihansaem1991.github.io

## Licence

Reports: [CC BY 4.0](LICENSE-REPORTS). Probe source: [MIT](LICENSE-PROBES).
