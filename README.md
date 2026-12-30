# HBS-Assurance

[![CI](https://github.com/parthod0x/hbs-assurance/actions/workflows/ci.yml/badge.svg)](https://github.com/parthod0x/hbs-assurance/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/go-1.26%2B-00ADD8.svg)](go.mod)

An open **conformance, differential, determinism and fuzz** test suite for
**hash-based signatures** — the stateful schemes **XMSS / XMSS^MT**
([RFC 8391](https://www.rfc-editor.org/rfc/rfc8391), [NIST SP 800-208](https://doi.org/10.6028/NIST.SP.800-208))
and **LMS / HSS** ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554), SP 800-208),
plus the stateless **SLH-DSA / SPHINCS+** ([FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)).

## Why this matters

Hash-based signatures are the **conservative post-quantum choice**: their
security rests on a hash function alone, with no new lattice or code-based
hardness assumption. That makes them the mandated or preferred option precisely
where a signature has to stay trustworthy for **decades and cannot be re-issued
after the fact**:

- **Firmware and secure boot.** NSA's CNSA 2.0 suite names **LMS and XMSS** as
  the approved algorithms for software- and firmware-signing, with adoption
  expected ahead of the rest of the stack.
- **Software-update chains** (e.g. TUF / Uptane) and long-lived code signing.
- **Long-lived certificates and credentials** (eIDAS-style long-term trust).
- **Bridge / consensus attestations**, where a verifier divergence forks a chain.

But these implementations are **far less exercised than the lattice schemes**,
and they fail in characteristic, dangerous ways:

| Failure mode | Consequence |
|---|---|
| **Parse/verify panic or OOB read** on an attacker-controlled key or signature | remote **denial of service** |
| **One-time-key index reuse** (stateful schemes) | catastrophic **signature forgery** |
| **Cross-implementation byte divergence** | broken **interoperability**; a **chain fork** in consensus |
| **Non-deterministic verification** across compilers / opt levels / arch | silent interop and consensus breakage |

No open, reusable suite covers these failure modes **across libraries**. This is
that suite — built to be adopted *into* the libraries' own CI, not forked.

These are not hypothetical: every bug the author has already fixed upstream
(below) was found in code that **already had unit tests or a prior audit**.

## Status

All milestones below are **working and run in CI on every push** (green). The
milestone labels (M1–M6) map to the project roadmap in [`ROADMAP.md`](ROADMAP.md).

| Milestone | Scope | State |
|-----------|-------|-------|
| **M3 — Verify/parse fuzz** | XMSS, SLH-DSA, LMS/LM-OTS parse+verify never panic on attacker bytes | ✅ `fuzz/` |
| **M1 — Conformance round-trips** | keygen → sign → verify accept/reject invariants per scheme & parameter set | ✅ `conformance/roundtrip_test.go` |
| **M1 — SLH-DSA KAT** | 16 official **NIST ACVP FIPS 205** `sigVer` vectors (valid + invalid), 4 param sets | ✅ `conformance/kat_test.go` |
| **M1 — LMS KAT** | **RFC 8554** LMS vector (valid + tampered) | ✅ `conformance/lms_kat_test.go` |
| **M2 / M4 — Forgery resistance** | single-bit signature mutation must never verify | ✅ `conformance/forgery_test.go` |
| **M5 — Determinism** | XMSS keygen+sign byte-identical for the same seeds, and verifies | ✅ `conformance/determinism_test.go` |
| **M2 — Cross-library differential** | **liboqs ↔ CIRCL** SLH-DSA, **all 12 FIPS 205 param sets** (SHA2/SHAKE × 128/192/256 × s/f): each accepts the other's signatures; sizes agree | ✅ `differential/` (needs `-tags liboqs`) |
| M1+ — RFC 8391 XMSS KAT | go-xmssmt ships none; needs external sourcing / a non-RFC container translation | planned |
| M2+ — More differential pairs | liboqs ↔ go-xmssmt (XMSS), liboqs ↔ lms-go (LMS), stateful HBS in liboqs | planned |
| M4+ — State-safety | one-time-key index-reuse & crash-recovery regressions | planned |
| M5+ — Cross-compiler determinism | verification bit-identical across GCC/Clang, `-O0..-O3`, `-march=native` | planned |

Libraries currently exercised:
[`bwesterb/go-xmssmt`](https://github.com/bwesterb/go-xmssmt) (XMSS),
[`cloudflare/circl`](https://github.com/cloudflare/circl) `sign/slhdsa` (SLH-DSA),
[`trailofbits/lms-go`](https://github.com/trailofbits/lms-go) (LMS),
[`open-quantum-safe/liboqs`](https://github.com/open-quantum-safe/liboqs) (differential oracle).

## Running it

Requires **Go 1.26+**. The default build and CI need no C toolchain and no network:

```sh
# Conformance: KATs + round-trips + forgery-resistance + determinism (fast, deterministic).
go test ./conformance/

# Replay every committed fuzz seed as a normal unit test (CI-friendly, no fuzzing engine).
go test ./fuzz/

# Fuzz one target to search for new crashers:
go test ./fuzz/ -run=x -fuzz=FuzzXMSSVerify   -fuzztime=60s
go test ./fuzz/ -run=x -fuzz=FuzzSLHDSAVerify -fuzztime=60s
go test ./fuzz/ -run=x -fuzz=FuzzLMSParseSig  -fuzztime=60s
```

The committed corpus is replayed deterministically in CI; extended fuzz
campaigns (10⁴–10⁵+ executions per target, longer locally) have produced **no
crashers** on the current library versions.

The cross-library differential (`differential/`) needs cgo and a locally built
liboqs, so it lives behind the `liboqs` build tag and is excluded from the
default build / CI:

```sh
# build liboqs once (lib only, self-contained):
#   cmake -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_BUILD_TYPE=Release .. && make -j
CGO_CFLAGS="-I<liboqs>/build/include" \
CGO_LDFLAGS="<liboqs>/build/lib/liboqs.a" \
go test -tags liboqs ./differential/
```

## The contract under test

A verifier MUST treat the public key, signature and message as **fully
attacker-controlled bytes** — returning a value or a typed error for *any*
input and **never panicking**. An index-out-of-range or slice-bounds panic on a
malformed signature is a denial of service: the exact class the author
previously fixed upstream in [`go-xmssmt` #9](https://github.com/bwesterb/go-xmssmt/pull/9)
(merged) and [`lms-go` #18](https://github.com/trailofbits/lms-go/pull/18).

## Test vectors

- `conformance/vectors/slhdsa_acvp_verify.json` — a subset of the official
  **NIST ACVP FIPS 205** SLH-DSA `sigVer` vectors (U.S. Government public-domain
  test data), carrying each vector's official expected pass/fail result.
- `conformance/vectors/lms_kat.json` — an **LMS** (`LMS_SHA256_M32_H5` /
  `LMOTS_SHA256_N32_W8`) known-answer vector using the RFC 8554 test message,
  extracted from the `lms-go` test sources and re-verified, plus a tampered
  negative.

## Related upstream work by the author

This suite grew out of hands-on fixes in these exact codebases:

- [`go-xmssmt` #9](https://github.com/bwesterb/go-xmssmt/pull/9) — XMSS
  parse-path denial-of-service fix (**merged**).
- [`lms-go` #18](https://github.com/trailofbits/lms-go/pull/18) — LMS parse-path
  out-of-bounds fix, found after that project's own prior audit.
- A signature-verification **fuzz harness contributed to liboqs**.
- A from-scratch **XMSS-SHA2_10_256 reference** that byte-matches `go-xmssmt`
  across all layers (11/11 known-answer tests).

## Contributing & disclosure

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for how to add a library, scheme or
vector, and [`SECURITY.md`](SECURITY.md) for the responsible-disclosure policy
this project follows for any bug it finds in an upstream library.

## Provenance

Built as the working first milestone of an NLnet-scoped effort to provide the
testing and assurance layer that stateful-HBS deployments rely on. Roadmap and
milestones: [`ROADMAP.md`](ROADMAP.md).

## License

[Apache-2.0](LICENSE). Permissively licensed on purpose: the goal is adoption
*into* upstream CI, not a fork.
