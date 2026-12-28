# HBS-Assurance

An open conformance, differential, determinism and fuzz test suite for
**hash-based signatures** — the stateful schemes **XMSS / XMSS^MT** (RFC 8391)
and **LMS / HSS** (RFC 8554, NIST SP 800-208), plus the stateless **SLH-DSA /
SPHINCS+** (FIPS 205).

Hash-based signatures are the conservative post-quantum choice for signatures
that must stay valid for decades — firmware and secure boot, software-update
chains, long-lived certificates, and bridge/consensus attestations. Their
security rests on a hash function alone. But the implementations are far less
tested than the lattice schemes, and they fail in characteristic, dangerous
ways:

- **Parse/verify denial of service** — out-of-bounds reads and panics on an
  attacker-controlled public key or signature.
- **One-time-key index reuse** — catastrophic for the stateful schemes
  (signature forgery).
- **Cross-implementation divergence** — byte-level disagreement breaks
  interoperability, and forks a chain in consensus settings.
- **Non-deterministic verification** — across compilers, optimisation levels
  and architectures.

No open, reusable suite covers these failure modes across libraries. This is
that suite.

## Status

| Milestone | Scope | State |
|-----------|-------|-------|
| **M3 — Verify/parse fuzz harnesses** | XMSS, SLH-DSA, LMS/LM-OTS parse+verify never panic on attacker bytes | **working** (`fuzz/`) |
| **M1 — Conformance round-trips** | keygen → sign → verify accept/reject invariants per scheme & parameter set | **working** (`conformance/roundtrip_test.go`) |
| **M1 — SLH-DSA KAT** | 16 official **NIST ACVP FIPS 205** SLH-DSA sigVer vectors (valid + invalid) checked against the library | **working** (`conformance/kat_test.go`, `conformance/vectors/`) |
| **M1 — LMS KAT** | **RFC 8554** LMS vector (valid + tampered) checked against the library | **working** (`conformance/lms_kat_test.go`, `conformance/vectors/`) |
| **M2 / M4 — Forgery resistance** | single-bit signature mutation must never verify (malleability / verify-correctness) | **working** (`conformance/forgery_test.go`) |
| **M5 — Determinism** | XMSS keygen+sign byte-identical for the same seeds & message, and verifies | **working** (`conformance/determinism_test.go`) |
| **M2 — Cross-library differential** | **liboqs ↔ CIRCL** SLH-DSA (4 param sets): each library accepts the other's signatures, and key/signature sizes agree | **working** (`differential/`, needs `-tags liboqs`) |
| M1+ — More official vectors | RFC 8391 (XMSS) known-answer tests (go-xmssmt ships none; needs external sourcing) | planned |
| M2+ — More differential pairs | liboqs ↔ go-xmssmt (XMSS), liboqs ↔ lms-go (LMS) | planned |
| M4+ — State-safety | one-time-key index-reuse & crash-recovery regressions | planned |
| M5+ — Cross-compiler determinism | verification bit-identical across GCC/Clang, -O0..-O3, -march=native (needs C) | planned |

Libraries currently exercised: [`bwesterb/go-xmssmt`](https://github.com/bwesterb/go-xmssmt)
(XMSS), [`cloudflare/circl`](https://github.com/cloudflare/circl) `sign/slhdsa`
(SLH-DSA), [`trailofbits/lms-go`](https://github.com/trailofbits/lms-go) (LMS).

## Running the fuzz harness

Requires Go 1.26+.

```sh
# Conformance round-trips + forgery-resistance (fast, deterministic).
go test ./conformance/

# Deterministic: run every fuzz seed as a normal test (CI-friendly, no fuzzing).
go test ./fuzz/

# Fuzz one target (finds new crashers):
go test ./fuzz/ -run=x -fuzz=FuzzXMSSVerify   -fuzztime=60s
go test ./fuzz/ -run=x -fuzz=FuzzSLHDSAVerify -fuzztime=60s
go test ./fuzz/ -run=x -fuzz=FuzzLMSParseSig  -fuzztime=60s
```

The cross-library differential (`differential/`) needs cgo and a locally built
liboqs, so it is behind the `liboqs` build tag and excluded from the default
build / CI:

```sh
# build liboqs once (lib only, self-contained):
#   cmake -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_BUILD_TYPE=Release .. && make -j
CGO_CFLAGS="-I<liboqs>/build/include" \
CGO_LDFLAGS="<liboqs>/build/lib/liboqs.a" \
go test -tags liboqs ./differential/
```

The contract under test: a verifier must treat the public key, signature and
message as fully attacker-controlled bytes, returning a value or a typed error
for **any** input and **never** panicking. An index-out-of-range or
slice-bounds panic on a malformed signature is a denial of service — the exact
class previously fixed upstream in `go-xmssmt` #9 and `lms-go` #18.

## Test vectors

`conformance/vectors/slhdsa_acvp_verify.json` is a subset of the official
**NIST ACVP FIPS 205** SLH-DSA `sigVer` vectors (U.S. Government public-domain
test data), carrying each vector's official expected pass/fail result.

`conformance/vectors/lms_kat.json` is an **LMS** (`LMS_SHA256_M32_H5` /
`LMOTS_SHA256_N32_W8`) known-answer vector using the RFC 8554 test message,
extracted from the `lms-go` test sources and re-verified, plus a tampered
negative.

## Provenance

Built as the first milestone of an NLnet NGI/Restack-scoped effort to provide
the testing and assurance layer that stateful-HBS deployments rely on. The
author's related upstream work: `go-xmssmt` #9 (XMSS parse-DoS fix, merged),
`lms-go` #18 (LMS parse-OOB fix), and a signature-verification fuzz harness in
liboqs.

## License

Apache-2.0. See `LICENSE`.
