# Roadmap

HBS-Assurance is a multi-scheme, multi-library assurance suite for hash-based
signatures. The goal is not a one-off test dump but a **maintained, reusable
corpus that upstream libraries adopt into their own CI**.

This file maps the project milestones to their current, verifiable state. The
repository already contains a working slice of every milestone below; the
roadmap is how each is taken from "working prototype" to "complete, documented,
upstreamed."

## Status legend

- ✅ **working** — code is in the repo and runs green in CI today.
- ✅\* **working (build-tagged)** — works, but behind a build tag because it needs a C toolchain / liboqs.
- 🔜 **planned** — scoped, not yet implemented.

## Milestones

### M1 — Conformance corpus
Known-answer and structural vectors for every scheme and SP 800-208 parameter
set, each self-checked and versioned.

- ✅ SLH-DSA: 16 official **NIST ACVP FIPS 205** `sigVer` vectors across 4
  128-bit parameter sets (valid + invalid), checked against CIRCL —
  `conformance/kat_test.go`.
- ✅ LMS: **RFC 8554** known-answer vector (valid + tampered) —
  `conformance/lms_kat_test.go`.
- ✅ Round-trip accept/reject invariants for XMSS, SLH-DSA and LMS —
  `conformance/roundtrip_test.go`.
- 🔜 Full XMSS/XMSS^MT (RFC 8391) and HSS known-answer vectors across all
  SP 800-208 parameter sets. (go-xmssmt ships none and uses a non-RFC on-wire
  container, so this needs either external vectors or a documented container
  translation — see *Known walls* below.)

### M2 — Differential harness
Run keygen / sign / verify across libraries and flag any byte-level divergence.

- ✅ **liboqs ↔ CIRCL** SLH-DSA, **all 12 pure FIPS 205 parameter sets**
  (SHA2/SHAKE × 128/192/256 × s/f): each library verifies the other's
  signatures, and key/signature sizes agree — `differential/`
  (✅\* build-tagged, `-tags liboqs`).
- 🔜 liboqs ↔ go-xmssmt (XMSS), liboqs ↔ lms-go (LMS), and liboqs's own
  stateful HBS once enabled in the build.

### M3 — Verify/parse fuzz harnesses
Structure-aware fuzzers on attacker-controlled public keys and signatures; the
verifier must never panic.

- ✅ `FuzzXMSSVerify`, `FuzzSLHDSAVerify`, `FuzzSLHDSAParsePub`,
  `FuzzLMSParseSig`, `FuzzLMSParsePub`, `FuzzLMSOTSParseSig` — `fuzz/`.
- ✅ The committed seed corpus is replayed as deterministic unit tests in CI.
- 🔜 Richer structure-aware corpora that reach deep verifier arithmetic rather
  than stalling in early length/format rejection; a shared seed corpus
  contributed upstream.

### M4 — State-safety tests
The failure mode unique to stateful HBS.

- ✅ Single-bit signature-mutation forgery resistance —
  `conformance/forgery_test.go`.
- 🔜 Explicit one-time-key **index-reuse** and **crash-recovery** regressions,
  exercised without a live signing oracle, with the guard proven to fire.

### M5 — Determinism checks
Properties that interoperability and consensus silently assume.

- ✅ XMSS keygen+sign byte-identical for the same seeds and message, and
  verifies — `conformance/determinism_test.go`.
- 🔜 Verification and key-derivation proven **bit-identical across GCC/Clang,
  `-O0..-O3`, and `-march=native`** (needs the C differential build).

### M6 — CI integration, upstream PRs, documentation, final report
- ✅ GitHub Actions CI: vet + conformance + fuzz-seed replay on every push.
- 🔜 Upstream the corpus and fuzz harnesses into liboqs and CIRCL CI; publish
  documentation and a final report; responsibly disclose any bug found.

## Design principles

1. **Adoption over forking.** Every artifact is shaped to drop into an upstream
   library's existing CI. Apache-2.0, no copyleft friction.
2. **Validate the oracle.** A differential/forgery test is only as good as its
   own correctness. An earlier self-check caught a false "forgery" that was a
   bug in the *test harness*, not the library — so the oracle itself is checked.
3. **Attacker-controlled bytes.** Parsers and verifiers are tested as if every
   input byte is hostile, because in deployment it is.
4. **Official vectors first.** Prefer NIST ACVP / RFC known-answer data over
   self-generated vectors wherever it exists.

## Known walls (documented honestly)

- **RFC 8391 XMSS KAT vs go-xmssmt.** A from-scratch reference generates a
  correct RFC-8391 XMSS-SHA2_10_256 vector (pk=68 B, sig=2500 B), but
  go-xmssmt rejects reference-produced signatures because it serialises keys and
  signatures in a **non-RFC container** ("compressed parameters" magic). An RFC
  KAT against go-xmssmt therefore needs a container translation layer rather
  than raw RFC bytes; tracked for M1+ rather than faked.

## Sustainability

The suite is intended to outlive the grant. Because each piece is built to live
*inside* the upstream libraries' CI, the long-term maintenance burden is shared
with those projects rather than concentrated in a fork. The author continues to
contribute to these libraries independently and will keep the corpus current as
the libraries and the standards evolve.
