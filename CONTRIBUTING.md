# Contributing

Contributions are welcome — especially new libraries to exercise, new official
test vectors, and new differential pairs.

## Ground rules

- **Go 1.26+.** The default build (`conformance/`, `fuzz/`) must stay
  dependency-light, deterministic, and need **no C toolchain and no network**,
  so it runs anywhere CI runs.
- Anything needing cgo / a locally built library goes behind a **build tag**
  (see `differential/`, which is `//go:build liboqs`) so it never breaks the
  default build or CI.
- **Validate the oracle.** A new differential or forgery check must be shown to
  actually fail on a known-bad input, not just pass on good input. Add the
  negative case.
- Prefer **official vectors** (NIST ACVP, RFC known-answer tests) over
  self-generated ones; cite the source and the expected result in the vector
  file or the test.

## Adding a library

1. Add it as a `go.mod` dependency (or, for a C library, a build-tagged cgo
   bridge like `differential/liboqs_bridge.go`).
2. Wire it into the round-trip and forgery conformance tests for the schemes it
   implements.
3. If another library implements the same scheme, add a **differential** pair:
   each library must verify the other's signatures, and sizes must agree.
4. Add a parse/verify **fuzz** target if the library exposes a decoder for
   attacker-controlled bytes.

## Adding a test vector

- Put the data under `conformance/vectors/` as JSON, with each vector's
  **source** and official **expected pass/fail** recorded.
- Re-verify the vector against a reference before committing it, so a bad
  vector can't silently weaken the suite.

## Disclosure

If your contribution is motivated by a bug you found in an upstream library,
please read [`SECURITY.md`](SECURITY.md) first and follow coordinated
disclosure — report upstream privately before adding a public reproducer here.

## Commits

Sign your commits if you can, and keep the history clean and descriptive. By
contributing you agree your contribution is licensed under the project's
[Apache-2.0](LICENSE) license.
