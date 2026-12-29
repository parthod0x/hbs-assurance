# Security policy

HBS-Assurance is a testing project: its purpose is to find real
defects — denial-of-service parse bugs, forgery paths, interoperability
divergences — in hash-based-signature **libraries**, and to help those
libraries fix them.

## Bugs this project finds in other libraries

When a fuzz, differential or conformance test here uncovers a security-relevant
defect in an upstream library (for example a verifier panic on an
attacker-controlled signature, or a cross-library divergence that could fork a
chain), the project follows **coordinated disclosure**:

1. Report privately to the upstream maintainers first, through their stated
   channel (GitHub private vulnerability reporting / security advisory, or a
   security contact), with a minimal reproducer.
2. Give the maintainers reasonable time to fix and release before any public
   detail — and offer a fix (a pull request) rather than only a report.
3. Only reference the issue publicly once it is fixed or the maintainer has
   made it public.

A reproducing input that would be a working denial-of-service or forgery against
a released library is treated as sensitive and is **not committed to this
public repository** until the upstream fix has shipped.

This mirrors how the author's earlier upstream fixes were handled (e.g.
[`go-xmssmt` #9](https://github.com/bwesterb/go-xmssmt/pull/9),
[`lms-go` #18](https://github.com/trailofbits/lms-go/pull/18)).

## Bugs in this project itself

If you find a problem in the test code here — for example a test that passes
when it should fail, a mis-validated oracle, or a crash in the harness — please
open an issue, or for anything you consider sensitive, contact the maintainer
privately rather than filing a public issue first.

## Scope

This repository contains **test code and public-domain / re-derived test
vectors only**. It ships no production cryptography and is not itself a
signing or verification library.
