package fuzz

// HBS-Assurance — parse/verify fuzz harness (NLnet Restack milestone M3).
//
// Contract under test: a signature verifier must treat the public key, the
// signature and the message as fully attacker-controlled bytes. Verify must
// return a value or a typed error for ANY input, and must never panic
// (an index-out-of-range / slice-bounds panic on a malformed signature is a
// denial-of-service — the exact class fixed in go-xmssmt PR #9).

import (
	"os"
	"path/filepath"
	"testing"

	xmssmt "github.com/bwesterb/go-xmssmt"
)

// xmssSeed generates one valid (pk, sig, msg) triple to seed the corpus so the
// fuzzer reaches the deep verify arithmetic, not just early length rejection.
func xmssSeed(tb testing.TB) (pk, sig, msg []byte) {
	tb.Helper()
	dir, err := os.MkdirTemp("", "xmss-seed")
	if err != nil {
		tb.Fatal(err)
	}
	path := filepath.Join(dir, "key")
	// XMSS-SHA2_10_256: smallest standard XMSS tree (2^10), fast to generate.
	sk, pub, xerr := xmssmt.GenerateKeyPair("XMSS-SHA2_10_256", path)
	if xerr != nil {
		tb.Fatalf("keygen: %v", xerr)
	}
	defer sk.Close()
	m := []byte("hbs-assurance seed message")
	s, serr := sk.Sign(m)
	if serr != nil {
		tb.Fatalf("sign: %v", serr)
	}
	pkB, err := pub.MarshalBinary()
	if err != nil {
		tb.Fatalf("pk marshal: %v", err)
	}
	sgB, err := s.MarshalBinary()
	if err != nil {
		tb.Fatalf("sig marshal: %v", err)
	}
	return pkB, sgB, m
}

func FuzzXMSSVerify(f *testing.F) {
	pk, sig, msg := xmssSeed(f)
	f.Add(pk, sig, msg)                   // valid triple
	f.Add(pk, sig, []byte{})              // empty message
	f.Add(pk, []byte{}, msg)              // empty signature
	f.Add([]byte{}, []byte{}, []byte{})   // all empty
	f.Add(pk, sig[:len(sig)/2], msg)      // truncated signature
	f.Add(pk[:len(pk)/2], sig, msg)       // truncated public key

	f.Fuzz(func(t *testing.T, pk, sig, msg []byte) {
		// Must never panic. A valid-vs-invalid result is fine; a panic is a bug.
		_, _ = xmssmt.Verify(pk, sig, msg)
	})
}
