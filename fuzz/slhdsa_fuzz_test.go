package fuzz

// HBS-Assurance — SLH-DSA / SPHINCS+ (stateless HBS) parse/verify fuzzing.
// Same contract: Verify and the public-key parser must never panic on
// attacker-controlled bytes. SPHINCS+ signatures have a rich internal
// structure (randomizer R || FORS signature || hypertree signature), so the
// signature-parse path is the most interesting DoS surface.

import (
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const slhID = slhdsa.SHA2_128s // smallest param set

// FuzzSLHDSAVerify hammers the signature-parse/verify path with a fixed valid
// public key, so fuzzing effort goes into the signature structure.
func FuzzSLHDSAVerify(f *testing.F) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhID)
	if err != nil {
		f.Fatalf("keygen: %v", err)
	}
	msg := []byte("hbs-assurance slh seed message")
	sig, err := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(msg), nil)
	if err != nil {
		f.Fatalf("sign: %v", err)
	}

	f.Add(sig, msg)               // valid
	f.Add([]byte{}, msg)          // empty sig
	f.Add(sig[:len(sig)/2], msg)  // truncated sig
	f.Add(append(sig, 0xff), msg) // over-long sig

	f.Fuzz(func(t *testing.T, sig, msg []byte) {
		_ = slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, nil)
	})
}

// FuzzSLHDSAParsePub fuzzes the public-key deserializer directly.
func FuzzSLHDSAParsePub(f *testing.F) {
	pub, _, err := slhdsa.GenerateKey(rand.Reader, slhID)
	if err != nil {
		f.Fatalf("keygen: %v", err)
	}
	pkB, err := pub.MarshalBinary()
	if err != nil {
		f.Fatalf("pk marshal: %v", err)
	}
	f.Add(pkB)
	f.Add([]byte{})
	f.Add(pkB[:len(pkB)/2])

	sch := slhID.Scheme()
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = sch.UnmarshalBinaryPublicKey(b)
	})
}
