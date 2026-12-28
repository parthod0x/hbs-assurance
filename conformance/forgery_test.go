package conformance

// HBS-Assurance — forgery-resistance / malleability tests (milestone M2/M4).
// A valid signature is mutated one bit at a time across a sample of byte
// positions; NONE of the mutations may verify. A mutation that still verifies
// is an accepted forgery (a signature-malleability or verify-correctness bug).

import (
	"crypto/rand"
	"path/filepath"
	"testing"

	xmssmt "github.com/bwesterb/go-xmssmt"
	"github.com/cloudflare/circl/sign/slhdsa"
	common "github.com/trailofbits/lms-go/lms/common"
	lms "github.com/trailofbits/lms-go/lms/lms"
)

// assertNoForgery flips bit 0x80 of a sample of byte positions in a valid
// signature and requires every mutant to be rejected. Positions are sampled
// (capped at ~48) so the test stays fast even for slow verifiers.
func assertNoForgery(t *testing.T, name string, sig []byte, verify func([]byte) bool) {
	t.Helper()
	if !verify(sig) {
		t.Fatalf("%s: baseline valid signature did not verify", name)
	}
	n := len(sig)
	if n == 0 {
		t.Fatalf("%s: empty signature", name)
	}
	step := 1
	if n > 48 {
		step = n / 48
	}
	for i := 0; i < n; i += step {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x80
		if verify(bad) {
			t.Fatalf("%s: bit mutation at byte %d produced an accepted forgery", name, i)
		}
	}
}

func TestXMSSNoForgery(t *testing.T) {
	dir := t.TempDir()
	sk, pk, err := xmssmt.GenerateKeyPair("XMSS-SHA2_10_256", filepath.Join(dir, "k"))
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	defer sk.Close()
	msg := []byte("forgery target")
	sig, _ := sk.Sign(msg)
	pkB, _ := pk.MarshalBinary()
	sgB, _ := sig.MarshalBinary()
	assertNoForgery(t, "XMSS-SHA2_10_256", sgB, func(s []byte) bool {
		ok, _ := xmssmt.Verify(pkB, s, msg)
		return ok
	})
}

func TestSLHDSANoForgery(t *testing.T) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	msg := []byte("forgery target")
	sig, _ := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(msg), nil)
	assertNoForgery(t, "SLH-DSA-SHA2-128s", sig, func(s []byte) bool {
		return slhdsa.Verify(&pub, slhdsa.NewMessage(msg), s, nil)
	})
}

func TestLMSNoForgery(t *testing.T) {
	priv, err := lms.NewPrivateKey(common.LMS_SHA256_M32_H5, common.LMOTS_SHA256_N32_W8)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pub := priv.Public()
	msg := []byte("forgery target")
	sig, _ := priv.Sign(msg, rand.Reader)
	sgB, _ := sig.ToBytes()
	assertNoForgery(t, "LMS-SHA256-M32-H5", sgB, func(s []byte) bool {
		parsed, perr := lms.LmsSignatureFromBytes(s)
		if perr != nil {
			return false
		}
		return pub.Verify(msg, parsed)
	})
}
