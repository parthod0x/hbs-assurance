package conformance

// HBS-Assurance — determinism checks (milestone M5 seed).
// XMSS signing is deterministic: the same derived key and message must yield
// byte-identical public key and signature every time, and that signature must
// verify. A non-deterministic result would silently fork a consensus/interop
// deployment that assumes reproducibility.

import (
	"bytes"
	"path/filepath"
	"testing"

	xmssmt "github.com/bwesterb/go-xmssmt"
)

func TestXMSSDeterminism(t *testing.T) {
	ctx := xmssmt.NewContextFromName("XMSS-SHA2_10_256")
	if ctx == nil {
		t.Fatal("unknown XMSS parameter name")
	}
	seedPub := bytes.Repeat([]byte{0x42}, 32)
	seedSk := bytes.Repeat([]byte{0x17}, 32)
	seedPrf := bytes.Repeat([]byte{0x29}, 32)
	msg := []byte("hbs-assurance determinism")

	derive := func() (pk, sig []byte) {
		sk, pub, err := ctx.Derive(filepath.Join(t.TempDir(), "k"), seedPub, seedSk, seedPrf)
		if err != nil {
			t.Fatalf("derive: %v", err)
		}
		defer sk.Close()
		s, serr := sk.Sign(msg)
		if serr != nil {
			t.Fatalf("sign: %v", serr)
		}
		pkB, _ := pub.MarshalBinary()
		sgB, _ := s.MarshalBinary()
		return pkB, sgB
	}

	pk1, sig1 := derive()
	pk2, sig2 := derive()

	if !bytes.Equal(pk1, pk2) {
		t.Fatal("XMSS public key is not deterministic for identical seeds")
	}
	if !bytes.Equal(sig1, sig2) {
		t.Fatal("XMSS signature is not deterministic for the same key and message")
	}
	if ok, verr := xmssmt.Verify(pk1, sig1, msg); !ok || verr != nil {
		t.Fatalf("deterministic signature must verify: ok=%v err=%v", ok, verr)
	}
}
