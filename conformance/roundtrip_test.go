package conformance

// HBS-Assurance — conformance round-trips (milestone M1 seed).
// For each scheme and parameter set: keygen -> sign -> verify must accept the
// valid signature, and must reject (a) a single-byte-tampered signature and
// (b) a signature checked against the wrong message. These are the minimal
// correctness invariants every HBS verifier must satisfy.

import (
	"crypto/rand"
	"path/filepath"
	"testing"

	xmssmt "github.com/bwesterb/go-xmssmt"
	"github.com/cloudflare/circl/sign/slhdsa"
	common "github.com/trailofbits/lms-go/lms/common"
	lms "github.com/trailofbits/lms-go/lms/lms"
)

func TestXMSSRoundTrip(t *testing.T) {
	dir := t.TempDir()
	sk, pk, err := xmssmt.GenerateKeyPair("XMSS-SHA2_10_256", filepath.Join(dir, "k"))
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	defer sk.Close()

	msg := []byte("hbs-assurance conformance")
	sig, serr := sk.Sign(msg)
	if serr != nil {
		t.Fatalf("sign: %v", serr)
	}
	pkB, _ := pk.MarshalBinary()
	sgB, _ := sig.MarshalBinary()

	if ok, verr := xmssmt.Verify(pkB, sgB, msg); !ok || verr != nil {
		t.Fatalf("valid signature must verify: ok=%v err=%v", ok, verr)
	}
	bad := append([]byte(nil), sgB...)
	bad[len(bad)/2] ^= 0x01
	if ok, _ := xmssmt.Verify(pkB, bad, msg); ok {
		t.Fatal("tampered signature verified")
	}
	if ok, _ := xmssmt.Verify(pkB, sgB, append(msg, '!')); ok {
		t.Fatal("wrong message verified")
	}
}

func TestSLHDSARoundTrip(t *testing.T) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	msg := []byte("hbs-assurance conformance")
	sig, serr := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(msg), nil)
	if serr != nil {
		t.Fatalf("sign: %v", serr)
	}
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, nil) {
		t.Fatal("valid signature must verify")
	}
	bad := append([]byte(nil), sig...)
	bad[len(bad)/2] ^= 0x01
	if slhdsa.Verify(&pub, slhdsa.NewMessage(msg), bad, nil) {
		t.Fatal("tampered signature verified")
	}
	if slhdsa.Verify(&pub, slhdsa.NewMessage(append(msg, '!')), sig, nil) {
		t.Fatal("wrong message verified")
	}
}

func TestLMSRoundTrip(t *testing.T) {
	priv, err := lms.NewPrivateKey(common.LMS_SHA256_M32_H5, common.LMOTS_SHA256_N32_W8)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pub := priv.Public()
	msg := []byte("hbs-assurance conformance")
	sig, serr := priv.Sign(msg, rand.Reader)
	if serr != nil {
		t.Fatalf("sign: %v", serr)
	}
	if !pub.Verify(msg, sig) {
		t.Fatal("valid signature must verify")
	}
	sgB, berr := sig.ToBytes()
	if berr != nil {
		t.Fatalf("sig ToBytes: %v", berr)
	}
	bad := append([]byte(nil), sgB...)
	bad[len(bad)/2] ^= 0x01
	if badSig, perr := lms.LmsSignatureFromBytes(bad); perr == nil {
		if pub.Verify(msg, badSig) {
			t.Fatal("tampered signature verified")
		}
	}
	if pub.Verify(append(msg, '!'), sig) {
		t.Fatal("wrong message verified")
	}
}
