//go:build liboqs

package differential

// Cross-library SLH-DSA (FIPS 205) differential: liboqs (C) vs cloudflare/circl
// (Go). For every pure FIPS 205 parameter set (all 12: SHA2/SHAKE × 128/192/256
// × s/f), each library must ACCEPT a signature produced by the other, and the
// two must agree on public-key and signature sizes. A rejection is an
// interoperability break (divergent FIPS 205 interpretation or serialisation) —
// in a consensus setting, a chain fork.

import (
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

type pair struct {
	oqsName string
	label   string
	id      slhdsa.ID
}

var pairs = []pair{
	{"SLH_DSA_PURE_SHA2_128S", "SLH-DSA-SHA2-128s", slhdsa.SHA2_128s},
	{"SLH_DSA_PURE_SHA2_128F", "SLH-DSA-SHA2-128f", slhdsa.SHA2_128f},
	{"SLH_DSA_PURE_SHAKE_128S", "SLH-DSA-SHAKE-128s", slhdsa.SHAKE_128s},
	{"SLH_DSA_PURE_SHAKE_128F", "SLH-DSA-SHAKE-128f", slhdsa.SHAKE_128f},
	{"SLH_DSA_PURE_SHA2_192S", "SLH-DSA-SHA2-192s", slhdsa.SHA2_192s},
	{"SLH_DSA_PURE_SHA2_192F", "SLH-DSA-SHA2-192f", slhdsa.SHA2_192f},
	{"SLH_DSA_PURE_SHAKE_192S", "SLH-DSA-SHAKE-192s", slhdsa.SHAKE_192s},
	{"SLH_DSA_PURE_SHAKE_192F", "SLH-DSA-SHAKE-192f", slhdsa.SHAKE_192f},
	{"SLH_DSA_PURE_SHA2_256S", "SLH-DSA-SHA2-256s", slhdsa.SHA2_256s},
	{"SLH_DSA_PURE_SHA2_256F", "SLH-DSA-SHA2-256f", slhdsa.SHA2_256f},
	{"SLH_DSA_PURE_SHAKE_256S", "SLH-DSA-SHAKE-256s", slhdsa.SHAKE_256s},
	{"SLH_DSA_PURE_SHAKE_256F", "SLH-DSA-SHAKE-256f", slhdsa.SHAKE_256f},
}

func circlPublicKey(t *testing.T, id slhdsa.ID, pk []byte) *slhdsa.PublicKey {
	t.Helper()
	spk, err := id.Scheme().UnmarshalBinaryPublicKey(pk)
	if err != nil {
		t.Fatalf("CIRCL could not parse public key: %v", err)
	}
	switch k := spk.(type) {
	case *slhdsa.PublicKey:
		return k
	case slhdsa.PublicKey:
		return &k
	default:
		t.Fatalf("unexpected CIRCL public-key type %T", spk)
		return nil
	}
}

func TestSLHDSADifferential(t *testing.T) {
	msg := []byte("hbs-assurance cross-library differential")

	for _, p := range pairs {
		p := p
		t.Run(p.label, func(t *testing.T) {
			// liboqs produces (pk, sig); CIRCL must accept it.
			oqsPk, oqsSig, pkLen, sigLen, err := liboqsKeypairSign(p.oqsName, msg)
			if err != nil {
				t.Fatalf("liboqs keypair/sign: %v", err)
			}
			if !slhdsa.Verify(circlPublicKey(t, p.id, oqsPk), slhdsa.NewMessage(msg), oqsSig, nil) {
				t.Errorf("%s: CIRCL REJECTED a liboqs-produced signature (interop break)", p.label)
			}

			// CIRCL produces (pk, sig); liboqs must accept it.
			cPubKey, cPriv, err := slhdsa.GenerateKey(rand.Reader, p.id)
			if err != nil {
				t.Fatalf("CIRCL keygen: %v", err)
			}
			cSig, err := slhdsa.SignRandomized(&cPriv, rand.Reader, slhdsa.NewMessage(msg), nil)
			if err != nil {
				t.Fatalf("CIRCL sign: %v", err)
			}
			cPk, _ := cPubKey.MarshalBinary()

			if len(cPk) != pkLen {
				t.Errorf("%s: public-key size differs: CIRCL=%d liboqs=%d", p.label, len(cPk), pkLen)
			}
			if len(cSig) != len(oqsSig) || len(cSig) != sigLen {
				t.Errorf("%s: signature size differs: CIRCL=%d liboqs=%d (declared %d)", p.label, len(cSig), len(oqsSig), sigLen)
			}

			ok, err := liboqsVerify(p.oqsName, msg, cSig, cPk)
			if err != nil {
				t.Fatalf("liboqs verify: %v", err)
			}
			if !ok {
				t.Errorf("%s: liboqs REJECTED a CIRCL-produced signature (interop break)", p.label)
			}
		})
	}
}
