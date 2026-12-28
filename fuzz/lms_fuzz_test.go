package fuzz

// HBS-Assurance — LMS / HSS (stateful HBS, RFC 8554) parse fuzzing.
// The *FromBytes deserializers take fully attacker-controlled bytes and must
// return (value, error) for any input, never panic. This is the exact class of
// trailofbits/lms-go PR #18 (OOB slice in LmsSignatureFromBytes).

import (
	"crypto/rand"
	"testing"

	common "github.com/trailofbits/lms-go/lms/common"
	lms "github.com/trailofbits/lms-go/lms/lms"
	ots "github.com/trailofbits/lms-go/lms/ots"
)

// lmsValidSig returns a real LMS signature's bytes to seed the corpus, so the
// fuzzer reaches the deep typecode/length-driven parse paths (the #18 class)
// instead of stalling in early rejection. Returns nil on any setup failure.
func lmsValidSig() []byte {
	priv, err := lms.NewPrivateKey(common.LMS_SHA256_M32_H5, common.LMOTS_SHA256_N32_W8)
	if err != nil {
		return nil
	}
	sig, err := priv.Sign([]byte("hbs-assurance lms fuzz seed"), rand.Reader)
	if err != nil {
		return nil
	}
	b, err := sig.ToBytes()
	if err != nil {
		return nil
	}
	return b
}

func FuzzLMSParseSig(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 8))
	f.Add(make([]byte, 64))
	if s := lmsValidSig(); s != nil {
		f.Add(s) // keyed valid-signature seed: reaches the deep parse paths
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = lms.LmsSignatureFromBytes(b)
	})
}

func FuzzLMSParsePub(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 8))
	f.Add(make([]byte, 60))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = lms.LmsPublicKeyFromBytes(b)
	})
}

func FuzzLMSOTSParseSig(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 8))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ots.LmsOtsSignatureFromBytes(b)
	})
}
