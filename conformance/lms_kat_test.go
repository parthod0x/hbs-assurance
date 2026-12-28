package conformance

// HBS-Assurance — LMS known-answer test (milestone M1).
// Verifies lms-go against a vendored LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8
// vector (RFC 8554 test message): the valid signature must verify and the
// single-byte-tampered one must not. mustHex is shared with kat_test.go.

import (
	"encoding/json"
	"os"
	"testing"

	lms "github.com/trailofbits/lms-go/lms/lms"
)

type lmsCorpus struct {
	Source  string `json:"source"`
	Vectors []struct {
		Scheme       string `json:"scheme"`
		PublicKeyHex string `json:"publicKeyHex"`
		MessageHex   string `json:"messageHex"`
		SignatureHex string `json:"signatureHex"`
		Expected     bool   `json:"expectedResult"`
		Note         string `json:"note"`
	} `json:"vectors"`
}

func TestLMS_KAT(t *testing.T) {
	b, err := os.ReadFile("vectors/lms_kat.json")
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	var c lmsCorpus
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(c.Vectors) == 0 {
		t.Fatal("no vectors loaded")
	}
	for i, v := range c.Vectors {
		pub, err := lms.LmsPublicKeyFromBytes(mustHex(t, v.PublicKeyHex))
		if err != nil {
			t.Fatalf("vector %d (%s): public key parse: %v", i, v.Note, err)
		}
		got := false
		if sig, perr := lms.LmsSignatureFromBytes(mustHex(t, v.SignatureHex)); perr == nil {
			got = pub.Verify(mustHex(t, v.MessageHex), sig)
		}
		if got != v.Expected {
			t.Errorf("vector %d (%s): Verify=%v, expected=%v", i, v.Note, got, v.Expected)
		}
	}
	t.Logf("checked %d LMS vectors", len(c.Vectors))
}
