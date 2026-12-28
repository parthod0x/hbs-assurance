package conformance

// HBS-Assurance — known-answer tests against official NIST ACVP (FIPS 205)
// SLH-DSA sigVer vectors (milestone M1). Each vector carries an official
// expected pass/fail result; the library's Verify must agree exactly — a
// disagreement is either a false accept (forgery) or a false reject
// (interoperability break). Vectors are vendored in vectors/.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

var acvpIDs = map[string]slhdsa.ID{
	"SLH-DSA-SHA2-128s":  slhdsa.SHA2_128s,
	"SLH-DSA-SHAKE-128s": slhdsa.SHAKE_128s,
	"SLH-DSA-SHA2-128f":  slhdsa.SHA2_128f,
	"SLH-DSA-SHAKE-128f": slhdsa.SHAKE_128f,
}

type acvpVector struct {
	ParameterSet string `json:"parameterSet"`
	PreHash      string `json:"preHash"`
	Pk           string `json:"pk"`
	Message      string `json:"message"`
	Context      string `json:"context"`
	Signature    string `json:"signature"`
	Expected     bool   `json:"expectedResult"`
	TcID         int    `json:"acvpTcId"`
}

type acvpCorpus struct {
	Source  string       `json:"source"`
	Vectors []acvpVector `json:"vectors"`
}

func TestSLHDSA_ACVP_KAT(t *testing.T) {
	b, err := os.ReadFile("vectors/slhdsa_acvp_verify.json")
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	var c acvpCorpus
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(c.Vectors) == 0 {
		t.Fatal("no vectors loaded")
	}

	for _, v := range c.Vectors {
		id, ok := acvpIDs[v.ParameterSet]
		if !ok {
			t.Fatalf("tc %d: unsupported parameter set %q", v.TcID, v.ParameterSet)
		}
		spk, err := id.Scheme().UnmarshalBinaryPublicKey(mustHex(t, v.Pk))
		if err != nil {
			t.Fatalf("tc %d: public key unmarshal: %v", v.TcID, err)
		}
		var pub *slhdsa.PublicKey
		switch k := spk.(type) {
		case *slhdsa.PublicKey:
			pub = k
		case slhdsa.PublicKey:
			pub = &k
		default:
			t.Fatalf("tc %d: unexpected public key type %T", v.TcID, spk)
		}

		got := slhdsa.Verify(pub, slhdsa.NewMessage(mustHex(t, v.Message)), mustHex(t, v.Signature), mustHex(t, v.Context))
		if got != v.Expected {
			t.Errorf("tc %d (%s): Verify=%v but official ACVP expected=%v", v.TcID, v.ParameterSet, got, v.Expected)
		}
	}
	t.Logf("checked %d official NIST ACVP SLH-DSA vectors", len(c.Vectors))
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}
