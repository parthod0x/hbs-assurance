//go:build liboqs

package differential

// cgo bridge to liboqs. cgo is not permitted directly in _test.go files, so the
// C interaction lives here and the test calls these Go wrappers.

/*
#include <oqs/oqs.h>
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"unsafe"
)

func u8(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(&b[0])) }

// liboqsKeypairSign generates a keypair and signs msg with liboqs, returning
// the public key, the signature, and the algorithm's declared pk/sig sizes.
func liboqsKeypairSign(alg string, msg []byte) (pk, sig []byte, pkLen, sigLen int, err error) {
	cname := C.CString(alg)
	defer C.free(unsafe.Pointer(cname))
	s := C.OQS_SIG_new(cname)
	if s == nil {
		return nil, nil, 0, 0, fmt.Errorf("OQS_SIG_new(%s) == nil (not enabled)", alg)
	}
	defer C.OQS_SIG_free(s)

	pkLen = int(s.length_public_key)
	sigLen = int(s.length_signature)
	pk = make([]byte, pkLen)
	sk := make([]byte, int(s.length_secret_key))
	if C.OQS_SIG_keypair(s, u8(pk), u8(sk)) != C.OQS_SUCCESS {
		return nil, nil, 0, 0, fmt.Errorf("OQS_SIG_keypair failed")
	}
	sig = make([]byte, sigLen)
	var n C.size_t
	if C.OQS_SIG_sign(s, u8(sig), &n, u8(msg), C.size_t(len(msg)), u8(sk)) != C.OQS_SUCCESS {
		return nil, nil, 0, 0, fmt.Errorf("OQS_SIG_sign failed")
	}
	return pk, sig[:int(n)], pkLen, sigLen, nil
}

// liboqsVerify verifies (msg, sig) under pk with liboqs.
func liboqsVerify(alg string, msg, sig, pk []byte) (bool, error) {
	cname := C.CString(alg)
	defer C.free(unsafe.Pointer(cname))
	s := C.OQS_SIG_new(cname)
	if s == nil {
		return false, fmt.Errorf("OQS_SIG_new(%s) == nil (not enabled)", alg)
	}
	defer C.OQS_SIG_free(s)
	return C.OQS_SIG_verify(s, u8(msg), C.size_t(len(msg)), u8(sig), C.size_t(len(sig)), u8(pk)) == C.OQS_SUCCESS, nil
}
