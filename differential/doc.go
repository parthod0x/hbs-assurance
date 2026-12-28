// Package differential holds cross-library differential tests: two independent
// implementations of the same scheme must agree on key/signature sizes and must
// each accept the other's signatures.
//
// The liboqs <-> CIRCL SLH-DSA differential needs cgo and a locally built
// liboqs, so it is guarded by the "liboqs" build tag and excluded from the
// default build and CI. Run it with:
//
//	CGO_CFLAGS="-I<liboqs>/build/include" \
//	CGO_LDFLAGS="<liboqs>/build/lib/liboqs.a" \
//	go test -tags liboqs ./differential/
//
// Build liboqs (lib only, self-contained) with:
//
//	cmake -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_BUILD_TYPE=Release ..
//	make -j
package differential
