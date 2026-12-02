// Package gogitbench benchmarks go-git code paths that use zlib, with the
// zlib provider selected by the -zlib flag. go-git resolves its zlib
// provider once per process, so each provider needs a separate run:
//
//	go test -run=^$ -bench=. -count=6 -zlib=stdlib    > stdlib.txt
//	go test -run=^$ -bench=. -count=6 -zlib=klauspost > klauspost.txt
//	go test -run=^$ -bench=. -count=6 -zlib=simd      > simd.txt
//	benchstat stdlib.txt klauspost.txt simd.txt
package gogitbench
