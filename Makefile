GOCMD  = go
GOTEST = $(GOCMD) test

# renovate: datasource=github-tags depName=golangci/golangci-lint
GOLANGCI_VERSION ?= v2.15.0

ROOT      := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
TOOLS_BIN := $(shell mkdir -p $(ROOT)build/tools && realpath $(ROOT)build/tools)
GOLANGCI   = $(TOOLS_BIN)/golangci-lint-$(GOLANGCI_VERSION)
$(GOLANGCI):
	rm -f $(TOOLS_BIN)/golangci-lint*
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/$(GOLANGCI_VERSION)/install.sh | sh -s -- -b $(TOOLS_BIN) $(GOLANGCI_VERSION)
	mv $(TOOLS_BIN)/golangci-lint $(TOOLS_BIN)/golangci-lint-$(GOLANGCI_VERSION)

MODULES := $(shell find $(ROOT) -mindepth 2 -name "go.mod" -exec dirname {} \; | sort)

# simd_asmtest builds the tests that call assembly kernels through harnesses
# which dirty every register first.
GO_TAGS ?= simd_asmtest

.PHONY: test bench bench-compare fuzz validate validate-lint validate-dirty

test:
	@for dir in $(MODULES); do \
		(cd $$dir && $(GOTEST) -race -tags $(GO_TAGS) ./...) || exit 1; \
	done

# The packages benchmarked by bench and bench-compare, as
# module:package:benchmark-filter. The filters keep bench-compare to the
# implementations a change can affect, plus the one it is measured against.
BENCH_TIME ?= 1s
BENCH_COUNT ?= 8
BENCH_PKGS = \
	'simd:./adler32:^BenchmarkChecksum$$/^(simd|stdlib)/' \
	'plugin/zlib:.:^Benchmark(Decompress|Compress)$$/^(klauspost|simd)/' \
	'compress:./inflate:^Benchmark(Pack|Size)$$//^(klauspost|inflate)$$'
BENCHSTAT_VERSION = v0.0.0-20260709024250-82a0b07e230d

bench:
	@set -e; for entry in $(BENCH_PKGS); do \
		mod="$${entry%%:*}"; rest="$${entry#*:}"; pkg="$${rest%%:*}"; \
		(cd $(ROOT)$$mod && $(GOTEST) -run '^$$' -bench . -benchmem -benchtime $(BENCH_TIME) "$$pkg"); \
	done

# bench-compare compares the benchmarks of the working tree against BASE on
# the same machine. The two builds run in turns, so that any drift over the
# run affects both of them alike. BASE is extracted into a new temporary
# directory, which also holds the results. Packages missing from BASE are
# benchmarked on their own.
BASE ?= origin/main
export BASE

bench-compare:
	@set -e; base="$$(git rev-parse --verify --end-of-options "$$BASE^{commit}")"; \
	out="$$(mktemp -d)"; echo "comparing against $$base, results in $$out"; \
	mkdir "$$out/base"; \
	git archive "$$base" | tar -x -C "$$out/base"; \
	for entry in $(BENCH_PKGS); do \
		mod="$${entry%%:*}"; rest="$${entry#*:}"; pkg="$${rest%%:*}"; filter="$${rest#*:}"; \
		name="$$(echo "$$mod/$$pkg" | tr '/.' '__')"; \
		versions=head; \
		if (cd "$$out/base/$$mod" 2>/dev/null && $(GOTEST) -c -o "$$out/$$name-base.test" "$$pkg" >/dev/null 2>&1); then \
			versions="base head"; \
		else \
			echo "$$mod/$$pkg does not build at $$base, benchmarking the working tree only"; \
		fi; \
		(cd $(ROOT)$$mod && $(GOTEST) -c -o "$$out/$$name-head.test" "$$pkg"); \
		for i in $$(seq $(BENCH_COUNT)); do \
			for v in $$versions; do \
				if [ "$$v" = base ]; then dir="$$out/base/$$mod/$$pkg"; else dir="$(ROOT)$$mod/$$pkg"; fi; \
				(cd "$$dir" && "$$out/$$name-$$v.test" -test.run '^$$' -test.count 1 -test.benchtime $(BENCH_TIME) \
					-test.bench "$$filter" >> "$$out/$$name-$$v.txt"); \
			done; \
		done; \
		files="head=$$out/$$name-head.txt"; \
		if [ "$$versions" != head ]; then files="base=$$out/$$name-base.txt $$files"; fi; \
		$(GOCMD) run golang.org/x/perf/cmd/benchstat@$(BENCHSTAT_VERSION) \
			-filter '.unit:(sec/op OR B/s)' $$files; \
	done

# go test only fuzzes a single target per invocation, so each one is run in
# turn for FUZZ_TIME. The listings are assigned before use because set -e
# ignores failures in a command substitution that feeds a for loop.
FUZZ_TIME ?= 1m
FUZZ_FLAGS ?=

fuzz:
	@set -e; for dir in $(MODULES); do \
		cd "$$dir"; \
		pkgs="$$($(GOCMD) list -tags $(GO_TAGS) ./...)"; \
		for pkg in $$pkgs; do \
			listed="$$($(GOTEST) -tags $(GO_TAGS) -list '^Fuzz' "$$pkg")"; \
			for target in $$(echo "$$listed" | grep '^Fuzz' || true); do \
				echo "fuzzing $$target in $$pkg for $(FUZZ_TIME)"; \
				$(GOTEST) $(FUZZ_FLAGS) -tags $(GO_TAGS) -run '^$$' -fuzz "^$$target"'$$' \
					-fuzztime=$(FUZZ_TIME) "$$pkg"; \
			done; \
		done; \
	done

validate: validate-lint validate-dirty

validate-lint: $(GOLANGCI)
	@for dir in $(MODULES); do \
		(cd $$dir && $(GOLANGCI) run --build-tags $(GO_TAGS)) || exit 1; \
	done

validate-dirty:
ifneq ($(shell git status --porcelain --untracked-files=no),)
	@echo worktree is dirty
	@git --no-pager status
	@git --no-pager diff
	@exit 1
endif
