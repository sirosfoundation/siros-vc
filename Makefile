# ==============================================================================
# Configuration Variables
# ==============================================================================

NAME                    := vc
VERSION                 ?= local
NEWTAG                  ?= $(VERSION)
CURRENT_BRANCH          := $(shell git rev-parse --abbrev-ref HEAD)
W3C_TEST_PORT           ?= 8888
W3C_TEST_SUITE_DIR      := /tmp/w3c-test-suite

# Build Configuration
LDFLAGS                 := -ldflags "-w -s --extldflags '-static'"
LDFLAGS_DYNAMIC         := -ldflags "-w -s"
CGO_ENABLED_STATIC      := CGO_ENABLED=0
CGO_ENABLED_DYNAMIC     := CGO_ENABLED=1
# Go 1.27.4 refuses LLVM bitcode in cgo link inputs; the staged Rust staticlibs carry it.
OBJCOPY                 ?= objcopy
strip_bitcode            = $(OBJCOPY) --remove-section=.llvmbc --remove-section=.llvmcmd $(1)
BUILD_OS                ?= linux
# Follow the host arch so `make build-*` on arm64 dev machines produces
# arm64 binaries whose staged cgo libs (built by bbs-native-lib et al.
# on the same host) actually link. Overriding BUILD_OS/BUILD_ARCH is only
# meaningful for the pure-Go builds (check_issuer_jwks, jwt_issuer);
# cgo builds refuse a host/target mismatch — see _check-native-host below.
BUILD_ARCH              ?= $(shell go env GOARCH 2>/dev/null || echo amd64)
BUILD_FLAGS             := -v

# Host OS/arch the local zk-cred-* / bbs-native-lib staging actually
# targets. Those recipes invoke the host cargo/cc toolchain with no
# cross target, so a request to build cgo binaries for a different
# GOOS/GOARCH would silently link host-format objects into the target's
# link line. _check-native-host rejects that combination at the earliest
# entry point (the -ensure prereqs); real cross builds go through
# docker-build-* which stages libraries inside the target-arch stage.
_HOST_OS                := $(shell go env GOHOSTOS 2>/dev/null)
_HOST_ARCH              := $(shell go env GOHOSTARCH 2>/dev/null)

# Services Configuration
SERVICES                := verifier registry apigw issuer
# The service names as an alternation, for excluding what the
# per-service targets already cover. Derived from SERVICES so the two
# cannot drift apart.
SERVICE_RE              := $(shell echo '$(SERVICES)' | tr ' ' '|')
MODULE                  := $(shell go list -m 2>/dev/null)

# Every package test-SERVICE and test-pkg leave out, as the complement
# of what they cover rather than a hand-kept list. Shared by test-rest
# and test-coverage.
# Discovery is two steps on purpose. A pipeline's exit status is its LAST
# command, so with `go list` at the head of this filter a package-loading
# failure - an unresolved import in a new tool, say - was reported by the
# trailing sed as success, leaving the package list empty. test-rest then
# said "nothing left uncovered" and exited 0, and test-coverage skipped the
# profile: the two targets that exist to stop CI claiming more than it
# measures would have gone quiet in exactly the case they are for.
GO_LIST_ALL              = go list ./...
UNCOVERED_FILTER         = sed 's|^$(MODULE)/||;s|^$(MODULE)$$||' \
	| grep -vE '^pkg/' \
	| grep -vE '^(cmd|internal)/($(SERVICE_RE))(/|$$)' \
	| grep -v '^$$' | sed 's|^|$(MODULE)/|'
# Recipes use: $(call uncovered_pkgs)
uncovered_pkgs = all=$$($(GO_LIST_ALL)) || { echo "package discovery failed: go list could not load every package (see its error above)" >&2; exit 1; }; \
	pkgs=$$(printf '%s\n' "$$all" | $(UNCOVERED_FILTER))
WORKER_SERVICES         := verifier registry apigw issuer

# Docker Configuration
DOCKER_REGISTRY         := ghcr.io/sirosfoundation/siros-vc
DOCKER_BUILD_FLAGS      := 
GO_BUILD_TAGS           ?=
# Pre-built builder image (dockerfiles/gobuild) that ships protoc, swag,
# gRPC codegen, cmake + build-essential, and rustup. The worker Dockerfile
# is self-contained and installs these itself when missing (so CI, which
# does not publish the builder image, builds from a plain golang base), but
# skips the installs when GOBUILD_IMAGE already provides them — that's
# the local-dev speedup this variable exists for.
GOBUILD_LOCAL_TAG       := $(DOCKER_REGISTRY)/gobuild:$(VERSION)
GOBUILD_IMAGE           ?= $(GOBUILD_LOCAL_TAG)
# Only auto-build gobuild when the caller is using the local default tag.
# When GOBUILD_IMAGE points at a registry image (CI), skip the prereq so
# each worker job doesn't try to rebuild the base.
ifeq ($(GOBUILD_IMAGE),$(GOBUILD_LOCAL_TAG))
GOBUILD_PREREQ          := docker-build-gobuild
else
GOBUILD_PREREQ          :=
endif

# `zknative` cgo build tag: verifier only (zk-cred-longfellow + zk-cred-vega).
# `bbsnative` cgo build tag: internal/bbs's zk-cred-bbs backend, set by every
# vc build and test. Without it internal/bbs is a stub, so third parties that
# import vc packages need no Rust library.
# netgo,osusergo ride along under CGO to bypass glibc NSS.
ZKNATIVE_TAG            := zknative
BBSNATIVE_TAG           := bbsnative
ZK_CRED_LONGFELLOW_REPO ?= https://github.com/sirosfoundation/zk-cred-longfellow.git
# Pinned; bump deliberately. This is main plus the nym_auth commits of
# that crate's `feat/nymauth-prove` branch, which is what carries
# include/zk_cred_longfellow_nymauth.h (internal/nymauth/verifier/zknative
# needs it, and the staging below requires it). Move this back to a
# main SHA once that branch lands upstream.
#
# This SHA and the vendored challenge vectors move TOGETHER. The
# vectors are the shared conformance set, and the zknative tests
# assert that this library refuses exactly what internal/nymauth/verifier
# refuses - so a library older than the vectors fails those tests, by
# design. e09fdcd is the commit that refuses invalid UTF-8 and
# non-canonical simple values, which is what the current vectors
# (sha256 697d016b) require; its copy of challenge-vectors.json is
# byte-identical to the vendored one.
ZK_CRED_LONGFELLOW_REF  ?= 495d704eb1f7167f3f66717c133d2e1ec5e2127d
ZK_CRED_LONGFELLOW_CHECKOUT := third_party/.zk-cred-longfellow-src
ZK_CRED_LONGFELLOW_STAGE    := third_party/zk-cred-longfellow

# Vega (zk-cred-vega): the second native ZK library. Linked into
# cmd/zkvegaverifyworker, which is subprocess-isolated and carries the
# mdoc ZK/PPID path, AND - since the nym_auth backend - into the
# verifier itself, in process, the way Longfellow's nym_auth verifier
# already is. Shares ZKNATIVE_TAG.
#
# Unpinned, unlike Longfellow above. The nym_auth test vectors are
# staged from this same ref, so the library and the fixture it is
# checked against move together; pin it if that stops being true.
ZK_CRED_VEGA_REPO ?= https://github.com/sirosfoundation/zk-cred-vega.git
ZK_CRED_VEGA_REF  ?= v0.0.7
ZK_CRED_VEGA_CHECKOUT := third_party/.zk-cred-vega-src
ZK_CRED_VEGA_STAGE    := third_party/zk-cred-vega

# The verifier links BOTH - Longfellow and Vega, each with an in-process
# nym_auth verifier - and also execs zkvegaverifyworker for the mdoc Vega
# path. Both libraries must be reachable at load time.
ZKNATIVE_LD_PATH := $(CURDIR)/$(ZK_CRED_LONGFELLOW_STAGE)/lib:$(CURDIR)/$(ZK_CRED_VEGA_STAGE)/lib

ZK_CRED_BBS_REPO     ?= https://github.com/sirosfoundation/zk-cred-bbs.git
# Pinned; bump deliberately.
ZK_CRED_BBS_REF      ?= v0.0.7
ZK_CRED_BBS_CHECKOUT := third_party/.zk-cred-bbs-src
ZK_CRED_BBS_STAGE    := third_party/zk-cred-bbs

# Worker build flags. netgo,osusergo route DNS and user lookups through
# pure-Go implementations so `--extldflags '-static'` can link without
# glibc NSS.
WORKER_BUILD_TAGS       := netgo,osusergo,$(BBSNATIVE_TAG)

# Literal comma, for extending tag lists inside $(if ...) where make's
# argument parser would otherwise eat the commas.
comma                   := ,

# ==============================================================================
# Phony Targets Declaration
# ==============================================================================

.PHONY: help pki pki-clean test test-coverage test-env test-js test-pkg \
	build build-% \
	docker-build docker-build-% docker-push docker-push-% docker-tag docker-tag-% docker-pull docker-archive \
	start stop restart clean_docker_images \
	proto proto-% swagger swagger-% swagger-fmt \
	bbs-native-lib bbs-native-lib-staged bbs-native-lib-ensure bbs-native-lib-normalize \
	zk-native-lib zk-native-lib-staged zk-native-lib-ensure \
	zk-native-lib-vega zk-native-lib-vega-staged zk-native-lib-vega-ensure \
	_check-native-host \
	check-protoc diagram install-tools mcp-status clean-apt-cache vscode vendor-js \
	test-pkcs11 test-pkcs11-coverage test-apigw-integration \
	test-wallet test-wallet-vci test-wallet-vp test-wallet-e2e test-wallet-stack \
	test-wallet-stack-vci test-wallet-stack-vp test-wallet-stack-e2e test-wallet-stack-security \
	test-cross-device test-cross-device-quick \
	test-didcomm test-didcomm-interop test-didcomm-all \
	test-workflows test-workflows-run \
	w3c-test create-w3c-test-suite run-w3c-test \
	oidc-conformance-setup oidc-conformance-stop oidc-conformance-clean \
	oidc-conformance-test oidc-conformance-test-vci oidc-conformance-test-vp oidc-conformance-test-oidc \
	oidc-conformance-status \
	check_current_branch \
	release-check-issuer-jwks \
	release-jwt-issuer build-jwt-issuer \
	release-tsl-checker build-tsl-checker \
	release-lol build-lol \
	fly-launch-dev fly-launch-demo \
	fly-deploy fly-deploy-dev fly-deploy-demo fly-deploy-dev-% fly-deploy-demo-% \
	fly-status-dev fly-status-demo fly-status-dev-% fly-status-demo-% \
	fly-logs-dev-% fly-logs-demo-% \
	fly-destroy-dev fly-destroy-demo

# ==============================================================================
# Help Target
# ==============================================================================

help: ## Show this help message
	$(info Usage: make [target] [VERSION=x.x.x])
	$(info )
	$(info Common Targets:)
	$(info   build                 - Build all services)
	$(info   build-SERVICE         - Build specific service (e.g., make build-apigw))
	$(info   test                  - Run all tests)
	$(info   docker-build          - Build all Docker images)
	$(info   docker-push           - Push all Docker images)
	$(info   start                 - Start services with docker-compose)
	$(info   stop                  - Stop services)
	$(info )
	$(info Services: $(SERVICES))
	$(info )
	$(info Native features (always compiled in; gated at runtime by config):)
	$(info   bbsnative  Issuer only  - blind BBS issuance via zk-cred-bbs      (activated by issuer.bbs config))
	$(info   pkcs11     All workers  - HSM-backed signing via pkg/pki          (activated by a PKCS#11 URL in config))
	$(info   zknative   Verifier     - native ZK/PPID via zk-cred-longfellow   (activated by zk_verifier config))
	$(info )
	$(info Native library staging (prereqs; run once before build/test):)
	$(info   make bbs-native-lib           - Fetch/build zk-cred-bbs's Go C-ABI lib          (needs Rust; required by issuer build))
	$(info   make zk-native-lib            - Fetch/build zk-cred-longfellow's Go C-ABI lib   (needs cmake; required by verifier build))
	$(info   make zk-native-lib-vega       - Fetch/build zk-cred-vega's Go C-ABI lib         (needs Rust; required by verifier build))
	$(info   make test-bbsnative           - Run internal/bbs's cgo tests                          (requires bbs-native-lib))
	$(info   make test-zknative            - Run the zknative tests (pkg/mdoc, internal/nymauth)   (requires zk-native-lib zk-native-lib-vega))
	$(info )
	$(info Local dev binaries (native ZK, produced outside the Docker image):)
	$(info   make test-nymv2               - Test the staged wallet-core bundle (see docs/verifier/NYM_AUTH_V2.md))
	$(info   make build-verifier-nymv2     - Build with wallet-core alone, NYMV2_BUNDLE=0 for external circuits)
	$(info   make build-verifier-zknative  - Build with Longfellow and Vega, add WITH_NYMV2=1 for wallet-core)
	$(info   make build-zkvegaverifyworker - Build the isolated Vega ZK-verify subprocess worker to ./bin)
	$(info )
	$(info OpenID Conformance Suite:)
	$(info   make oidc-conformance-setup      - Start conformance suite)
	$(info   make oidc-conformance-test-vci   - Test OpenID4VCI issuer)
	$(info   make oidc-conformance-test-vp    - Test OpenID4VP verifier)
	$(info   make oidc-conformance-test-oidc  - Test OIDC OP)
	$(info   make oidc-conformance-status     - Show results)
	$(info   make oidc-conformance-clean      - Cleanup)
	$(info )
	$(info Cross-Device Flow Tests:)
	$(info   make test-cross-device           - Full cross-device flow (VCI→browser→QR→wallet→SSE→token))
	$(info   make test-cross-device-quick     - QR rendering smoke test only)
	$(info )
	$(info Fly.io Deployment (profiles: dev = :local, demo = :demo):)
	$(info   make fly-launch-dev              - Create dev Fly apps + secrets)
	$(info   make fly-launch-demo             - Create demo Fly apps + secrets)
	$(info   make fly-deploy-dev              - Deploy all services to dev)
	$(info   make fly-deploy-demo             - Deploy all services to demo)
	$(info   make fly-deploy-dev-SERVICE      - Deploy one service to dev  (e.g. fly-deploy-dev-apigw))
	$(info   make fly-deploy-demo-SERVICE     - Deploy one service to demo (e.g. fly-deploy-demo-apigw))
	$(info   make fly-status-{dev,demo}       - Show status for one environment)
	$(info   make fly-logs-{dev,demo}-SERVICE - Show logs for one service in one environment)
	$(info   make fly-destroy-{dev,demo} FLY_CONFIRM=yes - Destroy all apps in one environment)
	$(info )
	$(info Environment Variables:)
	$(info   VERSION               - Docker image version (default: latest))
	$(info   NEWTAG                - Target tag for docker-tag operations (default: VERSION))
	$(info   W3C_TEST_PORT         - W3C test server port (default: 8888))
	$(info   OIDC_CONFORMANCE_URL  - Conformance suite URL (default: https://localhost:8443))
	@:

# ==============================================================================
# Helper Functions
# ==============================================================================

# Docker image tag: $(call docker-tag,service,version)
define docker-tag
$(DOCKER_REGISTRY)/$1:$2
endef

# ==============================================================================
# Native-Library Host/Target Guard
# ==============================================================================
# bbs-native-lib, zk-native-lib, and zk-native-lib-vega all invoke the
# host cargo/cc toolchain with no cross target. A local cgo build for a
# different GOOS/GOARCH would silently link host-format objects into the
# target's link line, so refuse the combination at the -ensure entry
# point. Cross builds go through docker-build-*, which stages the
# libraries inside the target-arch builder stage.

_check-native-host:
	@if [ -n "$(_HOST_OS)" ] && [ "$(BUILD_OS)" != "$(_HOST_OS)" ]; then \
		echo "Error: BUILD_OS=$(BUILD_OS) does not match host OS $(_HOST_OS)." >&2; \
		echo "Local native-library staging (bbs-native-lib, zk-native-lib, zk-native-lib-vega) builds artifacts for the host toolchain only." >&2; \
		echo "Use 'make docker-build-<service>' for cross-OS builds; it stages libraries inside the target-OS builder stage." >&2; \
		exit 1; \
	fi
	@if [ -n "$(_HOST_ARCH)" ] && [ "$(BUILD_ARCH)" != "$(_HOST_ARCH)" ]; then \
		echo "Error: BUILD_ARCH=$(BUILD_ARCH) does not match host arch $(_HOST_ARCH)." >&2; \
		echo "Local native-library staging (bbs-native-lib, zk-native-lib, zk-native-lib-vega) builds artifacts for the host toolchain only." >&2; \
		echo "Use 'make docker-build-<service>' for cross-arch builds; it stages libraries inside the target-arch builder stage." >&2; \
		exit 1; \
	fi

# ==============================================================================
# PKI Management
# ==============================================================================


pki: ## Set up PKI infrastructure
	$(info Setting up PKI)
	./developer_tools/scripts/create_pki.sh

pki-clean: ## Clean PKI material
	$(info Cleaning PKI material)
	rm -rf developer_tools/pki

# ==============================================================================
# Testing Targets
# ==============================================================================

test: $(addprefix test-,$(SERVICES)) test-pkg test-rest test-js ## Run every Go package (services, pkg/, and everything else) plus the JS unit tests

# Generate test-SERVICE targets dynamically. bbs-native-lib-staged
# is a prereq for every service because pkg/openid4vci links internal/bbs
# transitively, so every service's tests import cgo code — force
# CGO_ENABLED=1 so `CGO_ENABLED=0 make test` from the environment does
# not defeat the build.
define TEST_TEMPLATE
test-$(1): bbs-native-lib-staged ## Test $(1) service
	$$(info Testing $(1))
	LD_LIBRARY_PATH=$$(CURDIR)/$$(ZK_CRED_BBS_STAGE)/lib \
		$$(CGO_ENABLED_DYNAMIC) go test -v -tags $$(BBSNATIVE_TAG) ./cmd/$(1)/... ./internal/$(1)/...

endef

$(foreach service,$(SERVICES),$(eval $(call TEST_TEMPLATE,$(service))))

test-env: ## Set up test environment
	$(info Setting up test environment)
	sudo apt-get update && sudo apt-get install -y softhsm2 opensc nodejs npm

# Every package no other test target reaches. `make test` looped
# ./cmd/<svc>/... ./internal/<svc>/... over the four services and added
# ./pkg/..., which left 25 packages untested: both extra commands, the
# developer_tools scripts, the generated API packages, the didcomm
# interop suite, and the internal packages that are not a service -
# among them internal/webvendor, whose guards check every embedded page
# in every service, so 56615598 broke one and no check reported it.
#
# Taking the complement of what the other targets cover, rather than
# naming directories, means a package added tomorrow is tested the day
# it lands. Packages without tests still get compiled, so this catches
# build breakage in the commands and scripts too.
test-rest: bbs-native-lib-staged ## Test every package no other test target reaches
	$(info Testing everything else)
	@$(call uncovered_pkgs); \
	if [ -z "$$pkgs" ]; then echo "nothing left uncovered"; exit 0; fi; \
	echo "$$pkgs" | sed 's|^$(MODULE)/|  |'; \
	LD_LIBRARY_PATH=$(CURDIR)/$(ZK_CRED_BBS_STAGE)/lib \
		$(CGO_ENABLED_DYNAMIC) go test -tags $(BBSNATIVE_TAG) $$pkgs

test-pkg: bbs-native-lib-staged ## Test the shared packages under pkg/
	$(info Testing pkg)
	LD_LIBRARY_PATH=$(CURDIR)/$(ZK_CRED_BBS_STAGE)/lib \
		$(CGO_ENABLED_DYNAMIC) go test -tags $(BBSNATIVE_TAG) ./pkg/...

# Coverage profile for Sonar. sonar-project.properties names
# coverage.out, and until this target existed nothing wrote it, so
# Sonar read every line as uncovered and the quality gate failed every
# pull request that added a line of Go.
#
# This runs THE SAME GO PACKAGES AS `make test` - the per-service sets
# and ./pkg/... - because a profile covering a different set would
# report a coverage figure for code the suite does not actually run.
# The JS tests are not in it: Sonar reads a Go profile here.
#
# -covermode=atomic is set so every profile merges under one mode
# line; the default varies with -race.
COVERAGE_PROFILE    := coverage.out
JS_COVERAGE_PROFILE := js-coverage.info
COVERAGE_DIR        := .coverage

test-coverage: bbs-native-lib-staged ## Run `make test`'s Go suites with coverage, merged into coverage.out
	$(info Testing with coverage)
	@rm -rf $(COVERAGE_DIR) && mkdir -p $(COVERAGE_DIR)
	@set -e; for svc in $(SERVICES); do \
		echo "Covering $$svc"; \
		LD_LIBRARY_PATH=$(CURDIR)/$(ZK_CRED_BBS_STAGE)/lib \
		$(CGO_ENABLED_DYNAMIC) go test -tags $(BBSNATIVE_TAG) \
			-covermode=atomic -coverprofile=$(COVERAGE_DIR)/$$svc.out \
			./cmd/$$svc/... ./internal/$$svc/...; \
	done
	@echo "Covering everything else"
	@$(call uncovered_pkgs); \
	if [ -n "$$pkgs" ]; then \
		LD_LIBRARY_PATH=$(CURDIR)/$(ZK_CRED_BBS_STAGE)/lib \
		$(CGO_ENABLED_DYNAMIC) go test -tags $(BBSNATIVE_TAG) \
			-covermode=atomic -coverprofile=$(COVERAGE_DIR)/rest.out $$pkgs; \
	fi
	@echo "Covering pkg"
	@LD_LIBRARY_PATH=$(CURDIR)/$(ZK_CRED_BBS_STAGE)/lib \
		$(CGO_ENABLED_DYNAMIC) go test -tags $(BBSNATIVE_TAG) \
			-covermode=atomic -coverprofile=$(COVERAGE_DIR)/pkg.out ./pkg/...
	@# Merge: one mode line, then every profile's body.
	@{ echo "mode: atomic"; cat $(COVERAGE_DIR)/*.out | grep -v '^mode:' || true; } > $(COVERAGE_PROFILE)
	@echo "Wrote $(COVERAGE_PROFILE) ($$(grep -c . $(COVERAGE_PROFILE)) lines)"

test-js: test-js-deps ## Run JS unit tests for staticembed helpers
	$(info Running JS unit tests)
	@node --test $(APIGW_STATIC)/tests/*.test.js $(VERIFIER_STATIC)/tests/*.test.js

# The JS half of what Sonar reads. Without it every .js line counted as
# uncovered, so a change with more JS than Go in it failed the quality
# gate however well tested it was - sonar-project.properties named a Go
# profile and nothing else.
#
# Two reporters: spec to the terminal so the target still reads like a
# test run, lcov to the file Sonar is pointed at.
test-js-coverage: test-js-deps ## Run the JS unit tests and write $(JS_COVERAGE_PROFILE)
	$(info Running JS unit tests with coverage)
	@node --test --experimental-test-coverage \
		--test-reporter=spec --test-reporter-destination=stdout \
		--test-reporter=lcov --test-reporter-destination=$(JS_COVERAGE_PROFILE) \
		$(APIGW_STATIC)/tests/*.test.js $(VERIFIER_STATIC)/tests/*.test.js

# node_modules is gitignored, so a clean checkout has none - and a test
# that imports a dependency (req-schema.test.js needs valibot, the
# library whose behaviour it pins) then fails for a reason that has
# nothing to do with the code. Installed only when missing, so the common
# case costs nothing and an offline run of an already-installed tree still
# works.
test-js-deps: ## Install the staticembed JS dev dependencies when missing
	@for dir in $(APIGW_STATIC) $(VERIFIER_STATIC); do \
		test -f "$$dir/package.json" || continue; \
		test -d "$$dir/node_modules" && continue; \
		echo "Installing JS dev dependencies in $$dir"; \
		(cd "$$dir" && npm install --silent --no-audit --no-fund) || exit 1; \
	done

# Test targets with build tags
# The SoftHSM integration tests in pkg/pki and pkg/jose shell out to
# softhsm2-util/pkcs11-tool; keep them behind the `pkcs11` build tag so
# `test-pkg` on a clean checkout does not require `test-env`.
test-pkcs11: ## Test pkg/pki and pkg/jose (cgo, PKCS#11 code paths)
	$(info Testing pkg/pki and pkg/jose)
	CGO_ENABLED=1 go test -v -tags pkcs11 ./pkg/pki/... ./pkg/jose/...

# The same tests, with a profile merged into coverage.out.
#
# CI already runs the PKCS#11 tests, so the code they exercise is tested -
# but their run carries its own build tag and so is a SEPARATE go test
# invocation, whose coverage went nowhere. Sonar then read every line only
# these tests reach as untested: pkg/pki measured 28.1% when the tests CI
# actually runs put it at 66.7%, and PKCS11ECDH.ECDH read as 0% when it is
# 61.9%. That is worse than a missing test, because it pushes whoever sees
# the gate fail towards writing a second, weaker test for code that is
# already covered.
#
# Merging profiles that overlap is fine here: ./pkg/pki/... appears in both
# this profile and test-coverage's, and `go tool cover` sums the duplicated
# blocks rather than rejecting them - verified against both.
#
# Kept separate from test-coverage so that target still runs on a clean
# checkout without test-env, which is why the tag exists at all.
test-pkcs11-coverage: ## Run the PKCS#11 tests with coverage, merged into coverage.out
	$(info Testing pkg/pki and pkg/jose with coverage)
	@mkdir -p $(COVERAGE_DIR)
	CGO_ENABLED=1 go test -tags pkcs11 \
		-covermode=atomic -coverprofile=$(COVERAGE_DIR)/pkcs11.out \
		./pkg/pki/... ./pkg/jose/...
	@{ echo "mode: atomic"; cat $(COVERAGE_DIR)/*.out | grep -v '^mode:' || true; } > $(COVERAGE_PROFILE)
	@echo "Wrote $(COVERAGE_PROFILE) ($$(grep -c . $(COVERAGE_PROFILE)) lines)"

# These two packages run against mocks. internal/wallet/integration and
# internal/verifier/integration need a running stack (test-wallet-stack,
# test-cross-device).
test-apigw-integration: bbs-native-lib-staged ## Test internal/apigw/integration and internal/apigw/httpserver (integration tag, mocks only)
	$(info Testing internal/apigw/integration and internal/apigw/httpserver)
	LD_LIBRARY_PATH=$(CURDIR)/$(ZK_CRED_BBS_STAGE)/lib \
		$(CGO_ENABLED_DYNAMIC) go test -v -count=1 -tags integration,$(BBSNATIVE_TAG) ./internal/apigw/integration/... ./internal/apigw/httpserver/...

# ==============================================================================
# Native ZK/PPID Proof Verification (zk-cred-longfellow, cgo, opt-in)
# ==============================================================================
#
# pkg/mdoc/zknative wraps zk-cred-longfellow's plain C-ABI Go verifier
# binding (its `go-cabi` Makefile target + include/zk_cred_longfellow_go.h)
# via cgo. This is opt-in (Go build tag "zknative") for the same reason
# PKCS#11 support is opt-in above: the default vc-verifier build is
# CGO_ENABLED=0 and fully static, and must stay that way.
#
# This target clones (or updates) zk-cred-longfellow into a local,
# gitignored checkout, builds its `go-cabi` target (a plain `make` command
# in that crate, not a git operation - safe to re-run), and stages the
# resulting shared library + hand-written header where
# pkg/mdoc/zknative's cgo directives (`${SRCDIR}/../../../third_party/...`)
# expect to find them. Override ZK_CRED_LONGFELLOW_REPO/_REF to build a
# fork or pin a specific tag, branch, OR commit SHA: the checkout dir is
# initialized once (bare `git init` + `remote add`, no clone), then every
# run does `git fetch --depth 1 origin $(REF)` followed by `git checkout
# FETCH_HEAD`. `git fetch` (unlike `git clone --branch`) accepts a raw
# commit SHA as well as a branch/tag name, and GitHub allows shallow-
# fetching an arbitrary reachable SHA, so this single path works for all
# three ref types on both the first run and subsequent re-runs.
zk-native-lib: ## Fetch/build zk-cred-longfellow's Go C-ABI library for native ZK/PPID verification
	$(info Fetching/building zk-cred-longfellow's go-cabi target from $(ZK_CRED_LONGFELLOW_REPO)@$(ZK_CRED_LONGFELLOW_REF))
	@if [ ! -d "$(ZK_CRED_LONGFELLOW_CHECKOUT)/.git" ]; then \
		mkdir -p "$(ZK_CRED_LONGFELLOW_CHECKOUT)" && \
		git -C "$(ZK_CRED_LONGFELLOW_CHECKOUT)" init -q && \
		git -C "$(ZK_CRED_LONGFELLOW_CHECKOUT)" remote add origin "$(ZK_CRED_LONGFELLOW_REPO)"; \
	fi
	git -C "$(ZK_CRED_LONGFELLOW_CHECKOUT)" fetch --depth 1 origin "$(ZK_CRED_LONGFELLOW_REF)"
	git -C "$(ZK_CRED_LONGFELLOW_CHECKOUT)" checkout FETCH_HEAD
	$(MAKE) -C "$(ZK_CRED_LONGFELLOW_CHECKOUT)" go-cabi
	@mkdir -p "$(ZK_CRED_LONGFELLOW_STAGE)/include" "$(ZK_CRED_LONGFELLOW_STAGE)/lib" "$(ZK_CRED_LONGFELLOW_STAGE)/test-vectors/nymauth"
	@# Both headers, because this repo has two consumers of that crate's
	@# plain C ABI: pkg/mdoc/zknative (the mdoc ZK/PPID verifier,
	@# zk_cred_longfellow_go.h) and internal/nymauth/verifier/zknative (the
	@# nym_auth verifier, zk_cred_longfellow_nymauth.h). Name the missing
	@# one rather than letting `cp` report a path: a REF without the
	@# nym_auth header is the likely cause, and that is not something a
	@# "No such file or directory" tells the operator.
	@# `exit 1` here is NOT inside a subshell, and the cp carries its own
	@# `|| exit 1`, because neither failure stops a `for` loop on its own:
	@# make takes the recipe line's status from the LAST command, which is
	@# the loop's final iteration. Written with `|| ( ...; exit 1)` the
	@# subshell exits, the loop runs on, and a stage missing its first
	@# header reports success - which is the guard reporting that the
	@# guard passed.
	@for h in zk_cred_longfellow_go.h zk_cred_longfellow_nymauth.h; do \
		if [ ! -f "$(ZK_CRED_LONGFELLOW_CHECKOUT)/target/go-cabi/$$h" ]; then \
			echo "zk-cred-longfellow@$(ZK_CRED_LONGFELLOW_REF) staged no $$h." >&2; \
			echo "Both headers are required. Check that ZK_CRED_LONGFELLOW_REF points at a commit carrying include/$$h." >&2; \
			exit 1; \
		fi; \
		cp "$(ZK_CRED_LONGFELLOW_CHECKOUT)/target/go-cabi/$$h" "$(ZK_CRED_LONGFELLOW_STAGE)/include/" || exit 1; \
	done
	cp "$(ZK_CRED_LONGFELLOW_CHECKOUT)/target/go-cabi"/libzk_cred_longfellow.* "$(ZK_CRED_LONGFELLOW_STAGE)/lib/"
	$(call strip_bitcode,"$(ZK_CRED_LONGFELLOW_STAGE)/lib/libzk_cred_longfellow.a")
	@# The nym_auth vectors ship with the crate (the circuit artifact, a
	@# real proof and the request values that produced it), and
	@# internal/nymauth/verifier's zknative test verifies that proof rather
	@# than only comparing derivations. Staged here, the way
	@# bbs-native-lib stages emlun_reference.json, so the fixture
	@# arrives with the library it belongs to instead of being vendored
	@# into this repo and going stale against it.
	cp "$(ZK_CRED_LONGFELLOW_CHECKOUT)/test-vectors/nymauth"/* "$(ZK_CRED_LONGFELLOW_STAGE)/test-vectors/nymauth/"
	@echo "Staged zk-cred-longfellow's Go C-ABI lib + headers + nym_auth vectors in $(ZK_CRED_LONGFELLOW_STAGE)"
	@echo "Build/test with: CGO_ENABLED=1 LD_LIBRARY_PATH=$(ZKNATIVE_LD_PATH) go {build,test} -tags $(ZKNATIVE_TAG) ./..."

zk-native-lib-staged: ## Fail with a useful message if zk-cred-longfellow is not staged
	@# Longfellow's cgo binding links dynamically (see build-verifier-zknative
	@# and dockerfiles/verifier-zknative), so the artifact consumers actually
	@# need is the shared object - checking for the archive would reject a
	@# valid `.so`-only stage. Guard is shared between build-verifier-zknative
	@# and test-zknative; the message names both so the operator re-runs the
	@# right one.
	@test -f "$(ZK_CRED_LONGFELLOW_STAGE)/lib/libzk_cred_longfellow.so" \
		-a -f "$(ZK_CRED_LONGFELLOW_STAGE)/include/zk_cred_longfellow_go.h" \
		-a -f "$(ZK_CRED_LONGFELLOW_STAGE)/include/zk_cred_longfellow_nymauth.h" \
		-a -f "$(ZK_CRED_LONGFELLOW_STAGE)/test-vectors/nymauth/mdoc-circuits.zst" || ( \
		echo "The 'zknative' build tag was requested but zk-cred-longfellow is not staged." >&2; \
		echo "$(ZK_CRED_LONGFELLOW_STAGE)/lib/libzk_cred_longfellow.so and both headers under $(ZK_CRED_LONGFELLOW_STAGE)/include (zk_cred_longfellow_go.h, zk_cred_longfellow_nymauth.h) are required." >&2; \
		echo "The nym_auth circuits under $(ZK_CRED_LONGFELLOW_STAGE)/test-vectors/nymauth are required too." >&2; \
		echo "A stage made before nym_auth has the library and the first header only: re-run 'make zk-native-lib' to refresh it." >&2; \
		echo "Run 'make zk-native-lib' first (needs network and a C++ toolchain), then re-run the requesting target ('make build-verifier-zknative' or 'make test-zknative')." >&2; \
		exit 1)

zk-native-lib-ensure: _check-native-host ## Stage zk-cred-longfellow only when it's missing (for local build-*)
	@test -f "$(ZK_CRED_LONGFELLOW_STAGE)/lib/libzk_cred_longfellow.so" \
		-a -f "$(ZK_CRED_LONGFELLOW_STAGE)/include/zk_cred_longfellow_go.h" \
		-a -f "$(ZK_CRED_LONGFELLOW_STAGE)/include/zk_cred_longfellow_nymauth.h" \
		-a -f "$(ZK_CRED_LONGFELLOW_STAGE)/test-vectors/nymauth/mdoc-circuits.zst" || $(MAKE) --no-print-directory zk-native-lib

bbs-native-lib-staged: ## Fail with a useful message if zk-cred-bbs is not staged
	@# Header for cgo compile, archive for the static link (internal/bbs uses plain -lzk_cred_bbs).
	@test -f "$(ZK_CRED_BBS_STAGE)/lib/libzk_cred_bbs.a" -a -f "$(ZK_CRED_BBS_STAGE)/include/zk_cred_bbs_go.h" || ( \
		echo "zk-cred-bbs is not staged, but the issuer build requires it." >&2; \
		echo "Both $(ZK_CRED_BBS_STAGE)/lib/libzk_cred_bbs.a and $(ZK_CRED_BBS_STAGE)/include/zk_cred_bbs_go.h are required." >&2; \
		echo "Run 'make bbs-native-lib' first (needs network and a Rust toolchain)." >&2; \
		exit 1)
	@$(MAKE) --no-print-directory bbs-native-lib-normalize

bbs-native-lib-ensure: _check-native-host ## Stage zk-cred-bbs only when it's missing (for local build-*)
	@# Same presence test as -staged but fetches on miss instead of erroring
	@# so a fresh checkout can run `make build-*` without a separate step.
	@# CI keeps the strict -staged guard on test-* targets.
	@test -f "$(ZK_CRED_BBS_STAGE)/lib/libzk_cred_bbs.a" -a -f "$(ZK_CRED_BBS_STAGE)/include/zk_cred_bbs_go.h" || $(MAKE) --no-print-directory bbs-native-lib
	@$(MAKE) --no-print-directory bbs-native-lib-normalize

bbs-native-lib-normalize: ## Make an already-staged zk-cred-bbs static-only and free of LLVM sections
	@# Stages from older recipes hold a .so beside the .a (plain -l would pick it)
	@# and an archive with LLVM sections (Go 1.27.4 rejects it). Touch the stage only
	@# when needed so parallel test-* targets do not rewrite the archive.
	@lib="$(ZK_CRED_BBS_STAGE)/lib"; \
	if [ -f "$$lib/libzk_cred_bbs.a" ]; then \
		if ls "$$lib"/libzk_cred_bbs.so* >/dev/null 2>&1; then rm -f "$$lib"/libzk_cred_bbs.so*; fi; \
		if objdump -h "$$lib/libzk_cred_bbs.a" 2>/dev/null | grep -q -E '\.llvm(bc|cmd)'; then \
			objcopy --remove-section .llvmbc --remove-section .llvmcmd "$$lib/libzk_cred_bbs.a"; \
		fi; \
	fi

bbs-native-lib: ## Fetch/build zk-cred-bbs's Go C-ABI library for blind BBS issuance
	$(info Fetching/building zk-cred-bbs's go-cabi target from $(ZK_CRED_BBS_REPO)@$(ZK_CRED_BBS_REF))
	@if [ ! -d "$(ZK_CRED_BBS_CHECKOUT)/.git" ]; then \
		mkdir -p "$(ZK_CRED_BBS_CHECKOUT)" && \
		git -C "$(ZK_CRED_BBS_CHECKOUT)" init -q && \
		git -C "$(ZK_CRED_BBS_CHECKOUT)" remote add origin "$(ZK_CRED_BBS_REPO)"; \
	fi
	git -C "$(ZK_CRED_BBS_CHECKOUT)" fetch --depth 1 origin "$(ZK_CRED_BBS_REF)"
	git -C "$(ZK_CRED_BBS_CHECKOUT)" checkout FETCH_HEAD
	$(MAKE) -C "$(ZK_CRED_BBS_CHECKOUT)" go-cabi
	@mkdir -p "$(ZK_CRED_BBS_STAGE)/include" "$(ZK_CRED_BBS_STAGE)/lib" "$(ZK_CRED_BBS_STAGE)/test-vectors"
	cp "$(ZK_CRED_BBS_CHECKOUT)/target/go-cabi/zk_cred_bbs_go.h" "$(ZK_CRED_BBS_STAGE)/include/"
	@# Static archive only: Go 1.27.4 rejects `-l:libzk_cred_bbs.a`, so ship just the .a (plain -l then links statically).
	rm -f "$(ZK_CRED_BBS_STAGE)"/lib/libzk_cred_bbs.*
	cp "$(ZK_CRED_BBS_CHECKOUT)/target/go-cabi/libzk_cred_bbs.a" "$(ZK_CRED_BBS_STAGE)/lib/"
	$(call strip_bitcode,"$(ZK_CRED_BBS_STAGE)/lib/libzk_cred_bbs.a")
	@# The crate's own reference vectors, so internal/bbs's tests check against
	@# the same ground truth the Rust and TypeScript sides do rather than a
	@# second copy that can drift.
	cp "$(ZK_CRED_BBS_CHECKOUT)/test-vectors/emlun_reference.json" "$(ZK_CRED_BBS_STAGE)/test-vectors/"
	@echo "Staged zk-cred-bbs's Go C-ABI lib + header in $(ZK_CRED_BBS_STAGE)"

test-bbsnative: bbs-native-lib-staged ## Run internal/bbs's cgo tests (requires: make bbs-native-lib)
	$(info Testing internal/bbs (cgo))
	CGO_ENABLED=1 LD_LIBRARY_PATH=$(CURDIR)/$(ZK_CRED_BBS_STAGE)/lib \
		go test -v -tags $(BBSNATIVE_TAG) ./internal/bbs/...

# Same shape as zk-native-lib above, for zk-cred-vega instead - see that
# target's own doc comment for the fetch/build/stage mechanics (identical
# here, just a different crate/stage directory). Only needed for `make
# test-zknative` and `make build-zkvegaverifyworker`; NOT for
# build-verifier-zknative (see this file's Vega variable block above for
# why).
zk-native-lib-vega: ## Fetch/build zk-cred-vega's Go C-ABI library for native Vega ZK verification
	$(info Fetching/building zk-cred-vega's go-cabi target from $(ZK_CRED_VEGA_REPO)@$(ZK_CRED_VEGA_REF))
	@if [ ! -d "$(ZK_CRED_VEGA_CHECKOUT)/.git" ]; then \
		mkdir -p "$(ZK_CRED_VEGA_CHECKOUT)" && \
		git -C "$(ZK_CRED_VEGA_CHECKOUT)" init -q && \
		git -C "$(ZK_CRED_VEGA_CHECKOUT)" remote add origin "$(ZK_CRED_VEGA_REPO)"; \
	fi
	git -C "$(ZK_CRED_VEGA_CHECKOUT)" fetch --depth 1 origin "$(ZK_CRED_VEGA_REF)"
	git -C "$(ZK_CRED_VEGA_CHECKOUT)" checkout FETCH_HEAD
	$(MAKE) -C "$(ZK_CRED_VEGA_CHECKOUT)" go-cabi
	@mkdir -p "$(ZK_CRED_VEGA_STAGE)/include" "$(ZK_CRED_VEGA_STAGE)/lib" "$(ZK_CRED_VEGA_STAGE)/test-vectors/nymauth"
	@# BOTH headers. The crate's own go-cabi target stages the mdoc
	@# header and the nym_auth one into a single libzk_cred_vega, and
	@# copying only the first left internal/nymauth/verifier/zknative_vega
	@# with no header to compile against.
	cp "$(ZK_CRED_VEGA_CHECKOUT)/target/go-cabi/zk_cred_vega_go.h" "$(ZK_CRED_VEGA_STAGE)/include/"
	cp "$(ZK_CRED_VEGA_CHECKOUT)/target/go-cabi/zk_cred_vega_nymauth_go.h" "$(ZK_CRED_VEGA_STAGE)/include/"
	cp "$(ZK_CRED_VEGA_CHECKOUT)/target/go-cabi"/libzk_cred_vega.* "$(ZK_CRED_VEGA_STAGE)/lib/"
	$(call strip_bitcode,"$(ZK_CRED_VEGA_STAGE)/lib/libzk_cred_vega.a")
	@# The crate's own nym_auth vectors - the published mdoc circuit's
	@# shapes, a reference proof made against them, and the statement
	@# that produced it. Staged beside the library, the same way the
	@# Longfellow ones are, so the fixture and the library it belongs
	@# to cannot drift apart.
	cp "$(ZK_CRED_VEGA_CHECKOUT)/test-vectors/nymauth"/* "$(ZK_CRED_VEGA_STAGE)/test-vectors/nymauth/"
	@echo "Staged zk-cred-vega's Go C-ABI lib + headers + nym_auth vectors in $(ZK_CRED_VEGA_STAGE)"

zk-native-lib-vega-staged: ## Fail with a useful message if zk-cred-vega is not staged
	@# build-zkvegaverifyworker and dockerfiles/verifier-zknative both link
	@# libzk_cred_vega.so - check the shared library, not the archive.
	@# The nym_auth header and the nym_auth vectors are named here too,
	@# and not only the library: a stage made before nym_auth existed has
	@# the library and the mdoc header, so a guard that checks those two
	@# passes on it and the build fails afterwards on a missing
	@# zk_cred_vega_nymauth_go.h - or the tests fail on missing shapes -
	@# with nothing pointing at the stale stage. Every file a target here
	@# reads is a file this guard checks.
	@test -f "$(ZK_CRED_VEGA_STAGE)/lib/libzk_cred_vega.so" \
		-a -f "$(ZK_CRED_VEGA_STAGE)/include/zk_cred_vega_go.h" \
		-a -f "$(ZK_CRED_VEGA_STAGE)/include/zk_cred_vega_nymauth_go.h" \
		-a -f "$(ZK_CRED_VEGA_STAGE)/test-vectors/nymauth/shapes.zst" || ( \
		echo "zk-cred-vega is not staged, or was staged before nym_auth - needed for build-zkvegaverifyworker and test-zknative." >&2; \
		echo "All of $(ZK_CRED_VEGA_STAGE)/lib/libzk_cred_vega.so, $(ZK_CRED_VEGA_STAGE)/include/zk_cred_vega_go.h," >&2; \
		echo "$(ZK_CRED_VEGA_STAGE)/include/zk_cred_vega_nymauth_go.h and $(ZK_CRED_VEGA_STAGE)/test-vectors/nymauth/shapes.zst are required." >&2; \
		echo "Run 'make zk-native-lib-vega' first (needs network and a C++ toolchain)." >&2; \
		exit 1)

zk-native-lib-vega-ensure: _check-native-host ## Stage zk-cred-vega only when it's missing (for local build-*)
	@# Same files as zk-native-lib-vega-staged checks, and for the same
	@# reason: a stage from before nym_auth satisfies a two-file test and
	@# is then never restaged, so build-verifier-zknative fails on the
	@# header this ensure rule exists to have put there.
	@test -f "$(ZK_CRED_VEGA_STAGE)/lib/libzk_cred_vega.so" \
		-a -f "$(ZK_CRED_VEGA_STAGE)/include/zk_cred_vega_go.h" \
		-a -f "$(ZK_CRED_VEGA_STAGE)/include/zk_cred_vega_nymauth_go.h" \
		-a -f "$(ZK_CRED_VEGA_STAGE)/test-vectors/nymauth/shapes.zst" || $(MAKE) --no-print-directory zk-native-lib-vega

test-zknative: bbs-native-lib-staged zk-native-lib-staged zk-native-lib-vega-staged ## Run the zknative-tagged tests (requires: make bbs-native-lib zk-native-lib zk-native-lib-vega)
	$(info Testing with zknative build tag - requires 'make bbs-native-lib zk-native-lib zk-native-lib-vega' first)
	@# internal/verifier/... is here because the circuit_zk proof check
	@# lives in internal/verifier/apiv1/circuit_zk_native_cgo.go, behind
	@# the same tag. build-verifier-zknative compiled it and nothing ran
	@# it, which is how a predicate-only presentation came to verify
	@# without its proof being looked at - the stub refuses everything,
	@# so no default-build test can reach that code.
	CGO_ENABLED=1 LD_LIBRARY_PATH=$(ZKNATIVE_LD_PATH) \
		go test -tags $(ZKNATIVE_TAG),$(BBSNATIVE_TAG) -v ./pkg/mdoc/... ./internal/nymauth/... ./internal/verifier/... ./internal/configuration

# DIDComm v2.1 Test targets
test-didcomm: ## Test DIDComm v2.1 implementation
	$(info Testing DIDComm v2.1 implementation)
	go test -v ./internal/didcomm/...

test-didcomm-interop: ## Run DIDComm interoperability tests
	$(info Running DIDComm interoperability tests)
	go test -v ./test/didcomm_interop/...

test-didcomm-all: ## Run all DIDComm tests including interop
	$(info Running all DIDComm tests including interop)
	go test -v ./internal/didcomm/... ./test/didcomm_interop/...

# Wallet Test targets
test-wallet: test-wallet-vci test-wallet-vp test-wallet-e2e ## Run all wallet mock tests

test-wallet-vci: ## Run wallet VCI mock tests
	$(info Testing wallet VCI flows)
	go test -v -count=1 -run 'TestVCI' ./internal/wallet/integration/...

test-wallet-vp: ## Run wallet VP mock tests
	$(info Testing wallet VP flows)
	go test -v -count=1 -run 'TestVP' ./internal/wallet/integration/...

test-wallet-e2e: ## Run wallet end-to-end mock tests (VCI then VP)
	$(info Testing wallet end-to-end flows)
	go test -v -count=1 -run 'TestEndToEnd' ./internal/wallet/integration/...

test-wallet-stack: ## Run all wallet stack tests (requires: docker compose up)
	$(info Testing wallet against live stack — requires: docker compose up)
	go test -v -count=1 -timeout 180s ./internal/wallet/integration/...

test-wallet-stack-vci: ## Run wallet stack VCI tests (happy path + negative)
	$(info Testing wallet stack VCI flows)
	go test -v -count=1 -timeout 180s -run 'TestStack_VCI' ./internal/wallet/integration/...

test-wallet-stack-vp: ## Run wallet stack VP tests
	$(info Testing wallet stack VP flows)
	go test -v -count=1 -timeout 180s -run 'TestStack_VP' ./internal/wallet/integration/...

test-wallet-stack-e2e: ## Run wallet stack end-to-end test (VCI then VP)
	$(info Testing wallet stack E2E flow)
	go test -v -count=1 -timeout 180s -run 'TestStack_E2E' ./internal/wallet/integration/...

test-wallet-stack-security: ## Run wallet stack security/negative tests (DPoP, PKCE, replay)
	$(info Testing wallet stack security — DPoP, PKCE, replay)
	go test -v -count=1 -timeout 180s -run 'TestStack_VCI_(PAR_|Token_|Credential_)' ./internal/wallet/integration/...

# ==============================================================================
# Cross-Device Flow Tests (requires: docker compose up + chromium + bin/vc_wallet)
# ==============================================================================

test-cross-device: ## Run full cross-device flow test (VCI→browser→QR→wallet→SSE→token)
	$(info Testing cross-device flow — requires: docker compose up, chromium, bin/vc_wallet)
	@command -v chromium >/dev/null 2>&1 || command -v chromium-browser >/dev/null 2>&1 || command -v google-chrome >/dev/null 2>&1 || \
		{ echo "Error: chromium/google-chrome not found on PATH"; exit 1; }
	@test -x bin/vc_wallet || { echo "Error: bin/vc_wallet not found — run 'make build-wallet' first"; exit 1; }
	go test -v -count=1 -tags integration_cross_device -timeout 120s ./internal/verifier/integration/...

test-cross-device-quick: ## Run QR smoke test only (no wallet binary needed)
	$(info Testing cross-device QR rendering — requires: docker compose up, chromium)
	@command -v chromium >/dev/null 2>&1 || command -v chromium-browser >/dev/null 2>&1 || command -v google-chrome >/dev/null 2>&1 || \
		{ echo "Error: chromium/google-chrome not found on PATH"; exit 1; }
	go test -v -count=1 -tags integration_cross_device -timeout 60s -run 'TestCrossDevice_QRCodeRenders' ./internal/verifier/integration/...

# ==============================================================================
# Docker Compose Operations
# ==============================================================================

start: ## Start services with docker-compose
	$(info Starting services)
	docker compose -f docker-compose.yaml up -d --remove-orphans

stop: ## Stop services
	$(info Stopping VC)
	docker compose -f docker-compose.yaml rm -s -f

restart: stop start ## Restart services

# ==============================================================================
# Build Targets
# ==============================================================================

build: proto $(addprefix build-,$(SERVICES)) build-vc20-test-server ## Build all services

# Every worker links internal/bbs via pkg/openid4vci, so bbs staging is a
# universal prereq. The verifier's native ZK/PPID path lives entirely
# behind the dedicated build-verifier-zknative target below - the
# default build stays symmetric with the other workers.
# -ensure (not -staged) so a fresh checkout can `make build-*` without
# a separate staging step; CI keeps the strict -staged guard on test-*.
define BUILD_TEMPLATE
build-$(1): bbs-native-lib-ensure ## Build $(1) service
	$$(info Building $(1))
	$$(CGO_ENABLED_DYNAMIC) GOOS=$$(BUILD_OS) GOARCH=$$(BUILD_ARCH) go build \
		-tags "$$(WORKER_BUILD_TAGS)" \
		$$(BUILD_FLAGS) -o ./bin/$$(NAME)_$(1) \
		$$(LDFLAGS) ./cmd/$(1)/

endef

$(foreach service,$(SERVICES),$(eval $(call BUILD_TEMPLATE,$(service))))

# cmd/vc20-test-server transitively imports pkg/pki (miekg/pkcs11, cgo)
# but does not import internal/bbs, so it needs the host/target guard but
# not zk-cred-bbs staging.
build-vc20-test-server: _check-native-host ## Build VC 2.0 test server
	$(info Building vc20-test-server)
	$(CGO_ENABLED_DYNAMIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		-tags "$(WORKER_BUILD_TAGS)" \
		$(BUILD_FLAGS) -o ./bin/$(NAME)_vc20-test-server \
		$(LDFLAGS) ./cmd/vc20-test-server/

build-wallet: bbs-native-lib-ensure ## Build wallet test tool
	$(info Building wallet)
	$(CGO_ENABLED_DYNAMIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		-tags "$(WORKER_BUILD_TAGS)" \
		$(BUILD_FLAGS) -o ./bin/$(NAME)_wallet \
		$(LDFLAGS) ./cmd/wallet/

# The circuit_zk planner vectors are the shared conformance set, vendored
# from siros-dc-matcher so the suite does not depend on the network. A
# vendored snapshot goes stale silently - if the request shape moves, the
# tests keep passing against the old one - so refreshing is a command
# rather than a note in a file somebody has to find.
#
# MATCHER=/path/to/siros-dc-matcher to point at a different checkout.
MATCHER ?= ../siros-dc-matcher
vendor-circuit-zk-vectors: ## Refresh the vendored circuit_zk conformance vectors
	$(info Refreshing circuit_zk vectors from $(MATCHER))
	@test -d "$(MATCHER)/crates/siros-dc-matcher-core/tests/vectors/circuit_zk" || \
		{ echo "no matcher checkout at $(MATCHER); set MATCHER=<path>"; exit 1; }
# The SOURCE file names a commit as the provenance of these vectors, so the
# files copied have to BE that commit. Copying from a dirty or
# partially-untracked working tree records a commit that cannot reproduce
# them, which is a provenance claim that is simply false - and the vectors
# are the authority this package settles wire-shape questions against.
	@cd "$(MATCHER)" && git diff --quiet -- crates/siros-dc-matcher-core/tests/vectors/circuit_zk || \
		{ echo "$(MATCHER) has uncommitted changes under tests/vectors/circuit_zk; commit or stash them first"; exit 1; }
	@cd "$(MATCHER)" && git diff --cached --quiet -- crates/siros-dc-matcher-core/tests/vectors/circuit_zk || \
		{ echo "$(MATCHER) has staged changes under tests/vectors/circuit_zk; commit them first"; exit 1; }
	@cd "$(MATCHER)" && test -z "$$(git ls-files --others --exclude-standard -- crates/siros-dc-matcher-core/tests/vectors/circuit_zk)" || \
		{ echo "$(MATCHER) has untracked files under tests/vectors/circuit_zk; commit or remove them first"; exit 1; }
	@rm -f pkg/openid4vp/testdata/circuit_zk/*.json
	@cp "$(MATCHER)"/crates/siros-dc-matcher-core/tests/vectors/circuit_zk/*.json \
		"$(MATCHER)"/crates/siros-dc-matcher-core/tests/vectors/circuit_zk/README.md \
		pkg/openid4vp/testdata/circuit_zk/
	@cd "$(MATCHER)" && git rev-parse HEAD > /dev/null
	@sed -i.bak "s|^commit .*|commit $$(cd "$(MATCHER)" && git rev-parse HEAD) ($$(cd "$(MATCHER)" && git describe --tags --always))|" \
		pkg/openid4vp/testdata/circuit_zk/SOURCE && rm -f pkg/openid4vp/testdata/circuit_zk/SOURCE.bak
	@echo "Vendored $$(ls pkg/openid4vp/testdata/circuit_zk/*.json | wc -l) vectors; review the diff before committing"

# Reads the issuer's own config, so it links the same way the issuer does -
# pkg/model reaches internal/bbs, which is cgo.
build-opening-recover: bbs-native-lib-ensure ## Build the opening_recover developer tool
	$(info Building opening_recover)
	$(CGO_ENABLED_DYNAMIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		-tags "$(WORKER_BUILD_TAGS)" \
		$(BUILD_FLAGS) -o ./bin/opening_recover \
		$(LDFLAGS) ./developer_tools/scripts/opening_recover/

# Reads configuration files as the services do, so it links the same way.
build-migrate-claim-paths: bbs-native-lib-ensure ## Build the migrate_claim_paths developer tool
	$(info Building migrate_claim_paths)
	$(CGO_ENABLED_DYNAMIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		-tags "$(WORKER_BUILD_TAGS)" \
		$(BUILD_FLAGS) -o ./bin/migrate_claim_paths \
		$(LDFLAGS) ./developer_tools/scripts/migrate_claim_paths/

build-check-issuer-jwks: ## Build check_issuer_jwks developer tool
	$(info Building check_issuer_jwks)
	$(eval CHECK_ISSUER_JWKS_VERSION := $(or $(shell git tag -l "check-issuer-jwks-v*" --sort=-v:refname | head -n1 | sed 's/^check-issuer-jwks-//'),dev))
	$(CGO_ENABLED_STATIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		$(BUILD_FLAGS) -o ./bin/check_issuer_jwks \
		-ldflags "-w -s --extldflags '-static' -X main.version=$(CHECK_ISSUER_JWKS_VERSION)" \
		./developer_tools/scripts/check_issuer_jwks/

build-jwt-issuer: ## Build jwt_issuer developer tool
	$(info Building jwt_issuer)
	$(eval JWT_ISSUER_VERSION := $(or $(shell git tag -l "jwt-issuer-v*" --sort=-v:refname | head -n1 | sed 's/^jwt-issuer-//'),dev))
	$(CGO_ENABLED_STATIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		$(BUILD_FLAGS) -o ./bin/jwt_issuer \
		-ldflags "-w -s --extldflags '-static' -X main.version=$(JWT_ISSUER_VERSION)" \
		./developer_tools/scripts/jwt_issuer/

build-vendor-zk-circuits: ## Build vendor_zk_circuits developer tool
	$(info Building vendor_zk_circuits)
	$(eval VENDOR_ZK_CIRCUITS_VERSION := $(or $(shell git tag -l "vendor-zk-circuits-v*" --sort=-v:refname | head -n1 | sed 's/^vendor-zk-circuits-//'),dev))
	$(CGO_ENABLED_STATIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		$(BUILD_FLAGS) -o ./bin/vendor_zk_circuits \
		-ldflags "-w -s --extldflags '-static' -X main.version=$(VENDOR_ZK_CIRCUITS_VERSION)" \
		./developer_tools/scripts/vendor_zk_circuits/

build-tsl-checker: bbs-native-lib-ensure ## Build tsl_checker developer tool
	$(info Building tsl_checker)
	$(eval TSL_CHECKER_VERSION := $(or $(shell git tag -l "tsl-checker-v*" --sort=-v:refname | head -n1 | sed 's/^tsl-checker-//'),dev))
	$(CGO_ENABLED_DYNAMIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		-tags "$(WORKER_BUILD_TAGS)" \
		$(BUILD_FLAGS) -o ./bin/tsl_checker \
		-ldflags "-w -s --extldflags '-static' -X main.version=$(TSL_CHECKER_VERSION)" \
		./developer_tools/scripts/tsl_checker/

build-lol: ## Build lol (list of lists checker) developer tool
	$(info Building lol)
	$(eval LOL_VERSION := $(or $(shell git tag -l "lol-v*" --sort=-v:refname | head -n1 | sed 's/^lol-//'),dev))
	CGO_ENABLED=0 GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) go build \
		-o ./bin/lol -ldflags "-w -s -X main.version=$(LOL_VERSION)" \
		./developer_tools/scripts/lol/

release-lol: check_current_branch ## Tag and push a release for lol (BUMP=major|minor|patch)
	@echo "$(BUMP)" | grep -qE '^(major|minor|patch)$$' || \
		{ echo "Error: BUMP must be major, minor, or patch (got: $(BUMP))"; exit 1; }
	@if [ "$(FORCE)" != "true" ] && ! git diff --quiet HEAD 2>/dev/null; then \
		echo "Error: working tree is dirty — commit or stash changes first (use FORCE=true to override)"; exit 1; \
	fi
	@LATEST=$$(git tag -l "lol-v*" --sort=-v:refname | grep -E '^lol-v[0-9]+\.[0-9]+\.[0-9]+$$' | head -n1); \
	if [ -z "$$LATEST" ]; then \
		echo "No existing lol tags found, starting at lol-v0.0.0"; \
		LATEST="lol-v0.0.0"; \
	fi; \
	CURRENT=$$(echo "$$LATEST" | sed 's/^lol-v//'); \
	MAJOR=$$(echo "$$CURRENT" | cut -d. -f1); \
	MINOR=$$(echo "$$CURRENT" | cut -d. -f2); \
	PATCH=$$(echo "$$CURRENT" | cut -d. -f3); \
	case "$(BUMP)" in \
		major) MAJOR=$$((MAJOR + 1)); MINOR=0; PATCH=0 ;; \
		minor) MINOR=$$((MINOR + 1)); PATCH=0 ;; \
		patch) PATCH=$$((PATCH + 1)) ;; \
	esac; \
	NEW_TAG="lol-v$$MAJOR.$$MINOR.$$PATCH"; \
	echo ""; \
	echo "$$LATEST -> $$NEW_TAG"; \
	echo ""; \
	if git rev-parse "$$NEW_TAG" >/dev/null 2>&1; then \
		echo "Error: tag $$NEW_TAG already exists"; exit 1; \
	fi; \
	git tag -a "$$NEW_TAG" -m "Release $$NEW_TAG"; \
	git push origin "$$NEW_TAG"; \
	echo ""; \
	echo "==> $$NEW_TAG pushed. GitHub Actions will build lol binaries."; \
	echo ""

release-check-issuer-jwks: check_current_branch ## Tag and push a release for check_issuer_jwks (BUMP=major|minor|patch)
	@echo "$(BUMP)" | grep -qE '^(major|minor|patch)$$' || \
		{ echo "Error: BUMP must be major, minor, or patch (got: $(BUMP))"; exit 1; }
	@if [ "$(FORCE)" != "true" ] && ! git diff --quiet HEAD 2>/dev/null; then \
		echo "Error: working tree is dirty — commit or stash changes first (use FORCE=true to override)"; exit 1; \
	fi
	@LATEST=$$(git tag -l "check-issuer-jwks-v*" --sort=-v:refname | grep -E '^check-issuer-jwks-v[0-9]+\.[0-9]+\.[0-9]+$$' | head -n1); \
	if [ -z "$$LATEST" ]; then \
		echo "No existing check-issuer-jwks tags found, starting at check-issuer-jwks-v0.0.0"; \
		LATEST="check-issuer-jwks-v0.0.0"; \
	fi; \
	CURRENT=$$(echo "$$LATEST" | sed 's/^check-issuer-jwks-v//'); \
	MAJOR=$$(echo "$$CURRENT" | cut -d. -f1); \
	MINOR=$$(echo "$$CURRENT" | cut -d. -f2); \
	PATCH=$$(echo "$$CURRENT" | cut -d. -f3); \
	case "$(BUMP)" in \
		major) MAJOR=$$((MAJOR + 1)); MINOR=0; PATCH=0 ;; \
		minor) MINOR=$$((MINOR + 1)); PATCH=0 ;; \
		patch) PATCH=$$((PATCH + 1)) ;; \
	esac; \
	NEW_TAG="check-issuer-jwks-v$$MAJOR.$$MINOR.$$PATCH"; \
	echo ""; \
	echo "$$LATEST -> $$NEW_TAG"; \
	echo ""; \
	if git rev-parse "$$NEW_TAG" >/dev/null 2>&1; then \
		echo "Error: tag $$NEW_TAG already exists"; exit 1; \
	fi; \
	git tag -a "$$NEW_TAG" -m "Release $$NEW_TAG"; \
	git push origin "$$NEW_TAG"; \
	echo ""; \
	echo "==> $$NEW_TAG pushed. GitHub Actions will build check_issuer_jwks binaries."; \
	echo ""

release-jwt-issuer: check_current_branch ## Tag and push a release for jwt_issuer (BUMP=major|minor|patch)
	@echo "$(BUMP)" | grep -qE '^(major|minor|patch)$$' || \
		{ echo "Error: BUMP must be major, minor, or patch (got: $(BUMP))"; exit 1; }
	@if [ "$(FORCE)" != "true" ] && ! git diff --quiet HEAD 2>/dev/null; then \
		echo "Error: working tree is dirty — commit or stash changes first (use FORCE=true to override)"; exit 1; \
	fi
	@LATEST=$$(git tag -l "jwt-issuer-v*" --sort=-v:refname | grep -E '^jwt-issuer-v[0-9]+\.[0-9]+\.[0-9]+$$' | head -n1); \
	if [ -z "$$LATEST" ]; then \
		echo "No existing jwt-issuer tags found, starting at jwt-issuer-v0.0.0"; \
		LATEST="jwt-issuer-v0.0.0"; \
	fi; \
	CURRENT=$$(echo "$$LATEST" | sed 's/^jwt-issuer-v//'); \
	MAJOR=$$(echo "$$CURRENT" | cut -d. -f1); \
	MINOR=$$(echo "$$CURRENT" | cut -d. -f2); \
	PATCH=$$(echo "$$CURRENT" | cut -d. -f3); \
	case "$(BUMP)" in \
		major) MAJOR=$$((MAJOR + 1)); MINOR=0; PATCH=0 ;; \
		minor) MINOR=$$((MINOR + 1)); PATCH=0 ;; \
		patch) PATCH=$$((PATCH + 1)) ;; \
	esac; \
	NEW_TAG="jwt-issuer-v$$MAJOR.$$MINOR.$$PATCH"; \
	echo ""; \
	echo "$$LATEST -> $$NEW_TAG"; \
	echo ""; \
	if git rev-parse "$$NEW_TAG" >/dev/null 2>&1; then \
		echo "Error: tag $$NEW_TAG already exists"; exit 1; \
	fi; \
	git tag -a "$$NEW_TAG" -m "Release $$NEW_TAG"; \
	git push origin "$$NEW_TAG"; \
	echo ""; \
	echo "==> $$NEW_TAG pushed."; \
	echo ""

release-tsl-checker: check_current_branch ## Tag and push a release for tsl_checker (BUMP=major|minor|patch)
	@echo "$(BUMP)" | grep -qE '^(major|minor|patch)$$' || \
		{ echo "Error: BUMP must be major, minor, or patch (got: $(BUMP))"; exit 1; }
	@if [ "$(FORCE)" != "true" ] && ! git diff --quiet HEAD 2>/dev/null; then \
		echo "Error: working tree is dirty — commit or stash changes first (use FORCE=true to override)"; exit 1; \
	fi
	@LATEST=$$(git tag -l "tsl-checker-v*" --sort=-v:refname | grep -E '^tsl-checker-v[0-9]+\.[0-9]+\.[0-9]+$$' | head -n1); \
	if [ -z "$$LATEST" ]; then \
		echo "No existing tsl-checker tags found, starting at tsl-checker-v0.0.0"; \
		LATEST="tsl-checker-v0.0.0"; \
	fi; \
	CURRENT=$$(echo "$$LATEST" | sed 's/^tsl-checker-v//'); \
	MAJOR=$$(echo "$$CURRENT" | cut -d. -f1); \
	MINOR=$$(echo "$$CURRENT" | cut -d. -f2); \
	PATCH=$$(echo "$$CURRENT" | cut -d. -f3); \
	case "$(BUMP)" in \
		major) MAJOR=$$((MAJOR + 1)); MINOR=0; PATCH=0 ;; \
		minor) MINOR=$$((MINOR + 1)); PATCH=0 ;; \
		patch) PATCH=$$((PATCH + 1)) ;; \
	esac; \
	NEW_TAG="tsl-checker-v$$MAJOR.$$MINOR.$$PATCH"; \
	echo ""; \
	echo "$$LATEST -> $$NEW_TAG"; \
	echo ""; \
	if git rev-parse "$$NEW_TAG" >/dev/null 2>&1; then \
		echo "Error: tag $$NEW_TAG already exists"; exit 1; \
	fi; \
	git tag -a "$$NEW_TAG" -m "Release $$NEW_TAG"; \
	git push origin "$$NEW_TAG"; \
	echo ""; \
	echo "==> $$NEW_TAG pushed. GitHub Actions will build tsl_checker binaries."; \
	echo ""

docker-build-wallet: _check-reserved-tag ## Build Docker image for wallet test tool
	$(info Docker Building wallet with tag: $(VERSION))
	docker build --build-arg SERVICE_NAME=wallet \
		--tag $(call docker-tag,wallet,$(VERSION)) \
		--file dockerfiles/worker .

# ==============================================================================
# Optional Feature Builds (with build tags)
# ==============================================================================

# Vega is a prerequisite here too, now that the verifier links it
# directly: internal/nymauth/verifier/zknative_vega carries its own cgo
# directives against $(ZK_CRED_VEGA_STAGE), so an unstaged Vega is a
# linker error in the middle of a build rather than a missing feature.
# The flags below name only Longfellow because that is the one with no
# package-level directive; both libraries are found either way.
build-verifier-zknative: bbs-native-lib-ensure zk-native-lib-ensure zk-native-lib-vega-ensure ## Build verifier with native ZK/PPID proof verification
	$(info Building verifier with native ZK/PPID proof verification)
	$(CGO_ENABLED_DYNAMIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) \
		CGO_CFLAGS="-I$(CURDIR)/$(ZK_CRED_LONGFELLOW_STAGE)/include" \
		CGO_LDFLAGS="$(CGO_LDFLAGS) -L$(CURDIR)/$(ZK_CRED_LONGFELLOW_STAGE)/lib -lzk_cred_longfellow" \
		go build -tags $(ZKNATIVE_TAG),$(BBSNATIVE_TAG) $(BUILD_FLAGS) -o ./bin/$(NAME)_verifier-zknative \
		$(LDFLAGS_DYNAMIC) ./cmd/verifier/
	@echo "Run with: LD_LIBRARY_PATH=$(ZKNATIVE_LD_PATH) ./bin/$(NAME)_verifier-zknative"

# wallet-core supplies one host-native bundle. The Go import is pinned in go.mod.
ZKP_GO_BUNDLE ?= $(CURDIR)/third_party/siros-zkp-go-ffi
override ZKP_GO_BUNDLE := $(abspath $(ZKP_GO_BUNDLE))
NYMV2_BUNDLE ?= 1
export ZKP_GO_BUNDLE NYMV2_BUNDLE
comma := ,
NYMV2_TAGS = nymv2$(if $(filter 1,$(NYMV2_BUNDLE)),$(comma)nymv2bundle)
NYMV2_LINK = -L$(ZKP_GO_BUNDLE)/lib
.PHONY: zk-native-lib-v2-staged build-verifier-nymv2 test-nymv2

zk-native-lib-v2-staged: _check-native-host
	@test -f "$(ZKP_GO_BUNDLE)/lib/libsiros_zkp_go_ffi.a" || { echo "Set ZKP_GO_BUNDLE to the wallet-core go-cabi directory" >&2; exit 1; }
	@version=$$(go list -m -f '{{.Version}}' github.com/sirosfoundation/siros-wallet-core/proving) && \
		test "$${version##*-}" = "$$(cut -c1-12 "$(ZKP_GO_BUNDLE)/REVISION")" || { echo "wallet-core bundle differs from go.mod" >&2; exit 1; }
	@cd "$(ZKP_GO_BUNDLE)" && { if command -v sha256sum >/dev/null; then sha256sum --check --quiet SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi; }

build-verifier-nymv2: zk-native-lib-v2-staged ## Build with only the wallet-core ZK backend
	$(CGO_ENABLED_DYNAMIC) CGO_LDFLAGS="$(NYMV2_LINK)" go build -tags "$(NYMV2_TAGS)" $(LDFLAGS_DYNAMIC) -o bin/$(NAME)_verifier-nymv2 ./cmd/verifier/

test-nymv2: zk-native-lib-v2-staged ## Check Wasm presentations through the service
	$(CGO_ENABLED_DYNAMIC) CGO_LDFLAGS="$(NYMV2_LINK)" go test -count=1 -tags "$(NYMV2_TAGS)" ./internal/nymauth/... ./internal/verifier/apiv1 ./internal/configuration ./pkg/openid4vp

ifeq ($(WITH_NYMV2),1)
test-zknative build-verifier-zknative: zk-native-lib-v2-staged
test-zknative build-verifier-zknative: ZKNATIVE_TAG = zknative,$(NYMV2_TAGS)
test-zknative build-verifier-zknative: export CGO_LDFLAGS += $(NYMV2_LINK)
endif

build-zkvegaverifyworker: bbs-native-lib-ensure zk-native-lib-vega-ensure ## Build the isolated Vega ZK-verify subprocess worker
	$(info Building zkvegaverifyworker)
	$(CGO_ENABLED_DYNAMIC) GOOS=$(BUILD_OS) GOARCH=$(BUILD_ARCH) \
		CGO_CFLAGS="-I$(CURDIR)/$(ZK_CRED_VEGA_STAGE)/include" \
		CGO_LDFLAGS="-L$(CURDIR)/$(ZK_CRED_VEGA_STAGE)/lib -lzk_cred_vega" \
		go build -tags $(ZKNATIVE_TAG),$(BBSNATIVE_TAG) $(BUILD_FLAGS) -o ./bin/zkvegaverifyworker \
		$(LDFLAGS_DYNAMIC) ./cmd/zkvegaverifyworker/
	@echo "Run the verifier with: PATH=$(CURDIR)/bin:\$$PATH LD_LIBRARY_PATH=$(ZKNATIVE_LD_PATH) ./bin/$(NAME)_verifier-zknative"
	@echo "(zkvegaverifyworker resolves via PATH by default - see ZkVerifierConfig.VegaWorkerPath to override)"

# ==============================================================================
# Docker Build Targets
# ==============================================================================

docker-build: $(addprefix docker-build-,$(SERVICES)) ## Build all Docker images

# The verifier builds Longfellow and Vega inside the builder. WITH_NYMV2=1
# also links the core bundle staged in third_party for the target platform.
define DOCKER_BUILD_WORKER_TEMPLATE
docker-build-$(1): _check-reserved-tag $$(GOBUILD_PREREQ) ## Build Docker image for $(1)
	$$(info Docker Building $(1) with tag: $$(VERSION))
	docker build --build-arg SERVICE_NAME=$(1) \
		--target $$(if $$(filter verifier,$(1)),runtime-verifier,runtime) \
		$$(if $$(filter verifier,$(1)),--build-arg WITH_NYMV2=$$(WITH_NYMV2)) \
		$$(if $$(filter apigw,$(1)),--build-arg BUILDTAG=$$(VERSION)) \
		--build-arg GOBUILD_IMAGE=$$(GOBUILD_IMAGE) \
		--tag $$(call docker-tag,$(1),$$(VERSION)) \
		--file dockerfiles/worker .

endef

$(foreach service,$(WORKER_SERVICES),$(eval $(call DOCKER_BUILD_WORKER_TEMPLATE,$(service))))

docker-build-gobuild: _check-reserved-tag ## Build gobuild Docker image
	$(info Docker Building gobuild with tag: $(VERSION))
	docker build --tag $(call docker-tag,gobuild,$(VERSION)) --file dockerfiles/gobuild .

docker-build-developer-tools: _check-reserved-tag ## Build developer tools Docker image
	$(info Docker Building developer tools with tag: $(VERSION))
	docker build --tag $(call docker-tag,developer-tools,$(VERSION)) \
		--file dockerfiles/developer-tools .

# ==============================================================================
# Docker Push Targets
# ==============================================================================

docker-push: $(addprefix docker-push-,$(SERVICES)) ## Push all Docker images

# Generate docker-push targets dynamically
define DOCKER_PUSH_TEMPLATE
docker-push-$(1): _check-reserved-tag ## Push Docker image for $(1)
	$$(info Pushing docker image $(1))
	docker push $$(call docker-tag,$(1),$$(VERSION))

endef

$(foreach service,$(SERVICES),$(eval $(call DOCKER_PUSH_TEMPLATE,$(service))))

docker-push-gobuild: _check-reserved-tag ## Push gobuild Docker image
	$(info Pushing docker image gobuild)
	docker push $(call docker-tag,gobuild,$(VERSION))

docker-push-developer-tools: _check-reserved-tag ## Push developer tools Docker image
	$(info Pushing docker image developer-tools)
	docker push $(call docker-tag,developer-tools,$(VERSION))

# ==============================================================================
# Docker Tag Targets
# ==============================================================================

docker-tag: $(addprefix docker-tag-,$(SERVICES)) ## Tag all Docker images

# Generate docker-tag targets dynamically
define DOCKER_TAG_TEMPLATE
docker-tag-$(1): _check-reserved-tag ## Tag Docker image for $(1)
	$$(info Tagging docker image $(1))
	docker tag $$(call docker-tag,$(1),$$(VERSION)) $$(call docker-tag,$(1),$$(NEWTAG))

endef

$(foreach service,$(SERVICES),$(eval $(call DOCKER_TAG_TEMPLATE,$(service))))

# ==============================================================================
# Docker Utilities
# ==============================================================================

docker-pull: _check-reserved-tag ## Pull all Docker images
	$(info Pulling docker images)
	$(foreach service,$(SERVICES),docker pull $(call docker-tag,$(service),$(VERSION));)

docker-archive: _check-reserved-tag ## Create Docker archive
	docker save --output docker_archives/vc_$(VERSION).tar \
		$(call docker-tag,verifier,$(VERSION)) \
		$(call docker-tag,registry,$(VERSION))

clean_docker_images: ## Clean Docker images
	$(info Cleaning docker images)
	$(foreach service,$(SERVICES),docker rmi $(call docker-tag,$(service),$(VERSION)) -f;)

# ==============================================================================
# Protocol Buffers
# ==============================================================================

check-protoc: ## Check if protoc is installed
	@which protoc > /dev/null || ( \
		$(info ) \
		&& $(error protoc not installed. Install via: apt-get install protobuf-compiler (Ubuntu/Debian) or brew install protobuf (macOS) or download from https://github.com/protocolbuffers/protobuf/releases. Then install Go plugins: go install google.golang.org/protobuf/cmd/protoc-gen-go@latest && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest))
	@protoc --version

proto: proto-status proto-registry proto-issuer ## Generate all protobuf files

PROTO_OPTS := --proto_path=./proto/ --go-grpc_opt=module=github.com/sirosfoundation/siros-vc --go-grpc_out=. --go_opt=module=github.com/sirosfoundation/siros-vc --go_out=.

# Catch-all for services without explicit proto targets (e.g. apigw)
proto-%:
	@echo "No protobuf for $*"

proto-registry: ## Generate registry protobuf
	protoc $(PROTO_OPTS) ./proto/v1-registry.proto

proto-status: ## Generate status protobuf
	protoc $(PROTO_OPTS) ./proto/v1-status-model.proto

proto-issuer: ## Generate issuer protobuf
	protoc $(PROTO_OPTS) ./proto/v1-issuer.proto

# ==============================================================================
# Swagger Documentation
# ==============================================================================

swagger: swagger-registry swagger-verifier swagger-apigw swagger-issuer swagger-fmt ## Generate all Swagger docs

swagger-fmt: ## Format Swagger annotations
	swag fmt

# swag v2 has no stable tag yet; keep this pinned. Output is OpenAPI 3.1 only
# (json, yaml): each docs/<svc>/embed.go embeds swagger.json for the UI.
SWAG_VERSION := v2.0.0-rc6
SWAGGER_OPTS := --v3.1 --outputTypes json,yaml

# Catch-all for services without explicit swagger targets
swagger-%:
	@echo "No swagger docs for $*"
	@mkdir -p docs

swagger-registry: ## Generate registry Swagger docs
	swag init -d internal/registry/apiv1/ -g client.go --output docs/registry $(SWAGGER_OPTS)

swagger-verifier: ## Generate verifier Swagger docs
	@# httpserver holds the route table and most of the handlers, so the
	@# annotations live there; the pkg/ directories are only the types the
	@# responses name, which swag must be able to resolve or it drops the
	@# whole schema. Two array-valued `default` tags on
	@# ClientRegistrationRequest are more than swag v2 can parse, and
	@# creasty/defaults applies them at bind time, so they stay and that
	@# one request body is published as a free-form object.
	swag init -d internal/verifier/apiv1/,internal/verifier/httpserver/,pkg/jose,pkg/oauth2,pkg/sdjwtvc,pkg/openid4vp -g client.go --output docs/verifier $(SWAGGER_OPTS)
	@# swag publishes a property as the Go field's underlying type, so a type
	@# accepting several JSON types loses the rest. Widen them back; see the
	@# command's own doc for why no annotation can say this.
	$(info Widening union-typed schema properties)
	@go run ./developer_tools/scripts/swagger_union_types/

swagger-apigw: ## Generate apigw Swagger docs
	swag init -d internal/apigw/apiv1/,internal/helpers,pkg/model,pkg/cache,internal/vcclient,pkg/openid4vci,pkg/openid4vp,pkg/oauth2,internal/gen/issuer/apiv1_issuer -g client.go --output docs/apigw $(SWAGGER_OPTS)

swagger-issuer: ## Generate issuer Swagger docs
	swag init -d internal/issuer/apiv1/ -g client.go --output docs/issuer $(SWAGGER_OPTS)

# ==============================================================================
# W3C Test Suite
# ==============================================================================

create-w3c-test-suite: ## Create W3C VC 2.0 test suite
	$(info Creating W3C test suite in $(W3C_TEST_SUITE_DIR))
	rm -rf $(W3C_TEST_SUITE_DIR)
	mkdir -p $(W3C_TEST_SUITE_DIR)
	cd $(W3C_TEST_SUITE_DIR) && \
	git clone https://github.com/w3c/vc-data-model-2.0-test-suite.git . && \
	npm install
	./scripts/gen-w3c-config.sh $(W3C_TEST_PORT)

run-w3c-test: build-vc20-test-server ## Run W3C test suite
	$(info Starting test server on port $(W3C_TEST_PORT))
	./bin/$(NAME)_vc20-test-server -port $(W3C_TEST_PORT)&
	$(info Running W3C test suite against server on port $(W3C_TEST_PORT))
	$(info Logs will be saved to /tmp/w3c-test.log)
	cd $(W3C_TEST_SUITE_DIR) && \
	SERVER_URL=http://localhost:$(W3C_TEST_PORT) npm test 2>&1 | tee /tmp/w3c-test.log ; \
	curl -s http://localhost:$(W3C_TEST_PORT)/stop 2>/dev/null || true ; \
	sleep 1
	$(info Test results saved to /tmp/w3c-test.log)
	$(info )
	$(info Test Summary:)
	$(info ============)
	$(info $$(grep -c "✓" /tmp/w3c-test.log 2>/dev/null || printf "0") passing tests)
	$(info $$(grep -c "❌" /tmp/w3c-test.log 2>/dev/null || printf "0") failing tests)

w3c-test: build-vc20-test-server ## Run W3C test suite (managed)
	$(info Running W3C test suite)
	$(info Stopping any existing server...)
	-@killall $(NAME)_vc20-test-server 2>/dev/null
	$(info Starting server...)
	@./bin/$(NAME)_vc20-test-server > server.log 2>&1 & printf "%s\n" "$$!" > server.pid
	@sleep 2
	$(info Running tests...)
	-@cd $(W3C_TEST_SUITE_DIR) && SERVER_URL=http://localhost:$(W3C_TEST_PORT) npm test > /tmp/w3c-test.log 2>&1
	$(info Stopping server...)
	-@kill $$(cat server.pid) 2>/dev/null
	-@rm -f server.pid
	$(info Test results saved to /tmp/w3c-test.log)
	$(info Summary:)
	$(info $$(grep -c '✓' /tmp/w3c-test.log 2>/dev/null || printf '0') passing tests)
	$(info $$(grep -c '❌' /tmp/w3c-test.log 2>/dev/null || printf '0') failing tests)

# ==============================================================================
# OpenID Foundation Conformance Suite
# ==============================================================================
# Tests OpenID4VCI (Issuer), OpenID4VP (Verifier), and OIDC OP conformance
# using the OpenID Foundation Conformance Suite (https://openid.net/certification/)
#
# Prerequisites:
#   1. VC dev stack running: make start
#   2. Conformance suite started: make oidc-conformance-setup
#
# Quick start:
#   make start                        # Start VC services
#   make oidc-conformance-setup        # Start conformance suite
#   make oidc-conformance-test-vci     # Test OpenID4VCI issuer
#   make oidc-conformance-test-vp      # Test OpenID4VP verifier
#   make oidc-conformance-test-oidc    # Test OIDC OP (verifier)
#   make oidc-conformance-status       # Check results
#   make oidc-conformance-clean        # Cleanup
# ==============================================================================

OIDC_CONFORMANCE_URL    ?= https://localhost:8443
OIDC_CONFORMANCE_LOG    := /tmp/oidc-conformance

oidc-conformance-setup: ## Clone, build & start the OpenID Conformance Suite
	$(info Setting up OpenID Conformance Suite)
	@chmod +x ./scripts/oidc-conformance.sh
	CONFORMANCE_URL=$(OIDC_CONFORMANCE_URL) ./scripts/oidc-conformance.sh setup

oidc-conformance-stop: ## Stop the OpenID Conformance Suite
	$(info Stopping OpenID Conformance Suite)
	@chmod +x ./scripts/oidc-conformance.sh
	CONFORMANCE_URL=$(OIDC_CONFORMANCE_URL) ./scripts/oidc-conformance.sh stop

oidc-conformance-clean: ## Stop and remove all conformance suite data
	$(info Cleaning up OpenID Conformance Suite)
	@chmod +x ./scripts/oidc-conformance.sh
	CONFORMANCE_URL=$(OIDC_CONFORMANCE_URL) ./scripts/oidc-conformance.sh clean
	rm -rf $(OIDC_CONFORMANCE_LOG)

# Conformance test targets — each creates a test plan via the suite API
oidc-conformance-test: oidc-conformance-test-vci oidc-conformance-test-vp oidc-conformance-test-oidc ## Run all OpenID conformance tests

oidc-conformance-test-vci: ## Test OpenID4VCI issuer conformance
	$(info Running OpenID4VCI Issuer conformance test)
	@chmod +x ./scripts/oidc-conformance.sh
	CONFORMANCE_URL=$(OIDC_CONFORMANCE_URL) ./scripts/oidc-conformance.sh test-vci

oidc-conformance-test-vp: ## Test OpenID4VP verifier conformance
	$(info Running OpenID4VP Verifier conformance test)
	@chmod +x ./scripts/oidc-conformance.sh
	CONFORMANCE_URL=$(OIDC_CONFORMANCE_URL) ./scripts/oidc-conformance.sh test-vp

oidc-conformance-test-oidc: ## Test OIDC OP (verifier) conformance
	$(info Running OIDC OP conformance test)
	@chmod +x ./scripts/oidc-conformance.sh
	CONFORMANCE_URL=$(OIDC_CONFORMANCE_URL) ./scripts/oidc-conformance.sh test-oidc

oidc-conformance-status: ## Show OpenID conformance test results
	@chmod +x ./scripts/oidc-conformance.sh
	@CONFORMANCE_URL=$(OIDC_CONFORMANCE_URL) ./scripts/oidc-conformance.sh status

# ==============================================================================
# Vendored JS/CSS Dependencies
# ==============================================================================
# Re-run this target to update vendored frontend dependencies.
# After updating versions here, commit the downloaded files.

ALPINEJS_VERSION        := 3.14.8
VALIBOT_VERSION         := 1.1.0
JSON_VIEWER_VERSION     := 2.2.0

APIGW_STATIC            := internal/apigw/staticembed
VERIFIER_STATIC         := internal/verifier/staticembed

vendor-js: ## Download vendored JS/CSS dependencies
	$(info Downloading Alpine.js $(ALPINEJS_VERSION))
	curl -sL -o $(APIGW_STATIC)/alpinejs.esm.min.js \
		"https://cdn.jsdelivr.net/npm/alpinejs@$(ALPINEJS_VERSION)/dist/module.esm.min.js"
	curl -sL -o $(VERIFIER_STATIC)/alpinejs.esm.min.js \
		"https://cdn.jsdelivr.net/npm/alpinejs@$(ALPINEJS_VERSION)/dist/module.esm.min.js"
	$(info Downloading Valibot $(VALIBOT_VERSION))
	curl -sL -o $(APIGW_STATIC)/valibot.min.js \
		"https://cdn.jsdelivr.net/npm/valibot@$(VALIBOT_VERSION)/dist/index.min.js"
	curl -sL -o $(VERIFIER_STATIC)/valibot.min.js \
		"https://cdn.jsdelivr.net/npm/valibot@$(VALIBOT_VERSION)/dist/index.min.js"
	$(info Downloading Tailwind CSS CDN)
	curl -sL -o $(APIGW_STATIC)/tailwindcss.js \
		"https://cdn.tailwindcss.com"
	$(info Downloading @andypf/json-viewer $(JSON_VIEWER_VERSION))
	curl -sL -o $(VERIFIER_STATIC)/json-viewer.esm.js \
		"https://cdn.jsdelivr.net/npm/@andypf/json-viewer@$(JSON_VIEWER_VERSION)/+esm"
	$(info Done — vendored JS/CSS dependencies updated)

# ==============================================================================
# Development Tools
# ==============================================================================

diagram: ## Generate PlantUML diagrams
	plantuml docs/diagrams/*.puml

build-gen-config-docs: ## Build gen_config_docs tool
	$(info Building gen_config_docs)
	$(CGO_ENABLED_STATIC) go build $(BUILD_FLAGS) -o ./bin/gen_config_docs ./developer_tools/scripts/gen_config_docs/

gen-config-docs: build-gen-config-docs ## Generate configuration reference documentation
	$(info Generating docs/CONFIGURATION.md)
	./bin/gen_config_docs

# dockerfiles/developer-tools runs this binary on Alpine (musl); keep
# the external link fully static so the builder's glibc does not leak
# into the runtime image.
build-gen-bootstrap: bbs-native-lib-ensure ## Build gen_bootstrap tool
	$(info Building gen_bootstrap)
	$(CGO_ENABLED_DYNAMIC) go build $(BUILD_FLAGS) -tags "$(WORKER_BUILD_TAGS)" \
		$(LDFLAGS) -o ./bin/gen_bootstrap ./developer_tools/scripts/gen_bootstrap/

gen-bootstrap: build-gen-bootstrap ## Generate bootstrapping JSON files from YAML source
	$(info Generating bootstrapping/*.json from developer_tools/scripts/gen_bootstrap/users_paris.yaml)
	./bin/gen_bootstrap developer_tools/scripts/gen_bootstrap/users_paris.yaml bootstrapping

# Fly environments that receive the bootstrap tree. gen_bootstrap writes the
# gzipped files (see writeJSON); this target only copies them. Both dev and
# demo import the .json.gz fixtures. Override per-run with FLY_ENV=dev (or demo)
# to sync one without touching the other.
FLY_BOOTSTRAP_ENVS := dev demo

fly-sync-bootstrap: gen-bootstrap ## Sync bootstrapping/*.gz into each fly env (FLY_ENV=dev|demo to restrict)
	@envs="$(or $(FLY_ENV),$(FLY_BOOTSTRAP_ENVS))"; \
	for env in $$envs; do \
		if [ ! -d "fly/$$env" ]; then \
			echo "Error: unknown fly env '$$env' (fly/$$env does not exist)" >&2; exit 1; \
		fi; \
		dest="fly/$$env/bootstrapping"; \
		mkdir -p "$$dest"; \
		rm -f "$$dest"/*.gz; \
		cp bootstrapping/*.gz "$$dest/"; \
		echo "Synced bootstrapping/*.gz -> $$dest"; \
	done

install-tools: ## Install required development tools
	$(info Installing from apt)
	apt-get update && apt-get install -y \
		protobuf-compiler \
		netcat-openbsd
	$(info Installing from go)
	go install github.com/swaggo/swag/v2/cmd/swag@$(SWAG_VERSION) && \
	go install google.golang.org/protobuf/cmd/protoc-gen-go@latest && \
	go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest && \
	go install github.com/suzuki-shunsuke/pinact/v3/cmd/pinact@latest

mcp-status: ## Show running gopls MCP server processes
	@pgrep -af '[g]opls mcp' || { echo "MCP server not running"; exit 1; }

clean-apt-cache: ## Clean apt cache
	$(info Cleaning apt cache)
	rm -rf /var/lib/apt/lists/*

vscode: test-env gh-install central-sync-install tools-install ## Set up VS Code development environment
	$(info Installing APT packages)
	sudo apt-get update && sudo apt-get install -y \
		protobuf-compiler \
		netcat-openbsd \
		plantuml \
		cmake \
		poppler-utils \
		pkg-config
	$(info Installing yq)
	sudo wget https://github.com/mikefarah/yq/releases/latest/download/yq_linux_amd64 -O /usr/local/bin/yq &&\
    sudo chmod +x /usr/local/bin/yq
	$(info Installing act for local GitHub Actions testing)
	curl -sfL https://raw.githubusercontent.com/nektos/act/master/install.sh | sudo bash -s -- -b /usr/local/bin
	$(info Installing flyctl)
	curl -sL https://fly.io/install.sh | sh
	sudo ln -sf "$$HOME/.fly/bin/flyctl" /usr/local/bin/flyctl
	sudo ln -sf "$$HOME/.fly/bin/flyctl" /usr/local/bin/fly
	$(info Installing Rust toolchain)
	@if [ ! -x "$$HOME/.cargo/bin/cargo" ]; then \
		curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal; \
	else \
		echo "cargo already installed: $$($$HOME/.cargo/bin/cargo --version)"; \
	fi
	$(info Installing go packages)
	go install github.com/swaggo/swag/v2/cmd/swag@$(SWAG_VERSION) && \
	go install google.golang.org/protobuf/cmd/protoc-gen-go@latest && \
	go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest && \
	go install golang.org/x/tools/cmd/deadcode@latest
	$(info Staging zk-cred-bbs (required by issuer build))
	@. "$$HOME/.cargo/env" 2>/dev/null || true; $(MAKE) bbs-native-lib
	$(info Staging zk-cred-longfellow and zk-cred-vega (required by verifier build))
	@. "$$HOME/.cargo/env" 2>/dev/null || true; $(MAKE) zk-native-lib zk-native-lib-vega
	@echo ""
	@echo "==> vscode setup complete."
	@echo "    'make build' and 'make docker-build' now work out of the box."

# ==============================================================================
# GitHub Actions Testing
# ==============================================================================

test-workflows: ## Test all GitHub Actions workflows locally (dry run)
	$(info Testing all GitHub Actions workflows locally with act)
	$(file >/tmp/act-pr-event.json,{"action": "closed", "pull_request": {"merged": true}})
	act -l
	$(info --- Running pull_request workflow (dry run) ---)
	act pull_request -e /tmp/act-pr-event.json -n
	@rm -f /tmp/act-pr-event.json

test-workflows-run: ## Run all GitHub Actions workflows locally
	$(info Running all GitHub Actions workflows locally with act)
	$(file >/tmp/act-pr-event.json,{"action": "closed", "pull_request": {"merged": true}})
	act pull_request -e /tmp/act-pr-event.json
	@rm -f /tmp/act-pr-event.json

# ==============================================================================
# Release Management
# ==============================================================================

BUMP                    ?= patch
FORCE                   ?=

check_current_branch: ## Verify current branch is main
	$(info Current branch: $(CURRENT_BRANCH))
ifeq ($(CURRENT_BRANCH),main)
	$(info On main branch)
else
ifneq ($(FORCE),true)
	$(error Not on main branch — use FORCE=true to override)
else
	$(warning Not on main branch — continuing because FORCE=true)
endif
endif

# release, docker-release, release-prod, release-demo and get_release-tag come from .central/common.mk.

# ==============================================================================
# Fly.io Deployment Targets
# ==============================================================================
#
# Two environments (profiles), each with its own committed config tree:
#   dev   -> reads fly/dev/,  app prefix "sunet-vc",      docker tag ":local"
#   demo  -> reads fly/demo/, app prefix "sunet-vc-demo", docker tag ":demo"
#
# The two trees are physically separate copies. Editing fly/dev/ can never
# affect a demo deploy — that isolation is the point. To pick up a dev fix
# in demo, port it by hand (typically: diff -u fly/dev fly/demo, then copy).
#
# Common entry points:
#   make fly-deploy-dev              # deploy all services to dev
#   make fly-deploy-demo             # deploy all services to demo
#   make fly-deploy-dev-apigw        # deploy one service to dev
#   make fly-deploy-demo-apigw       # deploy one service to demo
#   make fly-launch-{dev,demo}       # first-time app + secret provisioning
#   make fly-status-{dev,demo}       # per-env status
#   make fly-logs-{dev,demo}-<svc>   # per-env logs for one service
#   make fly-destroy-{dev,demo} FLY_CONFIRM=yes

FLY_SERVICES    := mongodb go-trust oidc registry issuer verifier apigw wallet-backend wallet-frontend wallet
FLY_REGION      ?= arn
FLY_ORG         ?= sirosfoundation

# Bare fly-deploy is deliberately disabled to prevent accidental
# "which env did I just push to?" mistakes for the public demo.
fly-deploy: ## (disabled) pick a profile: make fly-deploy-dev | fly-deploy-demo
	@echo "Error: choose a profile: make fly-deploy-dev | make fly-deploy-demo" >&2; exit 1

fly-launch-dev: ## Create Fly.io apps + secrets for the dev environment
	./fly/deploy.sh launch --profile dev --region $(FLY_REGION) --org $(FLY_ORG)

fly-launch-demo: ## Create Fly.io apps + secrets for the demo environment
	./fly/deploy.sh launch --profile demo --region $(FLY_REGION) --org $(FLY_ORG)

fly-deploy-dev: $(addprefix fly-deploy-dev-,$(FLY_SERVICES)) ## Deploy all services to dev

fly-deploy-demo: $(addprefix fly-deploy-demo-,$(FLY_SERVICES)) ## Deploy all services to demo

fly-deploy-dev-%: ## Deploy a specific service to dev (e.g., make fly-deploy-dev-apigw)
	./fly/deploy.sh deploy --profile dev --service $* --region $(FLY_REGION) --org $(FLY_ORG)

fly-deploy-demo-%: ## Deploy a specific service to demo (e.g., make fly-deploy-demo-apigw)
	./fly/deploy.sh deploy --profile demo --service $* --region $(FLY_REGION) --org $(FLY_ORG)

fly-status-dev: ## Show status of all dev Fly.io services
	./fly/deploy.sh status --profile dev

fly-status-demo: ## Show status of all demo Fly.io services
	./fly/deploy.sh status --profile demo

fly-status-dev-%: ## Show status of a specific dev service (e.g., make fly-status-dev-oidc)
	@fly status -a sunet-vc-$*

fly-status-demo-%: ## Show status of a specific demo service (e.g., make fly-status-demo-oidc)
	@fly status -a sunet-vc-demo-$*

fly-logs-dev-%: ## Show logs for a specific dev service (e.g., make fly-logs-dev-oidc)
	@fly logs -a sunet-vc-$* --no-tail

fly-logs-demo-%: ## Show logs for a specific demo service (e.g., make fly-logs-demo-oidc)
	@fly logs -a sunet-vc-demo-$* --no-tail

fly-destroy-dev: ## Destroy all dev Fly.io apps (requires FLY_CONFIRM=yes)
	./fly/deploy.sh destroy --profile dev $(if $(filter yes,$(FLY_CONFIRM)),--confirm)

fly-destroy-demo: ## Destroy all demo Fly.io apps (requires FLY_CONFIRM=yes)
	./fly/deploy.sh destroy --profile demo $(if $(filter yes,$(FLY_CONFIRM)),--confirm)

GOSEC_EXCLUDE_DIRS = internal/gen
CENTRAL_SKIP = test

-include .central/common.mk
