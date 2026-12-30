SHELL := /bin/sh
# From cmd.exe or PowerShell there is no /bin/sh, so make falls back to cmd.exe
# and chokes on the POSIX recipes. Use Git for Windows' sh and put its
# coreutils (uname, find, head, ...) on PATH. Git Bash/MSYS already has both.
ifeq ($(OS),Windows_NT)
# Paths with spaces break wildcard and SHELL, so Program Files becomes its 8.3 name.
GIT_USR_BIN := $(firstword $(wildcard C:/Progra~1/Git/usr/bin $(subst \,/,$(subst Program Files,Progra~1,$(ProgramW6432)))/Git/usr/bin $(subst \,/,$(LOCALAPPDATA))/Programs/Git/usr/bin $(subst \,/,$(USERPROFILE))/scoop/apps/git/current/usr/bin))
ifneq ($(GIT_USR_BIN),)
SHELL := $(GIT_USR_BIN)/sh.exe
export PATH := $(GIT_USR_BIN);$(PATH)
endif
endif
# postdoc — worker and server coordination for the Atomdrift analysis fleet.
# The cargo package, library, and binary all share the name `postdoc`.
BINARY = postdoc

# Scrub GNU make's jobserver from cargo's environment, so build scripts that
# spawn their own `make` (e.g. tikv-jemalloc-sys, pulled in transitively via
# cleave) don't inherit a malformed MAKEFLAGS. Mirrors ../scan and ../isomer.
CARGO = env -u MAKEFLAGS -u MAKELEVEL -u MFLAGS cargo

# The site's LLM endpoint, passed as SCAN_LLM to every mode that runs one.
#
# This is a coordinate, not a default: postdoc cannot know where the vLLM
# lives, the same way it cannot know where hopper lives. Behaviour defaults
# belong in the binary; addresses belong here, once.
#
# The scheme is required — anything that is not `local` or `openrouter` is used
# as a base URL verbatim, and a bare host:port fails in the HTTP client.
# A comma-separated list is a failover chain tried in order, so put the
# endpoint you would rather pay for last.
LLM ?= http://10.9.8.149:9000/v1,http://10.9.8.14:9000/v1,https://router.atomdrift.net/v1,https://router2.atomdrift.net/v1
# Unset lets postdoc pick whatever the endpoint reports it serves.
LLM_MODEL ?=

# The primary hopper and its read-only replicas, each reached several ways in
# preference order; postdoc uses the first that answers in its role at startup,
# so list the most widely reachable last. Reads fall back to a replica only when
# no primary answers. URL= overrides HOPPER; HOPPER=none disables hopper for a
# server.
HOPPER ?= http://hopper-api:8081,http://10.9.8.10:8081,https://hops.atomdrift.net
HOPPER_REPLICA ?= http://hopper-api-ro:8081,http://10.9.8.149:8081,https://hops-ro.atomdrift.net
HOPPER_URL = $(if $(strip $(URL)),$(URL),$(HOPPER))
# The defaulted settings named on the command line or in the environment
# rather than left to their default here. Only those are saved in a host's
# deploy manifest, so a rollout follows a changed default: one saved because
# it was the default when the host was first deployed would pin it forever.
named = $(filter-out undefined default file,$(foreach v,$(1),$(origin $(v))))
DEPLOY_NAMED = $(strip $(if $(call named,URL HOPPER),HOPPER) \
  $(foreach v,HOPPER_REPLICA LLM LLM_MODEL SCANNERS,$(if $(call named,$(v)),$(v))))

.PHONY: all build release pgo-train quick install lint fix test test-bash-scanner install-precommit clean help

all: build

build:
	$(CARGO) build --locked

# --- Profile-guided optimization ---------------------------------------------
# `release` uses a PGO profile when one exists and never trains one: training
# is an instrumented build plus a full corpus run, far slower than the build it
# speeds up, so it is the explicit `make pgo-train`. Release builds then reuse
# that profile until `make pgo-train` runs again (../scan measured CPU -7% to
# -10% over its benchmark corpora with identical findings). postdoc has no
# local-scan entry point, so training drives an instrumented `serve` over the
# corpus through scripts/bench-serve.sh (curl and python3, both deploy
# prerequisites). The instrumented binary writes its counters only on a normal
# exit, which SIGTERM gives the server on Unix; a script cannot stop it
# gracefully on Windows, so there is no training there.
#
# The corpus is the rules repo's testdata beside this checkout (../traits-dev
# or ../traits), or a shallow clone of https://github.com/atomdrift-project/traits
# made into $(PGO_DIR)/traits when neither exists, plus ../scan's tests/ and
# testdata/ when present. PGO=0 ignores an existing profile. Training needs
# rustup's llvm-tools (`rustup component add llvm-tools`).
PGO ?= 1
PGO_DIR ?= build/pgo
PGO_PROFDATA = $(PGO_DIR)/$(BINARY)-release.profdata
PGO_RAW_DIR = $(PGO_DIR)/raw
PGO_TRAIN_PORT ?= 49996
PGO_TRAIN_WORKERS ?= 8
TRAITS_TESTDATA ?= $(firstword $(wildcard ../traits-dev/testdata ../traits/testdata))
PGO_TRAIN_CORPUS = $(if $(TRAITS_TESTDATA),$(TRAITS_TESTDATA),$(PGO_DIR)/traits/testdata)
PGO_TRAIN_PATHS ?= $(PGO_TRAIN_CORPUS) $(wildcard ../scan/tests ../scan/testdata)

# The bootstrap is sourced on the build line because it is what puts cargo on
# PATH.
release:
	@if [ "$${POSTDOC_DEPLOY_BUILD:-}" = 1 ]; then . ./scripts/deploy-bootstrap.sh; fi; \
	set -e; prof="$(PGO_PROFDATA)"; flags=""; \
	if [ "$(PGO)" != 0 ] && [ -f "$$prof" ]; then \
	  abs="$$(pwd)/$$prof"; \
	  if command -v cygpath >/dev/null 2>&1; then abs=$$(cygpath -m "$$abs"); fi; \
	  flags="-C profile-use=$$abs"; echo "release: PGO enabled ($$prof)"; \
	else \
	  echo "release: building without PGO (make pgo-train creates a profile)"; \
	fi; \
	env -u MAKEFLAGS -u MAKELEVEL -u MFLAGS RUSTFLAGS="$${RUSTFLAGS:-} $$flags" cargo build --locked --release

# Regenerate the PGO profile: instrumented release build, then every training
# path is served through it (slow mode, analysis only) and the counters are
# merged. Any representative corpus works; PGO only needs the hot paths run.
pgo-train:
	@set -e; lp="$${LLVM_PROFDATA:-$$(find ~/.rustup -type f -name 'llvm-profdata*' 2>/dev/null | head -1)}"; \
	[ -n "$$lp" ] || { echo "error: llvm-profdata not found — run: rustup component add llvm-tools (or set LLVM_PROFDATA)"; exit 1; }; \
	if [ ! -d "$(PGO_TRAIN_CORPUS)" ] && [ "$(PGO_TRAIN_CORPUS)" = "$(PGO_DIR)/traits/testdata" ]; then \
	  echo "pgo-train: no rules testdata beside this checkout; cloning atomdrift-project/traits into $(PGO_DIR)/traits"; \
	  mkdir -p "$(PGO_DIR)" && git clone --quiet --depth 1 https://github.com/atomdrift-project/traits "$(PGO_DIR)/traits"; \
	fi; \
	found=0; for path in $(PGO_TRAIN_PATHS); do [ -d "$$path" ] && found=1; done; \
	[ "$$found" = 1 ] || { echo "error: no training corpus found among: $(PGO_TRAIN_PATHS)"; exit 1; }; \
	raw="$$(pwd)/$(PGO_RAW_DIR)"; prof="$$(pwd)/$(PGO_PROFDATA)"; \
	rm -rf "$(PGO_RAW_DIR)" && mkdir -p "$(PGO_RAW_DIR)" "$(PGO_DIR)"; \
	echo "pgo-train: instrumented release build"; \
	env -u MAKEFLAGS -u MAKELEVEL -u MFLAGS RUSTFLAGS="$${RUSTFLAGS:-} -C profile-generate=$$raw" cargo build --locked --release; \
	n=0; for path in $(PGO_TRAIN_PATHS); do \
	  [ -d "$$path" ] || continue; n=$$((n+1)); \
	  echo "pgo-train: serving $$path through the instrumented binary (log: $(PGO_RAW_DIR)/serve-$$n.log)"; \
	  SCAN_NO_UPDATE_CHECK=1 sh scripts/bench-serve.sh target/release/$(BINARY) "$$path" "$(PGO_RAW_DIR)/serve-$$n" "$(PGO_TRAIN_PORT)" "$(PGO_TRAIN_WORKERS)" > "$(PGO_RAW_DIR)/serve-$$n.log" 2>&1 \
	    || echo "pgo-train: bench-serve exited non-zero on $$path (see the log); its counters are still used"; \
	done; \
	"$$lp" merge -o "$$prof" "$(PGO_RAW_DIR)"/*.profraw; \
	rm -rf "$(PGO_RAW_DIR)"; \
	echo "✓ PGO profile: $(PGO_PROFDATA) — release builds use it until the next pgo-train"

# Optimized but un-LTO'd, for targets that build then immediately run the
# binary. See [profile.quick] in Cargo.toml.
quick:
	$(CARGO) build --locked --profile quick

# Same cache policy and verdict checks as scan's server benchmark. Profiling
# and timing are separate runs: allocator sampling has a measurable cost.
# Results include a hashed manifest, verdict fingerprints, RSS samples, and
# per-size-class request latency beside throughput. BENCH_FETCH=all follows
# what a sample references, so pass none for a corpus of hostile samples.
SERVER_BENCH_PATH ?= $(HOME)/data/benchmark/realworld-small
SERVER_BENCH_OUT ?= out/server-bench
SERVER_BENCH_PURLS ?= scripts/bench-purls.txt
SERVER_PURL_BENCH_OUT ?= out/server-purl-bench
SERVER_BENCH_PORT ?= 49997
SERVER_BENCH_WORKERS ?=
BENCH_BINARY ?= target/release/postdoc
BENCH_FETCH ?= all

.PHONY: server-benchmark server-heap-benchmark server-purl-benchmark server-purl-heap-benchmark
server-benchmark:
	python3 scripts/bench-server.py "$(SERVER_BENCH_PATH)" "$(SERVER_BENCH_OUT)" \
	  --binary "$(BENCH_BINARY)" --port "$(SERVER_BENCH_PORT)" $(if $(SERVER_BENCH_WORKERS),--workers "$(SERVER_BENCH_WORKERS)") --fetch "$(BENCH_FETCH)"

server-heap-benchmark:
	python3 scripts/bench-server.py "$(SERVER_BENCH_PATH)" "$(SERVER_BENCH_OUT)" \
	  --binary "$(BENCH_BINARY)" --port "$(SERVER_BENCH_PORT)" $(if $(SERVER_BENCH_WORKERS),--workers "$(SERVER_BENCH_WORKERS)") --fetch "$(BENCH_FETCH)" --heap

server-purl-benchmark:
	python3 scripts/bench-server.py "$(SERVER_BENCH_PURLS)" "$(SERVER_PURL_BENCH_OUT)" \
	  --binary "$(BENCH_BINARY)" --port "$(SERVER_BENCH_PORT)" $(if $(SERVER_BENCH_WORKERS),--workers "$(SERVER_BENCH_WORKERS)") --fetch "$(BENCH_FETCH)"

server-purl-heap-benchmark:
	python3 scripts/bench-server.py "$(SERVER_BENCH_PURLS)" "$(SERVER_PURL_BENCH_OUT)" \
	  --binary "$(BENCH_BINARY)" --port "$(SERVER_BENCH_PORT)" $(if $(SERVER_BENCH_WORKERS),--workers "$(SERVER_BENCH_WORKERS)") --fetch "$(BENCH_FETCH)" --heap

# The mock hopper exercises downloads too; --data-dir would bypass the buffers
# whose residency matters to production. Results include a hashed manifest,
# verdict fingerprint, RSS samples, and per-size-class latency/throughput.
WORKER_BENCH_PATH ?= $(SERVER_BENCH_PATH)
WORKER_BENCH_OUT ?= out/worker-bench
WORKER_BENCH_WORKERS ?=
WORKER_BENCH_FETCH ?= none
WORKER_BENCH_MAX_RSS_GB ?= 0

.PHONY: bench-hopper worker-benchmark worker-heap-benchmark
bench-hopper:
	$(CARGO) build --locked --release --features bench-hopper --bin postdoc-bench-hopper

worker-benchmark: bench-hopper
	python3 scripts/bench-worker.py "$(WORKER_BENCH_PATH)" "$(WORKER_BENCH_OUT)" \
	  --binary "$(BENCH_BINARY)" $(if $(WORKER_BENCH_WORKERS),--workers "$(WORKER_BENCH_WORKERS)") --fetch "$(WORKER_BENCH_FETCH)" \
	  --max-rss-gb "$(WORKER_BENCH_MAX_RSS_GB)"

worker-heap-benchmark: bench-hopper
	python3 scripts/bench-worker.py "$(WORKER_BENCH_PATH)" "$(WORKER_BENCH_OUT)" \
	  --binary "$(BENCH_BINARY)" $(if $(WORKER_BENCH_WORKERS),--workers "$(WORKER_BENCH_WORKERS)") --fetch "$(WORKER_BENCH_FETCH)" \
	  --max-rss-gb "$(WORKER_BENCH_MAX_RSS_GB)" --heap

install: release
	$(CARGO) install --path .

# Two gates, cheapest first. `--check` (not `--all`) keeps rustfmt inside this
# package: `cargo fmt --all` also reformats local path dependencies, which would
# drag ../scan and ../isomer into postdoc's lint run. `--all-targets` puts tests
# under the same lints as the library — clippy.toml relaxes only the panic lints
# there. `--locked` fails on a stale Cargo.lock instead of quietly rewriting it,
# so a lint run can't move a pinned git dep.
lint:
	$(CARGO) fmt --check
	$(CARGO) clippy --locked --all-targets -- -D warnings

# Auto-fix what clippy and rustfmt can fix on their own; fmt last so it tidies
# any code clippy rewrote. Same target set as `lint`.
fix:
	$(CARGO) clippy --locked --fix --all-targets --allow-dirty --allow-staged
	$(CARGO) fmt

test: test-bash-scanner
	$(CARGO) test --locked --quiet

# Exercise the scanner Cargo actually resolves, including its Unicode fix.
test-bash-scanner:
	@set -e; tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
	  $(CARGO) metadata --locked --format-version 1 > "$$tmp"; \
	  scanner_src=$$(python3 -c 'import json, pathlib, sys; p = next(p for p in json.load(sys.stdin)["packages"] if p["name"] == "tree-sitter-bash"); print(pathlib.Path(p["manifest_path"]).parent / "src")' < "$$tmp"); \
	  $${CC:-cc} -O2 -I"$$scanner_src" \
	    tests/fixtures/bash-scanner-repro.c -o "$$tmp"; "$$tmp"

# Install the pre-commit gate (no path overrides + make test + make lint).
# Bypass an individual commit with `git commit --no-verify`.
install-precommit:
	cp scripts/pre-commit "$$(git rev-parse --git-dir)/hooks/pre-commit"
	chmod +x "$$(git rev-parse --git-dir)/hooks/pre-commit"
	@echo "✓ Pre-commit hook installed."

# --- Deployment --------------------------------------------------------------
#
# Four platforms, one contract: the deploy passes the hopper addresses and installs
# the distinct API and hopper credentials; the binary defaults the rest. What
# differs per platform is supervision (systemd, rc.d, launchd, NSSM) and
# the allocator tuning FreeBSD needs in its unit because it uses libc's
# jemalloc rather than the one linked into the binary.

.PHONY: worker deploy-worker deploy-server _deploy-worker _deploy-server check-hopper test-deploy rollout scanners

deploy-worker deploy-server: export POSTDOC_DEPLOY_BUILD := 1

# ClamAV is required on deploys; malcontent and GuardDog are opt-in
# (SCANNERS=clamav,malcontent,guarddog or any subset).
SCANNERS ?= clamav
_deploy: export SCANNERS := $(SCANNERS)

test-deploy:
	python3 scripts/test-deploy-deps.py
	python3 scripts/test-deploy-scanners.py
	python3 scripts/test-deploy.py
	python3 scripts/test-rollout.py
	@if command -v pwsh >/dev/null 2>&1; then pwsh -NoLogo -NoProfile -File scripts/test-deploy-windows.ps1; fi

## worker: run a worker in the foreground, as you, until Ctrl-C
##         No service, no state directory — it reads ~/.tok/hopper directly.
##         LLM= turns the interpreter off; LLM=<endpoint> points it elsewhere.
##         SCANNERS=clamav,malcontent,guarddog (or a subset) adds those scanners.
worker: check-hopper release
	@[ -r "$$HOME/.tok/hopper" ] || { \
	  echo "error: no hopper token at ~/.tok/hopper; every claim would 401" >&2; exit 1; }
	SCAN_LLM="$(LLM)" $(if $(LLM_MODEL),SCAN_LLM_MODEL="$(LLM_MODEL)",) \
	  POSTDOC_SCANNERS="$(SCANNERS)" ./target/release/$(BINARY) worker --url "$(HOPPER_URL)"

## scanners: install and start the third-party scanners postdoc can run —
##           ClamAV, malcontent, GuardDog — on this host (macOS, Linux, FreeBSD).
##           A deploy with SCANNERS= set does this itself; SCANNERS=clamav,guarddog
##           picks a subset.
scanners:
	./scripts/deploy-scanners.sh

# A deploy installs what is upstream, so it pulls first. Everything after the
# pull runs in a fresh make that reads the pulled Makefile; the copy this make
# already parsed may be stale. --ff-only stops on a checkout that has diverged
# rather than merging into it. PULL=0 skips the pull: rollout.sh passes it,
# having already fetched and reset the tree to upstream.
PULL ?= 1

## deploy-worker: pull, then install and start a worker here
## deploy-server: pull, then install and start a server here; HOPPER=none
##                disables uploads, corpus lookups and idle work.
deploy-worker deploy-server:
	@if [ "$(PULL)" != 0 ]; then git pull --ff-only; fi
	@$(MAKE) --no-print-directory _$@

_deploy-worker: check-hopper release
	@[ "$(HOPPER_URL)" != none ] || { echo "error: a worker needs a hopper; HOPPER=none is for servers" >&2; exit 1; }
	@$(MAKE) --no-print-directory _deploy MODE=worker URL="$(HOPPER_URL)" DEPLOY_NAMED="$(DEPLOY_NAMED)"

_deploy-server: check-hopper release
	@$(MAKE) --no-print-directory _deploy MODE=serve URL="$(if $(filter none,$(HOPPER_URL)),,$(HOPPER_URL))" DEPLOY_NAMED="$(DEPLOY_NAMED)"

check-hopper:
	@[ -n "$(strip $(HOPPER_URL))" ] || { \
	  echo "error: no hopper address; set HOPPER=<url>, or HOPPER=none to deploy a server without one" >&2; \
	  exit 1; }

## rollout: redeploy the fleet — hopper, then workers, then servers
##          DRY_RUN=1 prints the plan; HOSTS="a b" skips discovery
rollout:
	./scripts/rollout.sh

_deploy: export LLM := $(LLM)
_deploy: export LLM_MODEL := $(LLM_MODEL)
_deploy: export HOPPER_REPLICA := $(HOPPER_REPLICA)
_deploy: export DEPLOY_NAMED := $(DEPLOY_NAMED)
_deploy:
	@case "$$(uname -s)" in \
	  Linux)   ./scripts/deploy.sh "$(MODE)" "$(URL)" "target/release/$(BINARY)" ;; \
	  FreeBSD) ./scripts/deploy-freebsd.sh "$(MODE)" "$(URL)" "target/release/$(BINARY)" ;; \
	  Darwin)  ./scripts/deploy-macos.sh "$(MODE)" "$(URL)" "target/release/$(BINARY)" ;; \
	  MINGW*|MSYS*|CYGWIN*) \
	           if command -v pwsh >/dev/null 2>&1; then ps=pwsh; else ps=powershell; fi; \
	           "$$ps" -NoProfile -ExecutionPolicy Bypass \
	             -File scripts/deploy-windows.ps1 -Mode "$(MODE)" -Url "$(URL)" ;; \
	  *) echo "error: no deploy path for $$(uname -s); supported: Linux, FreeBSD, macOS, Windows" >&2; \
	     exit 1 ;; \
	esac

clean:
	$(CARGO) clean

help:
	@echo "postdoc targets:"
	@echo "  build     debug build (optimized dependencies)"
	@echo "  release   optimized build; profile-guided once pgo-train has run (PGO=0 to ignore the profile)"
	@echo "  pgo-train train the PGO profile on the rules testdata (slow)"
	@echo "  quick     optimized build, no LTO — fast to link"
	@echo "  install   cargo install to ~/.cargo/bin"
	@echo "  lint      rustfmt --check + clippy with warnings denied"
	@echo "  fix       auto-fix clippy + rustfmt"
	@echo "  test      run the test suite"
	@echo "  test-deploy  check runtime prerequisite installation with mock package managers"
	@echo "  install-precommit  gate commits on lint + test"
	@echo "  worker         run a worker in the foreground (URL= overrides HOPPER)"
	@echo "  server-benchmark / server-heap-benchmark   HTTP corpus benchmark (SERVER_BENCH_PATH= dir or PURL file)"
	@echo "  server-purl-benchmark / server-purl-heap-benchmark   HTTP PURL benchmark (SERVER_BENCH_PURLS=)"
	@echo "  worker-benchmark / worker-heap-benchmark   local hopper benchmark (WORKER_BENCH_PATH=)"
	@echo "  deploy-worker  git pull, then install + start a worker here (PULL=0 skips the pull)"
	@echo "  deploy-server  git pull, then install + start a server here (PULL=0 skips the pull)"
	@echo "  rollout        redeploy the fleet (DRY_RUN=1 to preview)"
	@echo "  clean     cargo clean"
