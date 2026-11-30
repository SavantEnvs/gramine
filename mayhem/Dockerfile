# syntax=docker/dockerfile:1.7
#
# Commit-image Dockerfile (SMALL form, PREFERRED) — builds ON TOP of the org C/C++ base
# image (ghcr.io/savantenvs/base). The base already provides debian + clang/llvm +
# libFuzzer/afl++ + the identities + the build-contract ENV, so this only adds the
# per-commit build (built on top of the prebuilt base, rather than building the toolchain in-image).
#
# Build (from the repo root):
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile \
#       --build-arg COMMIT=$(git rev-parse HEAD) \
#       [--build-arg SOURCE_DATE_EPOCH=$(date +%s)] \
#       -t mytag .

# The org base, pinned to a fixed DATE-tagged base (YYYYMMDD; shared by all integrations
# minted against it). Use the current dated tag; pin by digest in production: ...base@sha256:<digest>.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
# SOURCE_DATE_EPOCH stays an ARG (available to build.sh); do NOT bake it as an ENV — an
# empty value breaks clang ("must be a non-negative decimal integer") both here and for
# any in-image rebuild. build.sh unsets it when empty.
ARG SOURCE_DATE_EPOCH

# Sanitizer override: the base exports SANITIZER_FLAGS (ASan+UBSan, halting) as the default.
# To change it for a build (e.g. ASan-only, or add MSan): --build-arg SANITIZER_FLAGS="...".
# Declare it WITHOUT a default (no '='): an undefaulted ARG lets the base ENV flow through to
# build.sh when not passed, and an explicit --build-arg overrides it. (An empty default — `=` —
# would instead shadow the base ENV and silently wipe the sanitizers.)
ARG SANITIZER_FLAGS
# Coverage (optional, off by default): instrument the TEST build to measure how much of the project
# the suite exercises — --build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping".
# Empty by default (no effect on the normal oracle build); build.sh appends it to the test build only.
ARG COVERAGE_FLAGS=
# Build parallelism (optional). build.sh falls back to nproc when unset: --build-arg MAYHEM_JOBS=8
ARG MAYHEM_JOBS=

# If mayhem/build.sh needs EXTRA apt packages, install them as root before the build
# (re-pin to SOURCE_DATE_EPOCH first for reproducibility — repro-sources-list.sh ships
# in the base):
#   USER root
#   RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
#       apt-get update && apt-get install -yq --no-install-recommends <pkgs> \
#    && rm -rf /var/lib/apt/lists/*
#   USER mayhem

# Gramine's meson build fetches tomlc99, uthash and mbedtls as wraps (subprojects/*.wrap). All three are pre-fetched
# here from the same pinned URLs + sha256 the wrap files name, into /opt/toolchains/deps/<name>/src
# (SPEC §6.2 item 19). They are source-only: build.sh applies Gramine's subprojects/packagefiles
# patches and compiles them into the harnesses, as meson does (mbedtls: headers only, for crypto.h
# in the SGX enclave_framework.c build).
USER root
ARG TOMLC99_COMMIT=208203af46bdbdb29ba199660ed78d09c220b6c5
ARG TOMLC99_SHA256=7313913fde1ac0b0a31a34e4fc8e1048c0cb1b0813e7da24a44b4cc3c80f0e89
ARG UTHASH_VER=2.1.0
ARG UTHASH_SHA256=152ccd8e64d0f495377232e3964d06c7ec8bb8c3fbd3217f8a5702614f9a669e
ARG MBEDTLS_VER=3.6.3
ARG MBEDTLS_SHA256=64cd73842cdc05e101172f7b437c65e7312e476206e1dbfd644433d11bc56327
RUN set -eux; \
    d=/opt/toolchains/deps/tomlc99-208203af46bd; mkdir -p "$d/src"; \
    curl -fsSL -o /tmp/toml.tgz https://github.com/cktan/tomlc99/archive/${TOMLC99_COMMIT}.tar.gz; \
    echo "${TOMLC99_SHA256}  /tmp/toml.tgz" | sha256sum -c -; \
    tar -xzf /tmp/toml.tgz --strip-components=1 -C "$d/src"; \
    d=/opt/toolchains/deps/uthash-${UTHASH_VER}; mkdir -p "$d/src"; \
    curl -fsSL -o /tmp/uthash.tgz https://github.com/troydhanson/uthash/archive/v${UTHASH_VER}.tar.gz; \
    echo "${UTHASH_SHA256}  /tmp/uthash.tgz" | sha256sum -c -; \
    tar -xzf /tmp/uthash.tgz --strip-components=1 -C "$d/src"; \
    d=/opt/toolchains/deps/mbedtls-${MBEDTLS_VER}; mkdir -p "$d/src"; \
    curl -fsSL -o /tmp/mbedtls.tbz \
      https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VER}/mbedtls-${MBEDTLS_VER}.tar.bz2; \
    echo "${MBEDTLS_SHA256}  /tmp/mbedtls.tbz" | sha256sum -c -; \
    tar -xjf /tmp/mbedtls.tbz --strip-components=1 -C "$d/src"; \
    rm -f /tmp/toml.tgz /tmp/uthash.tgz /tmp/mbedtls.tbz; \
    chown -R root:root /opt/toolchains/deps; chmod -R a+rX,go-w /opt/toolchains/deps
USER mayhem

# Source enters from the build CONTEXT (the CI checkout): the FULL repo (incl. .git
# history) is copied to /mayhem as `mayhem`; build.sh builds in place.
USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

# Anything a Dockerfile step materializes into the tree (downloaded fixtures, generated headers,
# vendored deps) MUST be committed or (re)created by build.sh: rlenv's patch grader runs
# `git clean -ffdX` before every graded build, so a gitignored, untracked file is gone by then and
# every honest patch scores zero (SPEC §6.2 item 16; verify-repo.sh checks it).
#
# OPTIONAL compile-cache pre-fill (SPEC §6.2 item 18). Bases minted with /opt/mayhem/ccache/prefill
# run the build under rlenv's pinned ccache, so the patch grader's first (otherwise cold) rebuild is
# warm — this is what keeps large C/C++ targets inside the build time limit. Older bases fall back to
# the plain build; a missing or stale pre-fill only costs a cold cache. Never enable ccache in
# build.sh or via ENV/PATH, and keep the compiler resolving by name (CC=clang) or nothing is cached.
RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

# Run the project's functional tests at build time IF the repo ships them (mayhem/test.sh is
# optional — omit it only when the repo has no tests meaningful for RL). A failing suite fails the
# image build, so the commit image is guaranteed to build AND pass its own tests.
RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
