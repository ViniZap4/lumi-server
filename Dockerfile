# syntax=docker/dockerfile:1.29.0
#
# Multi-stage build for lumi-server v2.
#
# Phase 2+ requires cgo (yrs/yffi for the CRDT engine):
#   1. `yrs` stage: libyrs.a built by a pinned official Rust image from
#      third_party/y-crdt plus lumi's fixes (patches/yrs, applied to a copy
#      by scripts/yrs-patched-src.sh, as `make libyrs` does). It only depends
#      on those, so Docker reuses it when only Go code changes. (Replaces
#      `curl sh.rustup.rs | sh` with a floating "stable".)
#   2. `builder` stage: Go links the static lib (same steps as `make libyrs`).
#   3. Runtime: distroless/cc (glibc + libgcc_s: libyrs is Rust and needs
#      libgcc_s.so.1 for unwinding; distroless/base lacks it), pinned by digest. Ships migrations/ (LUMI_MIGRATIONS_DIR) so
#      LUMI_AUTO_MIGRATE=true and `lumi-server migrate up` work in the
#      container, and /vaults owned by nonroot (65532) so a fresh named
#      volume inherits a writable owner.
# Both build images are bookworm (same glibc), so the .a links cleanly.
# Note: since Go 1.26.x cmd/go rejects archives in #cgo LDFLAGS that carry
# LLVM bitcode sections, and the Rust std objects inside libyrs.a ship with
# embedded bitcode, so the yrs stage strips it (scripts/strip-lto.sh).

# ---- yrs (y-crdt) ----------------------------------------------------------
FROM rust:1.100.0-bookworm AS yrs
WORKDIR /src
COPY third_party/y-crdt ./third_party/y-crdt
COPY patches/yrs ./patches/yrs
COPY scripts/strip-lto.sh scripts/yrs-patched-src.sh ./scripts/
RUN sh scripts/yrs-patched-src.sh third_party/y-crdt third_party/y-crdt-patched \
    && cargo build --release --locked -p yffi --manifest-path third_party/y-crdt-patched/Cargo.toml \
    && rustup component add llvm-tools \
    && sh scripts/strip-lto.sh third_party/y-crdt-patched/target/release/libyrs.a

# ---- Go build --------------------------------------------------------------
FROM golang:1.26.11-bookworm AS builder
WORKDIR /src

# Pre-fetch Go deps for a stable cache layer.
COPY go.mod go.sum ./
RUN go mod download

# third_party/y-crdt is a submodule on the host; run
# `git submodule update --init --recursive` before `docker build`.
COPY . .

# Same result as `make libyrs`, with the archive from the yrs stage.
COPY --from=yrs /src/third_party/y-crdt-patched/target/release/libyrs.a internal/crdt/lib/libyrs.a
COPY --from=yrs /src/third_party/y-crdt-patched/tests-ffi/include/libyrs.h internal/crdt/include/libyrs.h
RUN sed -i -E \
        -e 's|^typedef YDoc YDoc;|/* typedef YDoc YDoc; — removed for cgo */|' \
        -e 's|^typedef Branch Branch;|/* typedef Branch Branch; — removed for cgo */|' \
        -e 's|^typedef YSubscription YSubscription;|/* typedef YSubscription YSubscription; — removed for cgo */|' \
        internal/crdt/include/libyrs.h

# Build the server with cgo enabled. Strip + trimpath for size.
RUN CGO_ENABLED=1 go build \
        -trimpath \
        -ldflags="-s -w" \
        -o /out/lumi-server \
        ./cmd/lumi-server \
    && mkdir -p /out/vaults

# ---- Runtime ---------------------------------------------------------------
# distroless/cc-debian12:nonroot as of 2026-11-22.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=builder /out/lumi-server /lumi-server
COPY --from=builder /src/migrations /migrations
COPY --from=builder --chown=65532:65532 /out/vaults /vaults

ENV LUMI_ROOT=/vaults \
    LUMI_PORT=8080 \
    LUMI_MIGRATIONS_DIR=/migrations

EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/lumi-server"]
