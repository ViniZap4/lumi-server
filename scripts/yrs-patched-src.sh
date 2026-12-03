#!/bin/sh
# Exports the y-crdt submodule into a build directory and applies the
# lumi patches to it (patches/yrs/*.patch, in name order).
#
# Usage: scripts/yrs-patched-src.sh <y-crdt dir> <build dir>
#   e.g. scripts/yrs-patched-src.sh third_party/y-crdt third_party/y-crdt-patched
#
# Why a copy: third_party/y-crdt stays a clean checkout of upstream
# (v0.26.0), so `git status` never shows it modified and a submodule bump
# is just a pointer change. The build dir is gitignored and dockerignored;
# its target/ is kept between runs, so cargo only rebuilds what changed.
# assets/ (benchmark and compatibility data for yrs' own tests, ~38 MB) is
# not copied: `cargo test -p yrs` in the copy needs the submodule instead.
#
# A patch that no longer applies (after a y-crdt bump) fails the build with
# its name; refresh or drop it as patches/yrs/README.md describes.
set -eu

src=${1:?usage: yrs-patched-src.sh <y-crdt dir> <build dir>}
dest=${2:?usage: yrs-patched-src.sh <y-crdt dir> <build dir>}
root=$(cd "$(dirname "$0")/.." && pwd)

[ -f "$src/Cargo.toml" ] || {
  echo "yrs-patched-src: $src/Cargo.toml missing (run: git submodule update --init --recursive)" >&2
  exit 1
}

mkdir -p "$dest"
src=$(cd "$src" && pwd)
dest=$(cd "$dest" && pwd)
case "$dest" in "$src" | "$src"/*) echo "yrs-patched-src: build dir must be outside $src" >&2; exit 1 ;; esac

# Fresh sources every run, cargo's target/ kept. COPYFILE_DISABLE stops
# macOS tar from adding AppleDouble (._*) files.
export COPYFILE_DISABLE=1
find "$dest" -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +
(cd "$src" && tar -cf - --exclude=./target --exclude=./.git --exclude=./assets .) | (cd "$dest" && tar -xf -)

# git apply works as a plain `patch -p1` outside a repository. The build
# dir may sit inside the server checkout, so stop repository discovery at
# its parent (otherwise git would resolve paths against the server repo).
n=0
for p in "$root"/patches/yrs/*.patch; do
  [ -f "$p" ] || continue
  if ! (cd "$dest" && GIT_CEILING_DIRECTORIES=$(dirname "$dest") git apply --check "$p" 2>/dev/null); then
    echo "yrs-patched-src: $(basename "$p") does not apply to $src; refresh it (patches/yrs/README.md)" >&2
    (cd "$dest" && GIT_CEILING_DIRECTORIES=$(dirname "$dest") git apply --check "$p") || true
    exit 1
  fi
  (cd "$dest" && GIT_CEILING_DIRECTORIES=$(dirname "$dest") git apply "$p")
  n=$((n + 1))
done
echo "yrs-patched-src: $dest ready ($n patches applied)"
