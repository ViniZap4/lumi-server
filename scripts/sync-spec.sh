#!/bin/sh
# Vendors the lumi-spec ops layer into internal/specops (SPEC-OPS §2).
#
# The server builds standalone (its Gitea CI and the production image use
# only this repo as the build context; the deploy workflow does not even
# check out the spec submodule), so it cannot `replace` the lumi-spec Go
# module with ../spec/go. The pieces it needs are copied byte for byte:
#   go/ops/*.go (non-test)       -> internal/specops/ops/
#   ops/registry.json            -> internal/specops/registry.json
#   ops/vectors/*.json           -> internal/specops/testdata/vectors/
#   vectors/projects2/*.json     -> internal/specops/testdata/projects2/
# and the spec commit is recorded in internal/specops/SPEC_COMMIT.
# internal/specops/sync_test.go fails when the copy drifts from a spec
# checkout next to the server (../spec in the umbrella, or $LUMI_SPEC_DIR).
#
# Usage: scripts/sync-spec.sh [SPEC_DIR]   (default: $LUMI_SPEC_DIR or ../spec)
set -eu

spec=${1:-${LUMI_SPEC_DIR:-../spec}}
dst=internal/specops
[ -f "$spec/ops/registry.json" ] || { echo "sync-spec: no lumi-spec checkout at $spec" >&2; exit 1; }

rm -f "$dst"/ops/*.go "$dst"/testdata/vectors/*.json "$dst"/testdata/projects2/*.json
mkdir -p "$dst/ops" "$dst/testdata/vectors" "$dst/testdata/projects2"
for f in "$spec"/go/ops/*.go; do
  case "$f" in *_test.go) continue ;; esac
  cp "$f" "$dst/ops/"
done
cp "$spec/ops/registry.json" "$dst/registry.json"
cp "$spec"/ops/vectors/*.json "$dst/testdata/vectors/"
cp "$spec"/vectors/projects2/*.json "$dst/testdata/projects2/"
commit=$(cd "$spec" && git rev-parse HEAD 2>/dev/null || echo unknown)
echo "$commit" > "$dst/SPEC_COMMIT"
echo "sync-spec: vendored lumi-spec $commit"
