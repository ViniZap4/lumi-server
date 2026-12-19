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
#   go/kindstyle/*.go (non-test) -> internal/specops/kindstyle/ (the one
#                                   import of lumi-spec go/ops rewritten to
#                                   internal/specops/ops)
#   vectors/kindstyle/tone.cases.json -> internal/specops/testdata/kindstyle/
#   go/events/*.go (non-test)    -> internal/specops/events/ (webhook
#                                   signatures, docs/SPEC-EVENTS.md §4)
#   vectors/events/signature.json -> internal/specops/testdata/events/
#   go/fedfiles/*.go (non-test)  -> internal/specops/fedfiles/ (attachments
#                                   in federation, SPEC-ENTERPRISE §14.8;
#                                   the go/ops import rewritten as above)
#   vectors/fedfiles/*.json      -> internal/specops/testdata/fedfiles/
# and the spec commit is recorded in internal/specops/SPEC_COMMIT.
# internal/specops/sync_test.go fails when the copy drifts from a spec
# checkout next to the server (../spec in the umbrella, or $LUMI_SPEC_DIR).
#
# Usage: scripts/sync-spec.sh [SPEC_DIR]   (default: $LUMI_SPEC_DIR or ../spec)
set -eu

spec=${1:-${LUMI_SPEC_DIR:-../spec}}
dst=internal/specops
[ -f "$spec/ops/registry.json" ] || { echo "sync-spec: no lumi-spec checkout at $spec" >&2; exit 1; }

rm -f "$dst"/ops/*.go "$dst"/kindstyle/*.go "$dst"/events/*.go "$dst"/fedfiles/*.go "$dst"/testdata/vectors/*.json "$dst"/testdata/projects2/*.json "$dst"/testdata/kindstyle/*.json "$dst"/testdata/events/*.json "$dst"/testdata/fedfiles/*.json
mkdir -p "$dst/ops" "$dst/kindstyle" "$dst/events" "$dst/fedfiles" "$dst/testdata/vectors" "$dst/testdata/projects2" "$dst/testdata/kindstyle" "$dst/testdata/events" "$dst/testdata/fedfiles"
for f in "$spec"/go/ops/*.go; do
  case "$f" in *_test.go) continue ;; esac
  cp "$f" "$dst/ops/"
done
for f in "$spec"/go/kindstyle/*.go; do
  case "$f" in *_test.go) continue ;; esac
  sed 's#"github.com/ViniZap4/lumi-spec/go/ops"#"github.com/ViniZap4/lumi-server/internal/specops/ops"#' "$f" > "$dst/kindstyle/$(basename "$f")"
done
for f in "$spec"/go/events/*.go; do
  case "$f" in *_test.go) continue ;; esac
  cp "$f" "$dst/events/"
done
cp "$spec/vectors/events/signature.json" "$dst/testdata/events/"
for f in "$spec"/go/fedfiles/*.go; do
  case "$f" in *_test.go) continue ;; esac
  sed 's#"github.com/ViniZap4/lumi-spec/go/ops"#"github.com/ViniZap4/lumi-server/internal/specops/ops"#' "$f" > "$dst/fedfiles/$(basename "$f")"
done
cp "$spec"/vectors/fedfiles/*.json "$dst/testdata/fedfiles/"
cp "$spec/ops/registry.json" "$dst/registry.json"
cp "$spec/vectors/kindstyle/tone.cases.json" "$dst/testdata/kindstyle/"
cp "$spec"/ops/vectors/*.json "$dst/testdata/vectors/"
cp "$spec"/vectors/projects2/*.json "$dst/testdata/projects2/"
commit=$(cd "$spec" && git rev-parse HEAD 2>/dev/null || echo unknown)
echo "$commit" > "$dst/SPEC_COMMIT"
echo "sync-spec: vendored lumi-spec $commit"
