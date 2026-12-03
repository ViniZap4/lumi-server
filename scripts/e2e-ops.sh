#!/usr/bin/env bash
# scripts/e2e-ops.sh — end-to-end of the operations layer (docs/SPEC-OPS.md
# in the umbrella): the server executor (POST /api/vaults/:vault/ops,
# changesets, revert) driven by the real `lumi` CLI binary (lumi-cli/1),
# plus a live read-only Yjs peer (scripts/e2e/wswatch) that must see an
# op land as an ordinary remote update.
#
# What runs:
#   - Postgres 16 in Docker (one throwaway container), the server as a
#     native binary (cgo libyrs, like `make run`), auto-migrated, with a
#     bootstrap admin;
#   - a book with a board and a markdown note (tasks, headings);
#   - the CLI with HOME/XDG in a temp dir (never the real ~/.config/lumi),
#     signed in with `lumi login`, the book bound by `lumi books refresh`.
#
# Checks (each prints PASS/FAIL; the script exits 1 on any FAIL):
#   op --list · read · outline · board · card move (seen live over WS) ·
#   task toggle · append · search · a 207 partial failure · --dry-run ·
#   idempotent replay (same key → Idempotent-Replayed, applied once; other
#   body → idempotency_mismatch) · changes · undo · undo after drift
#   (exit 5) · stale address (exit 5) · unknown note (exit 4) · invalid
#   args before the network (exit 2) · a Viewer writing (exit 8) · a
#   stranger to the book (exit 8) · note.move rewriting inbound and own
#   links, undone in one step · links.convert · note.create refusing
#   .canvas · session client kind `tui` and op:tui origins in the update
#   log and changesets.
#
# Requires: docker (colima is fine), go (GOTOOLCHAIN go1.26.11 is used for
# the server), curl, jq, the libyrs static library (`make libyrs`), and a
# lumi-tui checkout (default ../tui-client, i.e. the umbrella layout).
#
# Usage (from the lumi-server repo root):
#   bash scripts/e2e-ops.sh
# Env:
#   LUMI_TUI_DIR    lumi-tui checkout (default ../tui-client)
#   LUMI_SPEC_DIR   when set, the CLI is built against this lumi-spec
#                   checkout through a temporary modfile (go.mod untouched)
#   E2E_PORT        server port (default 18080)
#   E2E_PG_PORT     Postgres host port (default 55432)
#   E2E_KEEP=1      keep the temp dir (logs, HOME) and the container
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TUI_DIR=$(cd "${LUMI_TUI_DIR:-$ROOT/../tui-client}" && pwd)
PORT=${E2E_PORT:-18080}
PG_PORT=${E2E_PG_PORT:-55432}
PG_NAME=lumi-e2e-ops-pg
WORK=$(mktemp -d "${TMPDIR:-/tmp}/lumi-e2e-ops.XXXXXX")
URL="http://127.0.0.1:$PORT"
ADMIN_PW='e2e-Admin-pass-1'
VIEWER_PW='e2e-Viewer-pass-1'
FAILS=0

cleanup() {
  local rc=$?
  [[ -n "${WATCH_PID:-}" ]] && kill "$WATCH_PID" 2>/dev/null || true
  if [[ -n "${SERVER_PID:-}" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [[ "${E2E_KEEP:-}" == 1 ]]; then
    echo "kept: $WORK (container $PG_NAME)"
  else
    docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
    rm -rf "$WORK"
  fi
  exit "$rc"
}
trap cleanup EXIT

say() { printf '\n=== %s\n' "$*"; }
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
# expect <name> <want> <got>
expect() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (want $2, got $3)"; fi; }

# ---- build ------------------------------------------------------------------
say "build"
(cd "$ROOT" && GOTOOLCHAIN=go1.26.11 go build -o "$WORK/lumi-server" ./cmd/lumi-server)
(cd "$ROOT" && GOTOOLCHAIN=go1.26.11 go build -o "$WORK/wswatch" ./scripts/e2e/wswatch)
if [[ -n "${LUMI_SPEC_DIR:-}" ]]; then
  spec=$(cd "$LUMI_SPEC_DIR" && pwd)
  cp "$TUI_DIR/go.mod" "$WORK/tui.mod"
  cp "$TUI_DIR/go.sum" "$WORK/tui.sum"
  echo "replace github.com/ViniZap4/lumi-spec/go => $spec/go" >>"$WORK/tui.mod"
  (cd "$TUI_DIR" && GOFLAGS="-modfile=$WORK/tui.mod" CGO_ENABLED=0 go build -o "$WORK/lumi" .)
else
  (cd "$TUI_DIR" && CGO_ENABLED=0 go build -o "$WORK/lumi" .)
fi
echo "built server, wswatch and lumi in $WORK"

# ---- postgres + server ---------------------------------------------------------
say "postgres 16 + server"
docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
docker run -d --name "$PG_NAME" -e POSTGRES_USER=lumi -e POSTGRES_PASSWORD=lumi -e POSTGRES_DB=lumi \
  -p "127.0.0.1:$PG_PORT:5432" postgres:16-alpine >/dev/null
for _ in $(seq 1 60); do
  docker exec "$PG_NAME" pg_isready -U lumi -d lumi >/dev/null 2>&1 && break
  sleep 1
done
psql() { docker exec -i "$PG_NAME" psql -U lumi -d lumi -At -c "$1"; }

mkdir -p "$WORK/root"
(cd "$ROOT" && \
  LUMI_DATABASE_URL="postgres://lumi:lumi@127.0.0.1:$PG_PORT/lumi?sslmode=disable" \
  LUMI_ROOT="$WORK/root" LUMI_AUTO_MIGRATE=true LUMI_REQUIRE_TLS=false \
  LUMI_ADMIN_USERNAME=admin LUMI_ADMIN_PASSWORD="$ADMIN_PW" \
  LUMI_BIND_ADDR=127.0.0.1 LUMI_PORT="$PORT" LUMI_LOG_FORMAT=console LUMI_LOG_LEVEL=warn \
  exec "$WORK/lumi-server" >"$WORK/server.log" 2>&1) &
SERVER_PID=$!
for _ in $(seq 1 60); do
  curl -sf "$URL/readyz" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -sf "$URL/readyz" >/dev/null || { echo "server did not start:"; tail -30 "$WORK/server.log"; exit 1; }
echo "server up on $URL"

api() { # api METHOD PATH TOKEN [BODY]
  curl -sS -X "$1" "$URL$2" -H "X-Lumi-Token: $3" -H 'Content-Type: application/json' ${4:+-d "$4"}
}

# ---- fixture: book, board, markdown note, viewer --------------------------------
say "fixture"
ATOK=$(curl -sf -X POST "$URL/api/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" | jq -r .token)
VID=$(api POST /api/vaults "$ATOK" '{"name":"E2E","slug":"e2e"}' | jq -r .id)
BOARD_BODY=$'## A fazer\n\n- [ ] escrever\n- [ ] revisar\n\n## Feito\n\n**Complete**\n\n'
TASKS_BODY=$'# Tarefas\n\n## Hoje\n\n- [ ] comprar pão\n- [ ] ligar para Ana\n\n## Depois\n\n- [ ] ler\n'
BOARD=$(api POST "/api/vaults/$VID/notes" "$ATOK" "$(jq -n --arg b "$BOARD_BODY" '{title:"Quadro",body:$b,frontmatter:{"kanban-plugin":"board"}}')")
TASKS=$(api POST "/api/vaults/$VID/notes" "$ATOK" "$(jq -n --arg b "$TASKS_BODY" '{title:"Tarefas",body:$b}')")
BOARD_ID=$(jq -r .id <<<"$BOARD"); BOARD_PATH=$(jq -r .path <<<"$BOARD")
TASKS_ID=$(jq -r .id <<<"$TASKS"); TASKS_PATH=$(jq -r .path <<<"$TASKS")
echo "vault $VID; board $BOARD_ID ($BOARD_PATH); note $TASKS_ID ($TASKS_PATH)"
VIEWER_ROLE=$(api GET "/api/vaults/$VID/roles" "$ATOK" | jq -r '.roles[] | select(.name=="Viewer") | .id')
EXPIRES=$(date -u -v+1H '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -d '+1 hour' '+%Y-%m-%dT%H:%M:%SZ')
INV=$(api POST "/api/vaults/$VID/invites" "$ATOK" "{\"role_id\":\"$VIEWER_ROLE\",\"max_uses\":1,\"expires_at\":\"$EXPIRES\"}" | jq -r .token)
curl -sf -X POST "$URL/api/invites/$INV/accept" -H 'Content-Type: application/json' -d "{\"username\":\"vera\",\"password\":\"$VIEWER_PW\",\"display_name\":\"Vera\",\"consent\":{\"tos_version\":\"default\",\"privacy_version\":\"default\",\"accepted_at\":\"$(date -u '+%Y-%m-%dT%H:%M:%SZ')\"}}" >/dev/null
# A user outside the book (registered through an invite to a second book).
VID2=$(api POST /api/vaults "$ATOK" '{"name":"Outro","slug":"outro"}' | jq -r .id)
ROLE2=$(api GET "/api/vaults/$VID2/roles" "$ATOK" | jq -r '.roles[] | select(.name=="Editor") | .id')
INV2=$(api POST "/api/vaults/$VID2/invites" "$ATOK" "{\"role_id\":\"$ROLE2\",\"max_uses\":1,\"expires_at\":\"$EXPIRES\"}" | jq -r .token)
STOK=$(curl -sf -X POST "$URL/api/invites/$INV2/accept" -H 'Content-Type: application/json' -d "{\"username\":\"sam\",\"password\":\"$VIEWER_PW\",\"display_name\":\"Sam\",\"consent\":{\"tos_version\":\"default\",\"privacy_version\":\"default\",\"accepted_at\":\"$(date -u '+%Y-%m-%dT%H:%M:%SZ')\"}}" | jq -r .token)
echo "viewer vera, stranger sam"

# ---- the CLI ------------------------------------------------------------------
mkhome() { mkdir -p "$WORK/$1/.config" "$WORK/$1/.cache"; }
# lumi HOME ARGS… → stdout to $OUT, stderr to $ERR, exit code to $RC
run() {
  local home=$WORK/$1; shift
  set +e
  OUT=$(HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" "$WORK/lumi" "$@" 2>"$WORK/stderr")
  RC=$?
  set -e
  ERR=$(cat "$WORK/stderr")
}

say "lumi login + books refresh"
mkhome ana
set +e
printf 'admin\n%s\n' "$ADMIN_PW" | HOME="$WORK/ana" XDG_CONFIG_HOME="$WORK/ana/.config" XDG_CACHE_HOME="$WORK/ana/.cache" "$WORK/lumi" login "$URL" >/dev/null 2>"$WORK/stderr"
RC=$?
set -e
expect "lumi login" 0 "$RC"
run ana books refresh
expect "lumi books refresh" 0 "$RC"
run ana books list
grep -q E2E <<<"$OUT" && pass "book E2E is bound" || fail "book E2E missing: $OUT"
expect "the login session declared client tui" 1 "$(psql "select count(*) from sessions where client='tui'")"

say "op --list"
run ana op --list --json
expect "op --list exit" 0 "$RC"
expect "op --list has the 48 ops" 48 "$(jq '.data.ops | length' <<<"$OUT")"

say "read / outline / board"
run ana read "E2E/$TASKS_PATH" --json
expect "read exit" 0 "$RC"
expect "read text" true "$(jq --arg t "$TASKS_BODY" '.data.results[0].result.text == $t' <<<"$OUT")"
run ana read "E2E/${TASKS_PATH%.md}" --lines 3-5
expect "read --lines (human, no .md)" $'## Hoje\n\n- [ ] comprar pão' "$OUT"
run ana outline "E2E/$TASKS_PATH" --json
expect "outline exit" 0 "$RC"
expect "outline headings" "Tarefas,Hoje,Depois" "$(jq -r '[.data.results[0].result.headings[].text] | join(",")' <<<"$OUT")"
TASK_ADDR=$(jq -c '.data.results[0].result.tasks[] | select(.text=="comprar pão") | .addr' <<<"$OUT")
run ana board "E2E/$BOARD_PATH" --json
expect "board exit" 0 "$RC"
expect "board lanes" "A fazer,Feito" "$(jq -r '[.data.results[0].result.lanes[].title] | join(",")' <<<"$OUT")"
CARD_ADDR=$(jq -c '.data.results[0].result.lanes[0].cards[] | select(.text=="escrever") | .addr' <<<"$OUT")
run ana board "E2E/$BOARD_PATH"
grep -q '## A fazer (2)' <<<"$OUT" && pass "board human output" || fail "board human: $OUT"

say "--dry-run"
run ana card move "E2E/$BOARD_PATH" --card "$CARD_ADDR" --to-lane Feito --dry-run --json
expect "dry-run exit" 0 "$RC"
expect "dry-run returns edits" true "$(jq '.data.results[0].edits | length > 0' <<<"$OUT")"
expect "dry-run has no changeset" null "$(jq '.data.changeset_id' <<<"$OUT")"
run ana read "E2E/$BOARD_PATH" --json
expect "dry-run applied nothing" true "$(jq --arg t "$BOARD_BODY" '.data.results[0].result.text == $t' <<<"$OUT")"

say "card move, observed live by a WS peer"
"$WORK/wswatch" -server "$URL" -token "$ATOK" -vault "$VID" -note "$BOARD_ID" \
  -want $'**Complete**\n- [x] escrever' -ready "$WORK/ws-ready" -timeout 30s >"$WORK/ws.log" 2>&1 &
WATCH_PID=$!
for _ in $(seq 1 50); do [[ -f "$WORK/ws-ready" ]] && break; sleep 0.2; done
[[ -f "$WORK/ws-ready" ]] && pass "WS peer synced (read ticket, joined empty)" || fail "WS peer never synced: $(cat "$WORK/ws.log")"
run ana card move "E2E/$BOARD_PATH" --card "$CARD_ADDR" --to-lane Feito --json
expect "card move exit" 0 "$RC"
CS_MOVE=$(jq -r '.data.changeset_id' <<<"$OUT")
[[ "$CS_MOVE" == cs_* ]] && pass "card move changeset $CS_MOVE" || fail "card move changeset: $OUT"
set +e; wait "$WATCH_PID"; WRC=$?; set -e; WATCH_PID=
expect "WS peer saw the op as a live update" 0 "$WRC"
cat "$WORK/ws.log"
run ana card move "E2E/$BOARD_PATH" --card "$CARD_ADDR" --to-lane Feito --json
expect "stale card address exits 5" 5 "$RC"
expect "stale address code" stale_address "$(jq -r .error.code <<<"$OUT")"
expect "stale address carries details.fresh" true "$(jq '.error.details.fresh != null' <<<"$OUT")"

say "task toggle / append / search"
run ana task toggle "E2E/$TASKS_PATH" --task "$TASK_ADDR" --json
expect "task toggle exit" 0 "$RC"
run ana append "E2E/$TASKS_PATH" "nota do e2e" --heading Hoje --json
expect "append exit" 0 "$RC"
CS_APPEND=$(jq -r '.data.changeset_id' <<<"$OUT")
run ana read "E2E/$TASKS_PATH" --json
TXT=$(jq -j '.data.results[0].result.text' <<<"$OUT")
grep -q -- '- \[x\] comprar pão' <<<"$TXT" && pass "task checked" || fail "task not checked: $TXT"
grep -q 'ligar para Ana

nota do e2e

## Depois' <<<"$TXT" && pass "appended at the end of ## Hoje" || fail "append placement: $TXT"
run ana search "nota do e2e" --book E2E --json
expect "search exit" 0 "$RC"
expect "search hit" "$TASKS_PATH" "$(jq -r '.data.results[0].result.hits[0].path' <<<"$OUT")"
run ana search escrever --book E2E
grep -q "$BOARD_PATH:" <<<"$OUT" && pass "search human output" || fail "search human: $OUT"
run ana search tarefas --mode title --book E2E --json
expect "search by title" "$TASKS_ID" "$(jq -r '.data.results[0].result.hits[0].note' <<<"$OUT")"

say "errors before and at the server"
run ana task toggle "E2E/$TASKS_PATH" --task '"nope"' --json
expect "invalid args exit 2 (no network)" 2 "$RC"
run ana read E2E/nao-existe --json
expect "unknown note exit 4" 4 "$RC"

say "207 partial failure (two notes, the second stale)"
R=$(curl -sS -o "$WORK/207.json" -w '%{http_code}' -X POST "$URL/api/vaults/$VID/ops" -H "X-Lumi-Token: $ATOK" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg t "$TASKS_ID" --arg b "$BOARD_ID" --argjson c "$CARD_ADDR" \
    '{ops:[{op:"note.append",note:$t,args:{text:"parcial"}},{op:"card.toggle",note:$b,args:{card:$c}}]}')")
expect "207 status" 207 "$R"
expect "207 results" "true,stale_address" "$(jq -r '[.results[] | if .ok then "true" else .error.code end] | join(",")' "$WORK/207.json")"
expect "207 has a changeset" true "$(jq '.changeset_id | startswith("cs_")' "$WORK/207.json")"
R=$(curl -sS -o "$WORK/flat.json" -w '%{http_code}' -X POST "$URL/api/vaults/$VID/ops" -H "X-Lumi-Token: $ATOK" -H 'Content-Type: application/json' \
  -d '{"ops":[{"op":"card.fly","note":"x","args":{}}]}')
expect "whole-request error is flat" "422 unknown_op" "$R $(jq -r .error "$WORK/flat.json")"

say "idempotent replay"
KEY="e2e-$(date +%s)"
REQ=$(jq -n --arg k "$KEY" --arg t "$TASKS_ID" '{idempotency_key:$k,ops:[{op:"note.append",note:$t,args:{text:"uma vez só"}}]}')
curl -sS -D "$WORK/h1" -o "$WORK/b1" -X POST "$URL/api/vaults/$VID/ops" -H "X-Lumi-Token: $ATOK" -H 'Content-Type: application/json' -d "$REQ"
curl -sS -D "$WORK/h2" -o "$WORK/b2" -X POST "$URL/api/vaults/$VID/ops" -H "X-Lumi-Token: $ATOK" -H 'Content-Type: application/json' -d "$REQ"
grep -qi '^Idempotent-Replayed: true' "$WORK/h2" && pass "replay header" || fail "no Idempotent-Replayed header"
grep -qi '^Idempotent-Replayed' "$WORK/h1" && fail "first request marked replayed" || pass "first request not replayed"
expect "replayed body is the stored one" "$(jq -c . "$WORK/b1")" "$(jq -c . "$WORK/b2")"
run ana read "E2E/$TASKS_PATH" --json
expect "applied exactly once" 1 "$(jq -j '.data.results[0].result.text' <<<"$OUT" | grep -c 'uma vez só')"
R=$(curl -sS -o "$WORK/b3" -w '%{http_code}' -X POST "$URL/api/vaults/$VID/ops" -H "X-Lumi-Token: $ATOK" -H 'Content-Type: application/json' \
  -d "$(jq -n --arg k "$KEY" --arg t "$TASKS_ID" '{idempotency_key:$k,ops:[{op:"note.append",note:$t,args:{text:"outro"}}]}')")
expect "same key, other body" "422 idempotency_mismatch" "$R $(jq -r .error "$WORK/b3")"

say "changes / undo"
run ana changes E2E --json
expect "changes exit" 0 "$RC"
expect "changes lists the notes" true "$(jq --arg p "$TASKS_PATH" '[.. | objects | select(.path? == $p)] | length > 0' <<<"$OUT")"
run ana undo "$CS_MOVE" --json
expect "undo card move exit" 0 "$RC"
run ana board "E2E/$BOARD_PATH" --json
expect "card back in A fazer" "escrever,revisar" "$(jq -r '[.data.results[0].result.lanes[0].cards[].text] | join(",")' <<<"$OUT")"
run ana undo "$CS_MOVE" --json
expect "undo twice exits 5 (conflict)" 5 "$RC"
# drift: edit the appended text, then undo the append
run ana op note.edit "E2E/$TASKS_PATH" --args '{"edits":[{"old_text":"nota do e2e","new_text":"nota mexida"}]}' --json
expect "note.edit exit" 0 "$RC"
run ana undo "$CS_APPEND" --json
expect "undo after drift exits 5" 5 "$RC"
expect "undo after drift code" stale_address "$(jq -r .error.code <<<"$OUT")"

say "links: note.move and links.convert (one changeset, one undo)"
opsreq() { curl -sS -o "$WORK/lk.json" -w '%{http_code}' -X POST "$URL/api/vaults/$VID/ops" -H "X-Lumi-Token: $ATOK" -H 'Content-Type: application/json' -d "$1"; }
R=$(opsreq '{"ops":[{"op":"note.create","args":{"path":"links/Alvo.md","text":"[irmã](<Irmã.md>)"}},{"op":"note.create","args":{"path":"links/Irmã.md","text":"Ver [a](<Alvo.md#Fim>) e [[Alvo]]"}},{"op":"note.create","args":{"path":"Raiz.md","text":"[[Alvo]] e [[links/Alvo|alvo]]"}}]}')
expect "links fixtures" 200 "$R"
R=$(opsreq '{"ops":[{"op":"note.move","args":{"path":"links/Alvo.md","to":"arquivo/Alvo antigo.md"}}]}')
expect "note.move status" 200 "$R"
CS_MV=$(jq -r .changeset_id "$WORK/lk.json")
expect "note.move rewrote 3 notes" 3 "$(jq '.results[0].result.rewritten | length' "$WORK/lk.json")"
run ana read "E2E/links/Irmã.md" --json
expect "inbound markdown link rewritten" true "$(jq -r '.data.results[0].result.text | contains("[a](<../arquivo/Alvo antigo.md#Fim>) e [[Alvo antigo]]")' <<<"$OUT")"
run ana read "E2E/arquivo/Alvo antigo.md" --json
expect "own relative link rewritten" true "$(jq -r '.data.results[0].result.text | contains("[irmã](<../links/Irmã.md>)")' <<<"$OUT")"
expect "move audited" true "$( [[ $(psql "select count(*) from audit_log where action='note.move'") -gt 0 ]] && echo true || echo false)"
run ana undo "$CS_MV" --json
expect "undo note.move exit" 0 "$RC"
run ana read "E2E/links/Alvo.md" --json
expect "undo moved it back" 0 "$RC"
run ana read "E2E/Raiz.md" --json
expect "undo restored inbound links" "[[Alvo]] e [[links/Alvo|alvo]]" "$(jq -j '.data.results[0].result.text' <<<"$OUT" | head -1)"
R=$(opsreq '{"ops":[{"op":"links.convert","args":{"scope":"note","note":"Raiz.md","to":"markdown"}}]}')
expect "links.convert" "200 2" "$R $(jq '.results[0].result.converted' "$WORK/lk.json")"
R=$(opsreq '{"ops":[{"op":"note.create","args":{"path":"x.canvas"}}]}')
expect "note.create .canvas is invalid_args" "422 invalid_args" "$R $(jq -r .error "$WORK/lk.json")"

say "viewer and stranger"
mkhome vera
set +e
printf 'vera\n%s\n' "$VIEWER_PW" | HOME="$WORK/vera" XDG_CONFIG_HOME="$WORK/vera/.config" XDG_CACHE_HOME="$WORK/vera/.cache" "$WORK/lumi" login "$URL" >/dev/null 2>&1
set -e
run vera books refresh
run vera read "E2E/$TASKS_PATH" --json
expect "viewer reads" 0 "$RC"
run vera task toggle "E2E/$TASKS_PATH" --task "$TASK_ADDR" --json
expect "viewer write exits 8" 8 "$RC"
expect "viewer write code" forbidden "$(jq -r .error.code <<<"$OUT")"
R=$(curl -sS -o "$WORK/s.json" -w '%{http_code}' -X POST "$URL/api/vaults/$VID/ops" -H "X-Lumi-Token: $STOK" -H 'Content-Type: application/json' \
  -d "{\"ops\":[{\"op\":\"note.read\",\"note\":\"$TASKS_ID\",\"args\":{}}]}")
expect "stranger gets 403 at the route" "403 $(jq -r .error "$WORK/s.json")" "$R capability_missing"

say "origins"
expect "update log has op:tui rows" true "$( [[ $(psql "select count(*) from note_yjs_updates where origin_kind='op:tui'") -gt 0 ]] && echo true || echo false)"
expect "a revert is op:tui:revert" true "$( [[ $(psql "select count(*) from changesets where origin='op:tui:revert'") -gt 0 ]] && echo true || echo false)"
expect "curl (no client) sessions are op:cli" true "$( [[ $(psql "select count(*) from changesets where origin='op:cli'") -gt 0 ]] && echo true || echo false)"

say "result"
if [[ $FAILS -gt 0 ]]; then
  echo "$FAILS check(s) failed; server log tail:"
  tail -20 "$WORK/server.log"
  exit 1
fi
echo "all checks passed"
