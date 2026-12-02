#!/usr/bin/env bash
# scripts/e2e-ai.sh — end-to-end of the AI layer (docs/SPEC-AI.md in the
# umbrella, docs/AI.md here): lpk_ agent tokens, book policy, consent,
# human-only confirmations, taint and the hard floor, driven by the real
# `lumi` binary — `lumi ai …` with the user's TUI session, and `lumi mcp`
# (the agent side) through a small MCP client over stdio
# (scripts/e2e/mcpdrive.py).
#
# What runs:
#   - Postgres 16 in Docker (one throwaway container), the server as a
#     native binary (cgo libyrs, like `make run`), auto-migrated, with a
#     bootstrap admin;
#   - a personal book (Pessoal, one member) and a shared book (Equipe, a
#     second member, so its default ai_policy is off);
#   - the CLI with HOME/XDG in a temp dir (never the real ~/.config/lumi),
#     signed in with `lumi login` (client kind tui).
#
# Checks (each prints PASS/FAIL; the script exits 1 on any FAIL):
#   token mint with `lumi ai token create` (saved 0600, consent asked) ·
#   lumi mcp read · additive write (origin ai:mcp in changesets and
#   note_yjs_updates, token and run recorded) · destructive write →
#   needs_confirmation → `lumi ai approve` refused without a terminal (exit
#   8) → approved from a pty → the MCP call completes with the same request
#   · deny path (tool error, nothing applied) · revert of the agent's own
#   changeset (ai:mcp:revert) · shared book with the default policy (off)
#   → refused · policy read → reads, writes refused (ai_policy_read_only) ·
#   taint: after reading the shared book the next write needs confirmation
#   (reason tainted) · hard floor over curl (members, invites, approve,
#   mint, X-Lumi-Token, missing run header) · a `cli` session cannot
#   approve · consent export/erase (and ai_consent_required after it) ·
#   account export carries ai.json · token revoke · audit names, never text.
#
# Requires: docker (colima is fine), go (GOTOOLCHAIN go1.26.11 is used for
# the server), curl, jq, python3, the libyrs static library (`make libyrs`),
# and a lumi-tui checkout (default ../tui-client, i.e. the umbrella layout).
#
# Usage (from the lumi-server repo root):
#   bash scripts/e2e-ai.sh
# Env:
#   LUMI_TUI_DIR    lumi-tui checkout (default ../tui-client)
#   E2E_PORT        server port (default 18081)
#   E2E_PG_PORT     Postgres host port (default 55433)
#   E2E_KEEP=1      keep the temp dir (logs, HOME) and the container
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TUI_DIR=$(cd "${LUMI_TUI_DIR:-$ROOT/../tui-client}" && pwd)
PORT=${E2E_PORT:-18081}
PG_PORT=${E2E_PG_PORT:-55433}
PG_NAME=lumi-e2e-ai-pg
WORK=$(mktemp -d "${TMPDIR:-/tmp}/lumi-e2e-ai.XXXXXX")
URL="http://127.0.0.1:$PORT"
ADMIN_PW='e2e-Admin-pass-1'
MEMBER_PW='e2e-Member-pass-1'
FAILS=0

cleanup() {
  local rc=$?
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
# contains <name> <needle> <haystack>
contains() { if [[ "$3" == *"$2"* ]]; then pass "$1"; else fail "$1 (no \"$2\" in: ${3:0:400})"; fi; }

# ---- build ------------------------------------------------------------------
say "build"
(cd "$ROOT" && GOTOOLCHAIN=go1.26.11 go build -o "$WORK/lumi-server" ./cmd/lumi-server)
(cd "$TUI_DIR" && CGO_ENABLED=0 go build -o "$WORK/lumi" .)
echo "built server and lumi in $WORK"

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

# ---- fixture: a personal book and a shared one ------------------------------------
say "fixture"
ATOK=$(curl -sf -X POST "$URL/api/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\",\"client\":\"web\"}" | jq -r .token)
VP=$(api POST /api/vaults "$ATOK" '{"name":"Pessoal","slug":"pessoal"}' | jq -r .id)
VS=$(api POST /api/vaults "$ATOK" '{"name":"Equipe","slug":"equipe"}' | jq -r .id)
TASKS_BODY=$'# Tarefas\n\n## Hoje\n\n- [ ] comprar pão\n- [ ] ligar para Ana\n\n## Depois\n\n- [ ] ler\n'
TASKS=$(api POST "/api/vaults/$VP/notes" "$ATOK" "$(jq -n --arg b "$TASKS_BODY" '{title:"Tarefas",body:$b}')")
TASKS_ID=$(jq -r .id <<<"$TASKS"); TASKS_PATH=$(jq -r .path <<<"$TASKS")
PLANO=$(api POST "/api/vaults/$VS/notes" "$ATOK" "$(jq -n '{title:"Plano",body:"# Plano\n\nSegredo da equipe.\n"}')")
PLANO_PATH=$(jq -r .path <<<"$PLANO")
EDITOR_ROLE=$(api GET "/api/vaults/$VS/roles" "$ATOK" | jq -r '.roles[] | select(.name=="Editor") | .id')
EXPIRES=$(date -u -v+1H '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -d '+1 hour' '+%Y-%m-%dT%H:%M:%SZ')
INV=$(api POST "/api/vaults/$VS/invites" "$ATOK" "{\"role_id\":\"$EDITOR_ROLE\",\"max_uses\":1,\"expires_at\":\"$EXPIRES\"}" | jq -r .token)
curl -sf -X POST "$URL/api/invites/$INV/accept" -H 'Content-Type: application/json' -d "{\"username\":\"vera\",\"password\":\"$MEMBER_PW\",\"display_name\":\"Vera\",\"consent\":{\"tos_version\":\"default\",\"privacy_version\":\"default\",\"accepted_at\":\"$(date -u '+%Y-%m-%dT%H:%M:%SZ')\"}}" >/dev/null
echo "personal $VP (note $TASKS_PATH); shared $VS (note $PLANO_PATH, member vera)"

# ---- the CLI ------------------------------------------------------------------
H=$WORK/ana
mkdir -p "$H/.config" "$H/.cache"
export HOME="$H" XDG_CONFIG_HOME="$H/.config" XDG_CACHE_HOME="$H/.cache"
# run ARGS… → stdout to $OUT, stderr to $ERR, exit code to $RC (stdin: /dev/null, no terminal)
run() {
  set +e
  OUT=$("$WORK/lumi" "$@" </dev/null 2>"$WORK/stderr")
  RC=$?
  set -e
  ERR=$(cat "$WORK/stderr")
}

say "lumi login + books refresh"
set +e
printf 'admin\n%s\n' "$ADMIN_PW" | "$WORK/lumi" login "$URL" >/dev/null 2>"$WORK/stderr"
RC=$?
set -e
expect "lumi login" 0 "$RC"
run books refresh
expect "lumi books refresh" 0 "$RC"
expect "the CLI session is client tui" 1 "$(psql "select count(*) from sessions where client='tui'")"
run outline "Pessoal/$TASKS_PATH" --json
ADDR_PAO=$(jq -c '.data.results[0].result.tasks[] | select(.text=="comprar pão") | .addr' <<<"$OUT")
ADDR_LER=$(jq -c '.data.results[0].result.tasks[] | select(.text=="ler") | .addr' <<<"$OUT")
[[ -n "$ADDR_PAO" && -n "$ADDR_LER" ]] && pass "task addresses from lumi outline" || fail "task addresses: $OUT"

say "lumi ai token create"
run ai token create --name "Claude Code" --book x --all-books
expect "--book with --all-books is a usage error" 2 "$RC"
run ai token create --name "Claude Code" --all-books --scope destructive --save --consent always --json
expect "token create exit" 0 "$RC"
LPK=$(jq -r .data.token <<<"$OUT")
[[ "$LPK" == lpk_* && ${#LPK} -eq 47 ]] && pass "lpk_ token minted once" || fail "token: $OUT"
expect "origin ai:mcp" "ai:mcp" "$(jq -r .data.agent_token.origin <<<"$OUT")"
TFILE="$H/.config/lumi/agent-tokens.yaml"
expect "agent-tokens.yaml is 0600" 600 "$(stat -f '%Lp' "$TFILE" 2>/dev/null || stat -c '%a' "$TFILE")"
grep -q "$LPK" "$TFILE" && pass "token saved for lumi mcp" || fail "token not in $TFILE"
expect "consent for all books (vault_id null)" "1" "$(psql "select count(*) from ai_consents where vault_id is null and scope='always' and provider='anthropic'")"
expect "server keeps only the hash" 0 "$(psql "select count(*) from agent_tokens where token_hash like 'lpk_%'")"
run ai token list
contains "token list" "Claude Code" "$OUT"

plan() { # plan NAME STEPS_JSON → $WORK/NAME.plan.json
  jq -n --arg lumi "$WORK/lumi" --arg home "$H" --arg err "$WORK/mcp-$1.stderr" --argjson steps "$2" \
    '{lumi:$lumi, stderr:$err, env:{HOME:$home, XDG_CONFIG_HOME:($home+"/.config"), XDG_CACHE_HOME:($home+"/.cache")}, steps:$steps}' >"$WORK/$1.plan.json"
}
drive() { # drive NAME → $WORK/NAME.out (one JSON line per step)
  python3 -I "$ROOT/scripts/e2e/mcpdrive.py" "$WORK/$1.plan.json" >"$WORK/$1.out"
}
step() { jq -c --arg n "$2" 'select(.name==$n)' "$WORK/$1.out"; }

say "lumi mcp: read, write, approve, deny, revert (one agent run)"
plan a "$(jq -n --arg n "$TASKS_PATH" --arg p "$PLANO_PATH" --argjson pao "$ADDR_PAO" --argjson ler "$ADDR_LER" '[
  {name:"read",   tool:"lumi_read_note", args:{book:"Pessoal", note:$n}},
  {name:"append", tool:"lumi_insert", args:{book:"Pessoal", note:$n, text:"nota da IA"}},
  {name:"undo",   tool:"lumi_undo", args:{changeset_id:"{{append.changeset_id}}"}},
  {name:"del_ok", tool:"lumi_task_delete", args:{book:"Pessoal", note:$n, task:$pao}, decide:"approve", nontty_first:true},
  {name:"del_no", tool:"lumi_task_delete", args:{book:"Pessoal", note:$n, task:$ler}, decide:"deny"},
  {name:"shared", tool:"lumi_read_note", args:{book:"Equipe", note:$p}}
]')"
drive a
contains "lumi mcp announced the agent token" "ai:mcp" "$(cat "$WORK/mcp-a.stderr")"
S=$(step a read)
expect "read ok" true "$(jq .ok <<<"$S")"
contains "read shows numbered lines" "│- [ ] comprar pão" "$(jq -r .text <<<"$S")"
S=$(step a append)
expect "additive write ok (no confirmation)" true "$(jq .ok <<<"$S")"
CS_APPEND=$(jq -r .data.changeset_id <<<"$S")
expect "changeset origin ai:mcp" "ai:mcp" "$(psql "select origin from changesets where id='$CS_APPEND'")"
expect "changeset records token and run" t "$(psql "select agent_token_id is not null and run_id ~ '^[0-9A-Z]{26}\$' from changesets where id='$CS_APPEND'")"
expect "note_yjs_updates has ai:mcp rows" true "$( [[ $(psql "select count(*) from note_yjs_updates where origin_kind='ai:mcp'") -gt 0 ]] && echo true || echo false)"

S=$(step a del_ok)
CID=$(jq -r .confirmation_id <<<"$S")
[[ "$CID" == lcf_* ]] && pass "destructive write → needs_confirmation, user notified ($CID)" || fail "no confirmation: $S"
expect "progress notification sent while waiting" true "$(jq '.progress > 0' <<<"$S")"
contains "log notification says how to approve" "lumi ai approve $CID" "$(jq -r '.logs | join(" ")' <<<"$S")"
expect "lumi ai approve without a terminal exits 8" 8 "$(jq .nontty_exit <<<"$S")"
contains "approve shows the op and the reason" "task.delete" "$(jq -r .pty_screen <<<"$S")"
contains "approve shows the reason" "apaga conteúdo" "$(jq -r .pty_screen <<<"$S")"
expect "lumi ai approve in a pty exits 0" 0 "$(jq .pty_exit <<<"$S")"
expect "the MCP call completed after approval" true "$(jq .ok <<<"$S")"
expect "confirmation approved by tui, used once" "approved|tui|true" "$(psql "select status||'|'||decided_by_client||'|'||(used_at is not null) from ai_confirmations where id='$CID'")"
expect "exactly one task.delete changeset applied" 1 "$(psql "select count(*) from changesets where origin='ai:mcp' and ops::text like '%task.delete%'")"

S=$(step a del_no)
CID2=$(jq -r .confirmation_id <<<"$S")
expect "deny in a pty exits 0" 0 "$(jq .pty_exit <<<"$S")"
expect "denied → tool error" "false confirmation_denied" "$(jq -r '"\(.ok) \(.code)"' <<<"$S")"
expect "confirmation denied, never used" "denied|true" "$(psql "select status||'|'||(used_at is null) from ai_confirmations where id='$CID2'")"
S=$(step a undo)
expect "agent reverts its own changeset" true "$(jq .ok <<<"$S")"
expect "revert origin ai:mcp:revert" 1 "$(psql "select count(*) from changesets where origin='ai:mcp:revert'")"
S=$(step a shared)
expect "shared book, default policy → refused" "false ai_policy_off" "$(jq -r '"\(.ok) \(.code)"' <<<"$S")"
run read "Pessoal/$TASKS_PATH" --json
TXT=$(jq -j '.data.results[0].result.text' <<<"$OUT")
[[ "$TXT" != *"comprar pão"* ]] && pass "approved delete applied" || fail "task still there: $TXT"
[[ "$TXT" == *"- [ ] ler"* ]] && pass "denied delete not applied" || fail "denied task gone: $TXT"
[[ "$TXT" != *"nota da IA"* ]] && pass "reverted append is gone" || fail "append still there: $TXT"

say "book policy and taint (a second agent run)"
run ai policy Equipe
contains "shared book defaults to off" "desligada" "$OUT"
run ai policy Equipe read
expect "admin sets read" 0 "$RC"
contains "banner text for members" "A IA está ativada neste livro por admin (leitura)" "$OUT"
expect "policy stored" read "$(psql "select ai_policy from vaults where id='$VS'")"
plan b "$(jq -n --arg n "$TASKS_PATH" --arg p "$PLANO_PATH" '[
  {name:"shared_read",  tool:"lumi_read_note", args:{book:"Equipe", note:$p}},
  {name:"shared_write", tool:"lumi_insert", args:{book:"Equipe", note:$p, text:"x"}},
  {name:"tainted",      tool:"lumi_insert", args:{book:"Pessoal", note:$n, text:"depois do compartilhado"}, decide:"approve"}
]')"
drive b
expect "policy read: the agent reads the shared book" true "$(jq .ok <<<"$(step b shared_read)")"
expect "policy read: writes refused" "false ai_policy_read_only" "$(jq -r '"\(.ok) \(.code)"' <<<"$(step b shared_write)")"
S=$(step b tainted)
contains "tainted run: the next write asks a person" "livro compartilhado" "$(jq -r '.logs | join(" ")' <<<"$S")"
expect "tainted write approved and applied" true "$(jq .ok <<<"$S")"
expect "confirmation reason tainted" "{tainted}" "$(psql "select reasons from ai_confirmations where id='$(jq -r .confirmation_id <<<"$S")'")"
expect "the run is tainted by a shared read" 1 "$(psql "select count(*) from agent_runs where taint_reason='shared_read'")"
run ai policy Equipe default
expect "policy back to default" "" "$(psql "select coalesce(ai_policy,'') from vaults where id='$VS'")"

say "hard floor and human-only decisions (curl)"
AH=(-H "Authorization: Bearer $LPK" -H "Lumi-Agent-Run: e2e-curl" -H 'Content-Type: application/json')
expect "members → agent_forbidden" agent_forbidden "$(curl -s "${AH[@]}" "$URL/api/vaults/$VP/members" | jq -r .error)"
expect "invites → agent_forbidden" agent_forbidden "$(curl -s -X POST "${AH[@]}" "$URL/api/vaults/$VP/invites" -d '{}' | jq -r .error)"
expect "vault delete → agent_forbidden" agent_forbidden "$(curl -s -X DELETE "${AH[@]}" "$URL/api/vaults/$VP" | jq -r .error)"
expect "policy change → agent_forbidden" agent_forbidden "$(curl -s -X PUT "${AH[@]}" "$URL/api/vaults/$VP/ai-policy" -d '{"policy":"off"}' | jq -r .error)"
expect "mint by a token → agent_forbidden" agent_forbidden "$(curl -s "${AH[@]}" "$URL/api/agent-tokens" -d '{}' | jq -r .error)"
expect "SSE feed → agent_forbidden" agent_forbidden "$(curl -s --max-time 5 "${AH[@]}" "$URL/api/events" | jq -r .error)"
expect "lpk_ in X-Lumi-Token → 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -H "X-Lumi-Token: $LPK" -H 'Lumi-Agent-Run: r' "$URL/api/vaults")"
expect "no Lumi-Agent-Run → agent_run_required" agent_run_required "$(curl -s -H "Authorization: Bearer $LPK" "$URL/api/vaults" | jq -r .error)"
DEL=$(jq -cn --arg n "$TASKS_ID" --argjson t "$ADDR_LER" '{idempotency_key:"e2e-del-curl",ops:[{op:"task.delete",note:$n,args:{task:$t}}]}')
R=$(curl -s "${AH[@]}" "$URL/api/vaults/$VP/ops" -d "$DEL")
expect "curl destructive → needs_confirmation" needs_confirmation "$(jq -r .error <<<"$R")"
CID3=$(jq -r .details.confirmation_id <<<"$R")
expect "the token cannot approve itself" agent_forbidden "$(curl -s -X POST "${AH[@]}" "$URL/api/ai/confirmations/$CID3/approve" | jq -r .error)"
CLI=$(curl -s "$URL/api/auth/login" -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\",\"client\":\"cli\"}" | jq -r .token)
expect "a cli session cannot approve" confirmation_needs_app "$(curl -s -X POST -H "X-Lumi-Token: $CLI" "$URL/api/ai/confirmations/$CID3/approve" | jq -r .error)"
run ai pending --json
expect "lumi ai pending lists it" "$CID3" "$(jq -r '.data.confirmations[0].id' <<<"$OUT")"
run ai deny "$CID3"
expect "lumi ai deny off a terminal exits 8" 8 "$RC"
expect "still pending after the refused CLI decision" pending "$(psql "select status from ai_confirmations where id='$CID3'")"

say "consent export / erase"
run ai consent export --json
expect "consent export" 1 "$(jq '.data.ai_consents | length' <<<"$OUT")"
api GET /api/users/me/export "$ATOK" >"$WORK/export.zip"
expect "account export carries ai.json" 1 "$(unzip -l "$WORK/export.zip" | grep -c 'ai.json' || true)"
run ai consent erase --all --yes
expect "consent erase" 0 "$RC"
expect "ledger empty" 0 "$(psql "select count(*) from ai_consents")"
plan c "$(jq -n --arg n "$TASKS_PATH" '[{name:"read", tool:"lumi_read_note", args:{book:"Pessoal", note:$n}}]')"
drive c
S=$(step c read)
expect "no consent → ai_consent_required" "false ai_consent_required" "$(jq -r '"\(.ok) \(.code)"' <<<"$S")"
contains "the tool error says how to consent" "lumi ai consent set" "$(jq -r .message <<<"$S")"

say "token revoke"
PREFIX=$(psql "select prefix from agent_tokens limit 1")
run ai token revoke "lpk_$PREFIX"
expect "token revoke exit" 0 "$RC"
grep -q "$LPK" "$TFILE" && fail "revoked token still in agent-tokens.yaml" || pass "revoked token removed from agent-tokens.yaml"
expect "revoked token → 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' "${AH[@]}" "$URL/api/vaults")"

say "audit"
expect "audit has the AI actions" 7 "$(psql "select count(distinct action) from audit_log where action in ('agent_token.create','agent_token.revoke','ai_policy.set','ai_consent.set','ai_consent.erase','ai.confirm.request','ai.confirm.approve')")"
expect "approvals audited with client tui" true "$( [[ $(psql "select count(*) from audit_log where action='ai.confirm.approve' and payload->>'client'='tui'") -ge 2 ]] && echo true || echo false)"
expect "no note text in the AI audit rows" 0 "$(psql "select count(*) from audit_log where action like 'ai%' and (payload::text like '%comprar%' or payload::text like '%Segredo%')")"

say "result"
if [[ $FAILS -gt 0 ]]; then
  echo "$FAILS check(s) failed; server log tail:"
  tail -20 "$WORK/server.log"
  exit 1
fi
echo "all checks passed"
