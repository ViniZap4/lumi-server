# Camada de IA: tokens `lpk_`, política do livro e consentimento

Como o servidor implementa `docs/SPEC-AI.md` do repositório guarda-chuva (WP 3.1). A especificação é normativa; aqui ficam as rotas, as escolhas do servidor e o que ainda falta. Código: `internal/agent` (serviço, middleware, REST), `internal/notes/ops_agent.go` (executor), `internal/storage/pg/agent.go`, migrações `0014_agent_tokens` e `0015_ai_policy`.

## Ideia em uma frase

Um agente (Claude Code via `lumi mcp`, a IA do app no Mac, `lumi ai` no TUI, o agente do servidor) age **como o usuário que criou o token**, só pelo executor de operações, com permissões = papel ∩ escopo do token ∩ teto da política do livro, nunca acima do piso fixo. Nunca recebe uma sessão.

## Rotas

| Método e rota | Quem | O que faz |
|---|---|---|
| `POST /api/agent-tokens` | sessão | cria um token; corpo `{name, runtime, provider?, books, scope, expires_in_days?}`; responde `201 {token, agent_token}`. O `token` aparece **só aqui** |
| `GET /api/agent-tokens` | sessão | lista os tokens do usuário (nunca o segredo) |
| `DELETE /api/agent-tokens/:id` | sessão | revoga (`204`), na hora |
| `GET /api/agent-tokens/self` | o próprio `lpk_` | o token, a execução atual (`run_id`, `tainted`) e, por livro do escopo, a política e o escopo efetivo |
| `GET /api/vaults/:vault/ai-policy` | membro (e o agente) | `{policy, effective, shared, set_by, set_by_username, set_at}` |
| `PUT /api/vaults/:vault/ai-policy` | sessão com `vault.manage` | `{"policy": "off"\|"read"\|"allowed"\|null}`; `null` volta ao padrão. Publica `vault.updated` com `fields: ["ai_policy"]` |
| `GET /api/ai/consents` | sessão | o registro de consentimentos do usuário |
| `PUT /api/ai/consents` | sessão | `{provider, vault_id\|null, scope: "always"\|"once"\|"never"}` (`null` = todos os meus livros; `once` vale 1 hora) |
| `DELETE /api/ai/consents/:id` | sessão | apaga uma linha |
| `DELETE /api/ai/consents` | sessão | apaga tudo (LGPD); responde `{erased}` |
| `GET /api/ai/consents/export` | sessão | JSON para baixar: consentimentos + metadados dos tokens. Também vai como `ai.json` em `GET /api/users/me/export` |
| `GET /api/ai/confirmations` | sessão | confirmações pendentes do usuário |
| `GET /api/ai/confirmations/:id` | sessão do dono ou o token que pediu | estado: `pending`, `approved`, `denied`, `expired`, `used` |
| `POST /api/ai/confirmations/:id/approve` e `/deny` | sessão `web`, `apple` ou `tui` | decide. Token `lpk_` → `403 agent_forbidden`; sessão `cli` → `403 confirmation_needs_app` |

## Token `lpk_`

- `lpk_` + 43 caracteres base64url (32 bytes aleatórios). Guardado só o SHA-256 (`agent_tokens.token_hash`); o prefixo de 8 caracteres serve para o usuário reconhecer o token na lista.
- `runtime`: `mcp`, `mac`, `tui`, `server` → origem `ai:<runtime>`. `provider`: `anthropic`, `apple`, `ollama`, `other` (padrão `anthropic` para `mcp`, obrigatório nos outros). `books`: `"*"` ou lista de ids de livros dos quais o usuário é membro. `scope`: `read`, `write`, `destructive` (`write` inclui `read`; `destructive` inclui `write`).
- Validade padrão 90 dias, no máximo 365. No máximo 20 tokens ativos por usuário (`409 too_many_tokens`). `last_used_at` atualizado no máximo uma vez por minuto.
- Só como `Authorization: Bearer lpk_…`. Em `X-Lumi-Token` ou `?token=` → `401`. `Validate` (WS, feed SSE, links de aparelho, rotas públicas) nunca aceita um `lpk_`.
- Todo pedido com `lpk_` (menos `self` e o estado de uma confirmação) leva `Lumi-Agent-Run: <id da execução>` (`[A-Za-z0-9_-]{1,64}`); sem ele → `400 agent_run_required`. `Lumi-Agent-Taint: external` marca a execução como contaminada.

## Lista de rotas permitidas (negar por padrão)

O middleware de autenticação (`auth.Required` → `agent.Service.Begin`) só deixa um `lpk_` passar para:

`GET /api/vaults`, `GET /api/vaults/:vault`, `GET …/notes`, `GET …/notes/:id`, `GET …/notes/:id/content`, `GET …/notes/:id/outline`, `GET …/notes/:id/structure`, `GET …/changes`, `GET …/ai-policy`, `POST …/ops`, `POST /api/changesets/:id/revert`, `GET /api/agent-tokens/self`, `GET /api/ai/confirmations/:id`.

Tudo o mais → `403 {"error":"agent_forbidden","details":{"reason":"route"}}`, antes do handler. A comparação ignora maiúsculas e a barra final, como o roteador do Fiber. `cmd/lumi-server/agent_routes_test.go` manda um token com escopo total para todas as rotas da API e falha se alguma fora da lista responder. Uma rota nova só fica acessível a agentes se entrar em `internal/agent/middleware.go`, no teste e em SPEC-AI §3.4 no mesmo PR.

## Permissões efetivas

- Por livro: `capguard.Require` e o executor calculam papel ∩ escopo ∩ teto de `ai_policy`. Fora do conjunto `note.read/create/edit/delete/move` nada passa (piso fixo: membros, papéis, convites, `vault.*`, auditoria, admin).
- Livro fora do escopo do token → `403 agent_forbidden` (`book_out_of_scope`); `GET /api/vaults` só lista os livros do escopo.
- Política: `off` → `403 ai_policy_off`; `read` → escritas `403 ai_policy_read_only`; `allowed` → tudo que o escopo e o papel permitem.
- Padrão (sem política gravada): livro pessoal = `allowed`; livro compartilhado = `off`. Compartilhado = mais de um membro, membro federado ou vínculo de federação ativo (espelhos incluídos).
- Consentimento: a linha do livro vence a de "todos os livros"; `never` → `403 ai_consent_denied`; nada (ou `once` vencido) → `403 ai_consent_required` com `{provider, vault_id}`.

## Contaminação e confirmação

- Uma execução (`agent_runs`) fica contaminada depois de receber conteúdo de um livro compartilhado (resposta `2xx` ou `409`) ou de declarar `Lumi-Agent-Taint: external`. Não volta atrás; some 24 h depois do último uso.
- O executor pede confirmação quando um pedido de agente escreve (sem `dry_run`) e tem op destrutiva ou a execução está contaminada: `409 needs_confirmation` com `details {confirmation_id, confirm_token, expires_at, reasons, adds_remote_urls, approve: "session"}` e nada aplicado. O feed manda `ai.confirm` só para as sessões do dono.
- Uma pessoa aprova ou recusa por uma sessão `web`/`apple`/`tui`. O agente consulta o estado e reenvia **o mesmo** pedido com `confirm_token`: o servidor confere o segredo (hash), o token, o hash do pedido (sem `idempotency_key` e `confirm_token`), o estado `approved` e os 120 s, e consome a confirmação numa única atualização. Antes da aprovação → `409 confirmation_pending`; recusada → `403 confirmation_denied`; vencida, usada ou de outro pedido → nova `409 needs_confirmation`.
- A confirmação vem depois da busca de idempotência: repetir um pedido já aplicado (mesma chave) devolve a resposta guardada sem pedir de novo.
- Sessões nunca precisam de confirmação.

## Executor e changesets

- Origem `ai:<runtime>` (`OpsOrigin`), nunca do corpo. Changesets de agente guardam `agent_token_id` e `run_id` (migração 0014).
- Limite de 60 escritas (ops que escrevem) por minuto por token, além dos limites por usuário e por livro; `429` com `details.limit = "agent_token"` e `Retry-After`. Pedido recusado por confirmação devolve o que tinha consumido.
- Desfazer: o usuário (qualquer sessão) desfaz qualquer changeset seu, inclusive os da IA ("Desfazer alteração da IA"). Um `lpk_` só desfaz os changesets que ele mesmo criou (os outros respondem `404`), passa de novo pela política e pelo consentimento do livro e não precisa de confirmação. A origem do desfazer continua `<origem original>:revert` (SPEC-OPS §10.5).
- Feed `ai.changeset` para todo stream que lê o livro: `{vault_id, changeset_id, origin, user_id, token_name, ops, notes, reverts?, created_at}`.

## Auditoria e LGPD

- Ações: `agent_token.create`, `agent_token.revoke`, `ai_policy.set`, `ai_consent.set`, `ai_consent.delete`, `ai_consent.erase`, `ai.confirm.request`, `ai.confirm.approve`, `ai.confirm.deny`; `note.op` de agente leva `agent_token_id` e `run_id`. Só nomes e ids, nunca texto de nota.
- Retenção (limpeza a cada hora): execuções 24 h sem uso, confirmações 7 dias, tokens vencidos ou revogados há mais de 30 dias, `once` vencido. Tudo some junto com o usuário (cascata).

## Teste ao vivo

`scripts/e2e-ai.sh` (ao lado do `e2e-ops.sh`) sobe Postgres 16 no Docker e o servidor de verdade, e usa o binário `lumi`: `lumi ai token create` (token gravado em `agent-tokens.yaml` 0600, consentimento), `lumi mcp` dirigido por um cliente MCP mínimo por stdio (`scripts/e2e/mcpdrive.py`). Confere: leitura; escrita aditiva com origem `ai:mcp` em `changesets` e `note_yjs_updates`; desfazer o próprio changeset (`ai:mcp:revert`); escrita destrutiva → `needs_confirmation` → `lumi ai approve` recusado sem terminal (saída 8) e aprovado num pty → a chamada MCP termina com o mesmo pedido; recusa (erro de ferramenta, nada aplicado); livro compartilhado com a política padrão (`off`) recusado; política `read` (lê, não escreve); contaminação por leitura de livro compartilhado → a próxima escrita pede confirmação (`tainted`); piso fixo por `curl` (membros, convites, aprovar, criar token, `X-Lumi-Token`, sem `Lumi-Agent-Run`); sessão `cli` não aprova; exportar/apagar consentimentos (e `ai_consent_required` depois); `ai.json` na exportação da conta; revogação; auditoria só com nomes.

```bash
bash scripts/e2e-ai.sh          # LUMI_TUI_DIR=../tui-client por padrão; E2E_KEEP=1 guarda logs e o container
```

## Falta

- A tela de tokens/consentimento nos apps (o CLI já tem `lumi ai token|pending|approve|deny|policy|consent`).
- Livros selados: o executor já responde `409 sealed_client_only`; o padrão "só no aparelho" para selados vive nos clientes.
- R4 (agente do servidor) e a imagem por proxy ficam para o 3b.
- Um administrador do livro desfazer alterações de IA de outro membro.
