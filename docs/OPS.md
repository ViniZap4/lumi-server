# Executor de operações (`lumi-ops/1`)

Como o servidor implementa `docs/SPEC-OPS.md` §10–§12 do repositório guarda-chuva. A especificação é normativa; aqui ficam as escolhas do servidor, os limites e o que ainda falta.

## Rotas (API pública, autenticadas)

| Método e rota | Permissão | O que faz |
|---|---|---|
| `POST /api/vaults/:vault/ops` | `note.read` na rota; as `caps` do registro em cada op | executa ops do registro (§10) |
| `POST /api/changesets/:id/revert` | dono do changeset; `note.edit` (e `note.delete` para desfazer uma criação); um token `lpk_` só os que ele criou | desfaz um changeset (§12) |
| `GET /api/vaults/:vault/notes/:id/outline` | `note.read` | `note.outline` sem estado Yjs, com `ETag` |
| `GET /api/vaults/:vault/notes/:id/structure` | `note.read` | `board.read` (quadro) ou `canvas.read` (canvas); nota comum → `422 wrong_kind`; `ETag` e `If-None-Match` → `304` |

## Pedido e resposta
- Corpo exatamente como §10.1: `idempotency_key`, `dry_run`, `confirm_token`, `include_edits`, `link_style`, `ops[] {op, note, epoch, args}`. Campos desconhecidos (inclusive `origin`) → `422 invalid_args`. No máximo 100 ops e 1 MiB.
- `note` é o id da nota ou o caminho (`.md` é acrescentado quando falta extensão). Ops de várias notas (`scope: multi`) não levam `note` nem `epoch`; nomeiam as notas nos `args` pelo caminho completo (`projetos/x/sprints/2026-S49.md`).
- Resposta como §10.3. Cada resultado traz também `op`; ops de várias notas trazem `steps[] {note, id, create, move_to, kind, crdt_epoch, edits?, inverse?, meta?, meta_inverse?}`.
- Erro de um op: objeto `{code, message_pt, details}` dentro de `results[]`. Um op que não foi aplicado porque outro op da mesma nota falhou leva o mesmo código e `details.aborted_by` (índice do op que falhou).
- Erro do pedido inteiro (validação, permissão, limite, ou nenhum op aplicado): plano, como o resto da API, `{"error": "<código>", "message_pt", "details", "results": [...]}`. Status: `200` tudo certo, `207` parcial, senão o status do primeiro erro (§6).
- Erros dos planejadores com endereço (`stale_address`, `ambiguous`) trazem `details.fresh`; os demais trazem `details.reason` (texto técnico em inglês, nunca analisado).

## Execução
1. Valida todos os ops contra o registro antes de qualquer coisa (`unknown_op`, `invalid_args`, `immutable_key` para `id`/`created_at` em `note.meta.set`). `search` (escopo do livro, sem `note`) roda no próprio executor: veja "Busca" abaixo.
2. Permissões: as `caps` de cada op contra o papel do usuário. Espelho (`role.MirrorReadOnly` ou vault espelho) recusa qualquer op que escreve com `403 mirror_read_only` (leituras passam). Livro selado: `409 sealed_client_only` (gancho `WithSealedCheck`; livros selados ainda não existem no servidor).
3. Limites (§10.6): 120 ops/min por usuário e 600 por vault, contados em ops, em memória por processo; `429 rate_limited` com `Retry-After`.
4. Ops seguidos na mesma nota formam um grupo atômico: sob o lock de ops da sala, cada op é planejado sobre o texto deixado pelo anterior e todas as edições entram numa transação yrs (`Hub.ApplyPlannedSeq`): uma linha no log, um broadcast, um espelho em disco (síncrono). Uma falha → nada aplicado na nota.
5. Frontmatter (modo externo): o patch `meta` vai pelo caminho de metadados (por chave, último a escrever vence), regrava o arquivo com o corpo atual do CRDT, atualiza o título da nota, replica por `noteMeta2` e audita `note.meta` (só nomes de chaves).
6. Ops de várias notas: lê as notas que os `args` nomeiam, todo `project.md`, o backlog acima de um sprint e, nos ops de projeto (`project.status`, `roadmap.read`, `milestone.create`, `epic.create`, `issue.create`, `issue.set`, `issue.list`, `issue.move`; `docs/SPEC-PROJECTS.md` no guarda-chuva), todas as notas da pasta do projeto (em `issue.set` e `issue.move`, a pasta acima da issue — ou, em `issue.move` com `card` + `from`, acima do quadro — que tem `project.md`; um projeto na raiz do livro lê o livro todo; até 500 notas). "Converter cartões em issues" é um pedido com vários `card.promote`: um changeset, chaves em sequência. Os passos rodam na ordem do planejador (inserir antes de apagar). Cada passo confere que o texto da nota é o que foi planejado; se o primeiro passo encontrar mudança, replaneja (até 3 vezes). Falha num passo posterior → o op falha com `details.applied_steps` e o pedido responde `207`. Criar: a nota nasce vazia (id = slug do nome do arquivo, sem colisão) e o corpo entra pelas edições do passo, com a origem do op.
7. `ctx.today` usa `America/Sao_Paulo` (ou `-03:00` se a imagem não tiver zoneinfo). `ctx.seed` = `idempotency_key + "#" + índice do op` (sem chave: o id do changeset), então repetir o pedido gera os mesmos ids.
8. Pânico num planejador (texto de usuário inesperado) vira `unparseable` no op; nunca derruba a sala.

## Status de tarefas (`task_statuses`)

O registro de status do livro (`[ ]`, `[x]`, `[/]`, `[-]`, `[x!]`…; `docs/SPEC-PROJECTS.md` §2) fica em `vaults.book_settings.task_statuses` e entra no contexto de todo planejamento (`ctx.task_statuses`): `task.toggle`, `task.setStatus`, `card.setStatus`, os movimentos de cartão, `sprint.*`, `project.status` e o índice da agenda (que se reconstrói quando o registro muda). `GET /api/vaults/:vault/settings` devolve o registro efetivo (`task_statuses`, padrão quando o livro não escolheu um; `task_statuses_custom`). `PATCH` aceita `task_statuses: [...]` (validado com `ops.ValidateTaskStatuses`: 1–64 entradas, símbolos de um caractere únicos, um espaço TODO e um `x` DONE, `next` existente) ou `[]` para voltar ao padrão; auditoria `book_settings.set` com `task_statuses: true`.

## Projetos v2 (`docs/SPEC-PROJECTS-V2.md`)

Um livro está no modelo 1 (v1, padrão) ou 2 (`projects.model`). Os planejadores são os de `lumi-spec` (`go/ops/projects2*.go`, `rank.go`, registro 1.7.0), copiados com `scripts/sync-spec.sh` (que agora traz também `vectors/projects2/` para `internal/specops/testdata/projects2/`).

### Configurações do livro (`vaults.book_settings`)
- `GET /api/vaults/:vault/settings` devolve `projects {model, overview, folders}`, `issues {prefix, seq}`, `issue_statuses` e `issue_types` com os padrões aplicados (`issue_statuses_custom`, `issue_types_custom`). `PATCH` (exige `vault.manage`; um token `lpk_` nunca chega aqui) aceita `projects {model 1|2, overview, folders}`, `issues {prefix}`, `issue_statuses: [...]`, `issue_types: [...]` (`[]` volta ao padrão) e `force`.
- Validação com os mesmos validadores dos planejadores (`ValidateIssueStatuses`, `ValidateIssueTypes`); prefixo `^[A-Z][A-Z0-9]{0,9}$`; pastas dentro do livro, sem segmentos ocultos. `issues.seq` é do servidor: nunca baixa e um `PATCH` com `seq` é `400`.
- Remover um id de registro que ainda há issues usando responde `409 {error: "in_use", field, in_use: {<id>: n}}`; `force: true` passa. O caminho certo é `issue.remap` antes.
- `projects.model: 2` por `PATCH` é recusado (`400`) enquanto o livro tem projetos v1 (o caminho é `project.migrate`); voltar a `1` é sempre permitido. Auditoria `book_settings.set` com `projects`, `issues`, `issue_statuses`, `issue_types`, `force` (só nomes, nunca valores).

### Índice de issues
- `internal/notes/issue_index.go`, como o índice da agenda: o frontmatter analisado de toda nota `lumi: issue | project | cycle | release`, em memória por livro. Cada entrada é validada contra o `change_seq` da nota a cada leitura (toda escrita o incrementa), então não há gancho próprio e uma reinicialização custa uma reconstrução. Os planejadores recebem linhas `{path, frontmatter}`, sem texto; `/ops` de projetos não tem o limite de 500 notas (até 5000 notas lidas com texto no `project.migrate`).
- Leituras (`issue.list`, `project.list`, `project.status`, `roadmap.read`) paginam por `limit` (até 1000) e `cursor` (deslocamento numérico, `next` no resultado).

### Execução
- No modelo 2 os ops `issue.*`, `project.*`, `roadmap.read`, `cycle.*`, `release.*` rodam sobre as linhas do índice, **sob o lock de projetos do livro** (um escritor por vez): a chave (`issues.seq`, o servidor grava o novo teto **antes** de aplicar, então uma chave perdida numa falha nunca é reusada) e o rank (vizinhos lidos da ordem atual; `before`/`after` fora de ordem, `409 stale_address` com `details.fresh`; âncoras sem rank são ranqueadas no mesmo changeset) saem das mesmas linhas. O frontmatter v2 é planejado aqui, contra o YAML atual, nunca num cliente. `ctx.neighbors` não é preenchido: o planejador deriva os vizinhos das linhas completas, o que cobre também as âncoras sem rank.
- `ctx.me` é o usuário da sessão (`assignee:me`); `ctx.projects` (modelo, pastas, prefixo, `seq`) e os registros vêm das configurações, lidas de novo sob o lock.
- Ops v1 (`milestone.create`, `epic.create`, `sprint.create/plan/close`, `sprint.status`, argumentos de quadro de `issue.create/move`, campos `epic`/`milestone`/`sprint` de `issue.set`) num livro de modelo 2 → `409 unsupported_model`, antes de ler qualquer nota; ops só do v2 (`cycle.*`, `release.*`, `issue.rerank/relink/remap`, `project.set`) num livro de modelo 1 também. `note.move` de um projeto, ciclo ou release do modelo 2 acrescenta o nome antigo a `aliases`.
- Seguidor federado: `issue.create`, `issue.set key` e `project.migrate` respondem `403 forbidden` (o contador pertence ao servidor de origem).
- `card.promote` para um livro de modelo 2 ainda cria a issue do modelo 1 (falta o planejador no `lumi-spec`).

### `project.migrate`
- Precisa de `vault.manage` (além de `note.edit`, `note.create`, `note.move`): sessão apenas, nunca um token `lpk_` (`agent_forbidden`). O mesmo vale para `issue.remap`.
- Fase 1 (`project`, `map`, `promote_cards`, `after`): lê o texto das pastas dos projetos v1 e das notas de ciclo e release já existentes (alvos de fusão), converte no lugar (máx. 500 notas por pedido, `next`), um changeset por pedido. `dry_run` (do op ou do pedido) não escreve; o plano é idêntico ao da execução real (teste). Rodar de novo não escreve nada.
- Fase 2 (`finish: true`): move cada `project.md` para `Projetos/<título>.md` e, depois dos passos, grava `projects.model: 2` (auditoria `book_settings.set`). O changeset guarda o modelo anterior: desfazê-lo por completo (`POST /api/changesets/:id/revert`) volta `projects.model` a 1 (e desfazer o desfazer, a 2). Desfazer as notas editadas depois responde `409 stale_address` por nota, como sempre.

### Agentes (`lpk_`)
- Alcançam `issue.create/set/move/list`, `project.list/status`, `roadmap.read`, `cycle.*`, `release.*`. Ops destrutivos do registro (`cycle.close`, `issue.rerank`, `issue.relink`) esperam confirmação de uma pessoa. Além disso, um run cujas escritas de projetos passam de **20 notas distintas no total** (changesets anteriores do mesmo run mais o que o pedido planejado tocaria, contado por um dry run interno) espera confirmação com o motivo `bulk`. `project.migrate` e `issue.remap` exigem `vault.manage`, que está no piso fixo dos agentes.

## Links (`note.move`, `links.convert`)
- Ops de livro inteiro (`internal/notes/ops_links.go`): o planejador recebe todos os caminhos do livro (notas e anexos, estes pelo `SetAttachmentLister` = `files.Service.List`), o título de cada nota markdown (do banco) e o texto CRDT só das notas candidatas: a própria nota (`scope: note` / a nota movida) e as notas cujo arquivo em disco contém `[[` (para markdown), `](` (para wiki) ou o nome do arquivo de origem ou de destino (`note.move`, comparação sem acento/maiúsculas e com `%XX` decodificado). No máximo 5000 notas candidatas. Uma edição ao vivo ainda não espelhada em disco pode escapar do filtro (o espelho é imediato para escritas por op e com debounce para o WS).
- `args.note` / `args.path` sem `.md` são completados com `.md` quando a nota existe.
- `note.move`: o primeiro passo traz `move_to`; o executor confere que o texto é o planejado, move pelo caminho normal de renomear (`Update`: arquivo, `upsertMeta` → feed `vault.head`/`/changes`, federação `NoteMoved`, auditoria `note.move` com `old_path`/`new_path`) e aplica as reescritas dos links da própria nota; se elas falharem, move de volta. Os demais passos reescrevem os links das outras notas (e o `file` de nós de canvas). Anexos nunca são movidos. Precisa de `note.move` e `note.edit`.
- O changeset guarda `moved_from` na entrada da nota movida. Desfazer reverte as reescritas (nota a nota, em ordem inversa) e por último move a nota de volta; exige que ela ainda esteja no caminho novo (senão `409 stale_address`) e que o antigo esteja livre (`409 conflict`). Desfazer o desfazer move de novo. Desfazer um move pede também `note.move`.
- `link_style` (opcional no corpo do pedido: `markdown`, o padrão, ou `wiki`) vira `ctx.link_style` dos planejadores que escrevem links (`card.promote`). Entra no hash de idempotência.
- `note.create` com caminho `.canvas` sem `kind: canvas` → `422 invalid_args` (use `canvas.create` ou `kind`).

## Modelos e regras de pasta (SPEC-TEMPLATES)
- `ctx` de todo planejador leva `now` (relógio no fuso do livro, `YYYY-MM-DDTHH:MM:SS`), `book` (nome do livro), `templates` (`templates.folder` das configurações, padrão `Modelos`) e `rules` (as regras de pasta de `vaults.book_settings`).
- `note.create`, `task.promote`, `card.promote` e `daily.open` recebem, além das notas de sempre, a nota de modelo que o argumento `template` nomeia e a de cada regra (o primeiro candidato existente de `TemplateCandidates`: pasta de modelos, depois a raiz; `.md` antes de `.canvas`). O planejador escolhe a regra (prefixo de pasta mais longo). `task.promote` lê também `args.note`.
- `template.list` recebe as notas sob a pasta de modelos (no máximo 201, em ordem de caminho; o planejador lista 200 e marca `truncated`).
- `template.insert` (op de nota): antes de planejar, o executor lê o modelo (texto CRDT + frontmatter do disco) e o entrega em `ctx.template`; modelo ausente → `404 not_found`. As chaves de frontmatter que a nota não tem entram pelo caminho de meta (PATCH por chave), `tags` são unidas.
- `PATCH /api/vaults/:vault/settings` aceita `templates: {folder}` e `rules: [...]` (a lista inteira substitui a anterior; `[]` limpa), validados por `ops.NormalizeTemplateSettings` (pastas e modelos dentro do livro, sem segmentos ocultos, no máximo 50 regras, pastas únicas, `kind` coerente com a extensão do modelo, no máximo um `promote_target`). `GET` devolve `templates.folder` e `rules` com os padrões aplicados. Auditoria `book_settings.set` com `templates`/`rules`.
- O `POST /api/vaults/:vault/notes` (REST) não aplica regras: sincronização e importação criam o arquivo como veio. Quem quer regras usa `note.create` por `/ops`.

## Busca (`search`)
- O registro marca `search` como `executor: server`, `scope: vault`: não há planejador de texto, então o executor responde ele mesmo (`internal/notes/ops_search.go`). O op não leva `note` nem `epoch` (`422 invalid_args`); `args.book` é o seletor de livro do CLI e é ignorado (o livro é o da rota). Precisa de `note.read`.
- Varredura linear das notas no disco (fonte da verdade; escritas por op espelham na hora, edições ao vivo chegam depois do espelho com debounce), em ordem de caminho, no máximo 5000 notas, até o índice do WP 2.8. As regras são as da busca local do CLI (`tui-client` `localSearch`), para livro ligado e local responderem igual: `text` linhas que contêm a consulta (sem diferenciar maiúsculas); `title` título ou nome do arquivo; `tag` tag do frontmatter igual à consulta (`#` opcional) ou `#consulta` no corpo; `link` `[[consulta` no corpo.
- Resultado: `{"hits": [{note, path, title, line?, text?}], "truncated": bool}`, um acerto por linha (por nota em `title` e na tag do frontmatter), `limit` padrão 20 (máximo 50 pelo esquema). `line` conta as linhas do corpo, como `note.read`. Leitura: não cria changeset.

## Origem (§10.5)
- Vem da credencial, nunca do corpo: `op:<client>` da sessão. O cliente declara o tipo uma vez, no login, cadastro ou resgate de link de dispositivo (`"client": "web" | "tui" | "apple" | "cli"`), gravado em `sessions.client` (migração 0013). Sem `client`, a sessão é `cli` (clientes antigos continuam funcionando); valor desconhecido → `400`.
- Desfazer grava `<origem original>:revert`.
- Tokens de agente `lpk_` (WP 3.1, `docs/AI.md`): origem `ai:<runtime>` do token em `OpsOrigin`; permissões = papel ∩ escopo ∩ `ai_policy`; 60 escritas/min por token; `409 needs_confirmation` para escrita destrutiva ou de execução contaminada, aprovada só por uma sessão `web`/`apple`/`tui`.
- `note_yjs_updates.origin_kind` guarda a origem e `note_yjs_updates.changeset_id` o changeset.

## Idempotência (§10.4)
- Só para pedidos que escrevem, sem `dry_run`. Tabela `op_requests (user_id, idempotency_key)`, 24 h. O hash é o SHA-256 do pedido canônico (sem a chave, chaves de objeto ordenadas) ligado ao vault.
- Mesma chave e mesmo hash: a resposta guardada é repetida com o cabeçalho `Idempotent-Replayed: true`. Hash diferente: `422 idempotency_mismatch`. Pedido ainda rodando: `409 conflict`; uma reserva pendente há mais de 2 min é retomada.
- Pedido que não aplicou nada não guarda a chave: repetir roda de novo.

## Changesets (§12)
- Um por pedido que aplicou algo: `changesets (id = cs_<ULID>, user_id, vault_id, origin, note_ids, ops, inverse, reverts, reverted_by)`. `ops` guarda nomes, ids, caminhos e endereços (nunca texto livre); `inverse` guarda, por nota e por op, as edições inversas e o texto que cada uma deve remover.
- Desfazer: só o dono; reconfere permissões, espelho e selado; aplica as inversas nota a nota em ordem inversa. Se o texto que o changeset escreveu mudou (deriva), a nota responde `409 stale_address` e não é tocada; as outras desfazem (`207`). Uma nota criada pelo changeset é apagada se o texto ainda for o que o op escreveu. Desfazer duas vezes → `409 conflict`. Desfazer é um changeset (desfazê-lo refaz).
- Limitação: os deslocamentos são os do momento da escrita; uma edição posterior **antes** do trecho tocado desloca o texto e o desfazer responde `stale_address`. Edições depois do trecho não atrapalham.
- Retenção de 30 dias (limpeza a cada hora, com `op_requests`). Apagados junto com a nota (em `NoteStore.Delete`), o vault e o usuário (LGPD).

## Auditoria
- `note.op` por pedido aplicado: `{ops: [nomes], count, changeset_id, origin, notes: [ids]}`.
- `note.meta` por patch de frontmatter, `note.create` por nota criada, `changeset.revert` por desfazer. Nunca texto de nota.

## Planejadores
- Cópia de `lumi-spec` em `internal/specops` (registro, `go/ops`, vetores). O servidor compila sozinho (CI e imagem usam só este repositório), por isso copia em vez de `replace`. Atualizar: `scripts/sync-spec.sh [../spec]`; `internal/specops/sync_test.go` falha se a cópia divergir de um checkout do spec ao lado (ou `LUMI_SPEC_DIR`). Commit copiado em `internal/specops/SPEC_COMMIT`.
- Os vetores de nota única do spec rodam pelo executor HTTP (`TestOps_SpecVectorsThroughExecutor`); ficam de fora os que usam frontmatter inline, `seed` ou `stamp` explícitos. Os vetores `projects2` (`ops.json`, `migrate.json`) rodam pelo executor como dry run (`TestProjects2_*VectorsThroughExecutor`); ficam de fora os que injetam `ctx.neighbors` (o executor os deriva) e um com argumentos que o esquema recusa antes do planejador.

## Ponta a ponta (`scripts/e2e-ops.sh`)
- Roda o servidor (binário nativo, Postgres 16 num contêiner descartável), o binário `lumi` de um checkout do `lumi-tui` (`LUMI_TUI_DIR`, padrão `../tui-client`) e um par Yjs ao vivo só de leitura (`scripts/e2e/wswatch`), com `HOME`/XDG do CLI num diretório temporário. Confere `op --list`, `read`, `outline`, `board`, `card move` visto ao vivo pelo WS, `task toggle`, `append`, `search`, um `207`, `--dry-run`, repetição idempotente, `changes`, `undo` (e `undo` depois de deriva → saída 5), Viewer escrevendo → saída 8, sessão `client=tui` e origens `op:tui`.
- `make e2e-ops` ou `bash scripts/e2e-ops.sh` (precisa de docker/colima, go, curl, jq e `make libyrs`). `LUMI_SPEC_DIR=../spec` compila o CLI contra um checkout do `lumi-spec` por um modfile temporário (o `go.mod` não muda); `E2E_KEEP=1` guarda logs e o contêiner.
