# Importação em lote (`POST /api/vaults/:vault/import`)

Como o servidor implementa `docs/SPEC-LIVROS-SERVIDORES.md` §2.4 e §2.7 do repositório guarda-chuva (onda L0): subir uma pasta local para um livro do servidor. A especificação é normativa; aqui ficam o formato, os limites e as escolhas do servidor. Anexos continuam em `PUT /files/*` (`FILES.md`).

## Quem pode

- Sessão apenas: um token `lpk_` recebe `403 agent_forbidden` (a rota também não está na allowlist de agentes).
- `note.create` na rota (Viewer, Commenter e quem não é membro recebem `403 capability_missing`). Livro espelho: `403 mirror_read_only`.
- `on_conflict=overwrite` exige também `note.edit`; sem ele a entrada volta `skipped` com `error: "forbidden"`.
- Limites por pedido: 100 notas e 8 MiB de texto (`413 batch_too_large`); corpo JSON até 12 MiB. Taxa: 1200 notas/min por usuário e 3000 por livro (`429` com `Retry-After`); as simulações têm um limite próprio, do mesmo tamanho, e não gastam o da importação.

## Pedido

```json
{"job":"<ulid>","dry_run":false,"on_conflict":"keep_both|skip|overwrite",
 "notes":[{"key":"<ulid>","path":"a/b.md","content":"<texto verbatim>","mtime":"2026-01-02T03:04:05Z"}]}
```

`?dry_run=1` equivale a `"dry_run": true`. `on_conflict` ausente = `keep_both`. Campos desconhecidos são `400`.

## Resposta (200)

```json
{"job":"…","dry_run":false,"vault_head":42,"counts":{"created":3,"exists":1},
 "results":[{"key","note_id","path","status","epoch","conflict":{"kind":"id|path","other_note_id","other_path"}|null,
             "resolution":"keep_both|overwrite","clamped":true,"error":"…"}]}
```

Uma entrada por item, na ordem do pedido. `status`: `created`, `exists` (texto idêntico, CRLF = LF), `conflict` (só com `on_conflict=skip`: nada escrito), `skipped` (`forbidden`, `request_in_progress`, `write_failed`, `internal`, `unavailable`: o servidor está ocupado com o livro, reenvie), `invalid` e `updated` (overwrite: uma edição, época igual). `epoch` é o `crdt_epoch` da nota (`null` na simulação). Na simulação, `note_id` e `other_note_id` também são `null` quando a nota receberia um id opaco: ele é sorteado só na hora de gravar. `clamped`: uma data no futuro virou "agora" na linha do banco (o arquivo não muda).

Erros por entrada (`invalid`): `invalid_key`, `invalid_path` (`domain.ValidateNotePath`), `too_large` (> 4 MiB), `invalid_utf8`, `invalid_nul`, `invalid_frontmatter`, `invalid_canvas`, `invalid_id`, `invalid_mtime`, `idempotency_mismatch`, `id_rewrite_failed`.

## Regras

- **Bytes**: o conteúdo é gravado como veio (frontmatter incluso, CRLF mantido); o servidor nunca acrescenta frontmatter.
- **Id**: `id` do frontmatter; senão o id derivado do caminho (slug do caminho sem `.md`, `/` vira `-`); um `.canvas` é reconhecido só pelo caminho, e um novo recebe um id opaco (`n….canvas`); só na raiz do livro o id é o nome do arquivo, quando ele já tem a forma de id e está livre (`meu-plano.canvas`). Dentro de pasta restrita o id é opaco.
- **Datas**: `created_at`/`updated_at` do frontmatter, senão `mtime`, senão agora; futuro vira agora.
- **Conflito**: `id` (mesmo id, outro texto ou outro caminho) ou `path` (outra nota ocupa o caminho). `keep_both` grava `<nome> (importado).md` (`(importado 2)`, …) com id novo quando o id colidiu (a linha `id:` da cópia é reescrita); uma cópia idêntica de uma execução anterior vira `exists`. `overwrite` troca o texto da nota do servidor como diff ranged pelo hub (mesma `crdt_epoch`).
- **Época**: cada nota criada começa uma história nova (`crdt_epoch` novo, doc semeado do arquivo). Reexecutar nunca muda épocas.
- **Idempotência**: por `(usuário, key)` em `op_requests` (`import:<key>`, sha256 de livro|caminho|texto|política, TTL 24 h; sem migração). Só `created`/`updated` ficam guardados; repetir devolve `exists`. A mesma `key` com outro conteúdo: `invalid idempotency_mismatch`. Depois do TTL, a comparação de texto também dá `exists`.
- **Simulação**: mesmos status da execução real, nada escrito, nenhuma `key` consumida; duplicatas dentro do lote são planejadas igualmente.
- **Efeitos**: um `vault.head` e uma linha de auditoria `import.batch` por lote real (só contagens e `job`, nunca caminhos ou texto). Lotes do mesmo livro rodam um de cada vez.

`GET /api/info` ganha `max_file_mb` (`LUMI_MAX_FILE_MB`). Vetores: `spec/vectors/books-servers/import.*.json`, rodados por `internal/notes/import_vectors_test.go`.
