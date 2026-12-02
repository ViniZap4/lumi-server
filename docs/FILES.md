# Anexos (arquivos binários, v1)

Como o servidor guarda e serve imagens, mídia e PDF dos livros. O contrato normativo está em `SPEC.md`, seção "Files (attachments v1)", no repositório guarda-chuva. Aqui ficam a operação, os limites e o que ainda falta.

## Onde ficam

- Os anexos são arquivos comuns dentro da pasta do livro (`$LUMI_ROOT/<slug>/...`), fora do CRDT. O disco é a fonte da verdade dos bytes.
- O Postgres guarda só o log de mudanças (`vault_files`, migração `0016`): uma linha por caminho com a última operação (`put` ou `delete`), o sha256, o tamanho e o `seq` do livro. Esse log alimenta `vault.head` no feed e a lista `files` de `GET /changes`.
- Backup: os anexos entram no backup da pasta `$LUMI_ROOT` junto com as notas. A tabela `vault_files` entra no dump do Postgres; perder a tabela só atrasa o aviso de mudança para os clientes (a listagem lê o disco).
- Um arquivo colocado direto no disco (cópia, rsync, git) aparece na listagem `GET /files`, mas não gera `vault.head`: o TUI o pega no próximo `lumi vault sync`.

## Rotas (API pública, sessão obrigatória)

| Método e rota | Permissão | O que faz |
|---|---|---|
| `PUT /api/vaults/:vault/files/*caminho` | `note.create` (novo) ou `note.edit` (substituir) | envia o corpo cru; `If-None-Match: *` → `412` se já existe |
| `GET /api/vaults/:vault/files/*caminho` | `note.read` | bytes, `ETag` sha256, `304`, `Range` |
| `GET /api/vaults/:vault/files?prefix=pasta/` | `note.read` | lista `[{path,size,mime,sha256,updated_at}]` |
| `DELETE /api/vaults/:vault/files/*caminho` | `note.delete` | apaga; `204` |

Tokens de agente `lpk_` são recusados (`403 agent_forbidden`). Livros espelho só leem (`403 mirror_read_only` na escrita).

## Configuração

| Variável | Padrão | Efeito |
|---|---|---|
| `LUMI_MAX_FILE_MB` | `25` | tamanho máximo de um anexo (1 a 1024). Acima → `413 file_too_large` com `max_bytes`. |

- O limite geral de corpo da API continua 4 MiB. Com `StreamRequestBody`, um corpo maior chega como stream e só a rota de envio de anexo pode lê-lo; nas outras rotas o servidor responde `413 body_too_large` (também para corpo chunked acima de 4 MiB).
- O envio respeita o `ReadTimeout` do servidor (30 s): numa conexão lenta, 25 MB precisam de uns 0,9 MB/s. Se for preciso aceitar arquivos maiores ou redes lentas, aumente o timeout junto com o limite.
- Proxy na frente da API: o Tailscale Serve não limita corpo. Um nginx na frente precisa de `client_max_body_size` igual ou maior que `LUMI_MAX_FILE_MB`.

## Tipos aceitos

png, jpg/jpeg, gif, webp, avif · mp4, webm, mov · mp3, m4a, ogg, wav · pdf. A extensão e a assinatura do conteúdo precisam bater (um `.png` que é SVG ou HTML → `415 unsupported_type`). Nada de SVG ou HTML na v1: o `GET` serve bytes do usuário na origem da API, sempre com `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox` e `Content-Disposition: inline`. Notas (`.md`, `.canvas`) nunca passam por estas rotas.

## Caminhos

Mesmas regras das notas: relativo ao livro, sem `..`, sem segmentos começando com `.` (nada em `.lumi/` nem arquivos ocultos), sem barra invertida nem caracteres de controle. Link simbólico como arquivo é recusado; pasta que aponta para fora do livro ou para uma pasta oculta também. O envio grava num arquivo temporário oculto (`.lumi-upload-*`) na mesma pasta e troca de uma vez (rename, ou hard link quando o envio só pode criar). Se o processo cair no meio, sobra no máximo um `.lumi-upload-*` que pode ser apagado à mão.

## Auditoria

`file.put` (`path`, `size`, `sha256`, `mime`, `created`) e `file.delete` (`path`, `size`), com usuário, IP e user agent, como as notas.

## Fora da v1

Federação e espelhos (os anexos não vão para outros servidores; um espelho só serve o que está no próprio disco), cópia de livro com anexos, cota por livro, SVG, cache offline nos clientes.
