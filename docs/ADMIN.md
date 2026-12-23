# API de administração do servidor

Contrato entre o `lumi-server` e um futuro painel de administração. Espelha os comandos do terminal (`lumi-server token|user|session|vault|federation|mirror|audit|status`): mesmas regras, mesmas recusas. Inspirado no ADR 0037 do porvia; as diferenças estão no fim.

## Transporte
- Listener próprio em `LUMI_ADMIN_ADDR` (ex.: `0.0.0.0:8081` na rede interna do compose, sem porta publicada). Vazio: desligado. Não confundir com `LUMI_ADMIN_USERNAME`/`LUMI_ADMIN_PASSWORD`, que só criam o primeiro usuário.
- Recusa subir (código de saída 78) se colidir com a API pública (`LUMI_BIND_ADDR:LUMI_PORT`), comparando endereços resolvidos: mesma porta e hosts que se sobrepõem (`0.0.0.0`/`::` cobrem tudo; `localhost`, `127.0.0.1`, `::1` e `::ffff:127.0.0.1` são o mesmo loopback; um nome de host não resolvido na mesma porta também é recusado). A porta é aberta na partida: se estiver ocupada, o servidor não sobe.
- Fora do loopback, avisa no log: o lumi não termina TLS, então o token trafega em claro; use só numa rede privada.
- IP do cliente: `X-Forwarded-For` só vale quando o par TCP está em `LUMI_ADMIN_TRUSTED_PROXIES` (lista de CIDRs ou IPs; no compose, `172.16.0.0/12`). O cabeçalho é lido da direita para a esquerda e vale o primeiro salto que não é proxy confiável. O painel deve enviar o IP de quem o usa: vai para a auditoria e para o limite de falhas.
- Mesmos timeouts da API pública (leitura 30 s, escrita 60 s, ociosidade 120 s) e os mesmos cabeçalhos de segurança, mais `Cache-Control: no-store`. Corpo limitado a 16 KiB (`413`). Sem CORS: quem chama é o servidor do painel, nunca o navegador.
- Base `/admin/v1`. Toda rota exige `Authorization: Bearer lpa_…` (token) ou `Bearer lps_…` (sessão de admin), exceto `POST /admin/v1/session`, que faz o login por senha. Rotas desconhecidas sob `/admin/v1` respondem `404` só depois da autenticação.
- `GET /admin/healthz` responde `200 {"status":"ok"}` sem token, para o healthcheck do contêiner.
- Datas em RFC 3339 UTC (como o resto da API do lumi); `null` quando não há.
- Corpo JSON estrito: `Content-Type: application/json`, campos desconhecidos e dados depois do objeto são recusados com `400`.

## Estabilidade e contrato OpenAPI
- Descrição legível por máquina: `docs/openapi/admin-v1.yaml` (OpenAPI 3.1). Cobre todas as rotas de `/admin/v1`, o `GET /admin/healthz` e as rotas públicas de organização, grupos, concessões e pastas restritas que um cliente de administração usa com sessão de usuário (`/api/org…`, `/api/groups…`, `/api/me/groups`, `/api/vaults/{vault}/grants…`, `/api/vaults/{vault}/folders…`, `/api/auth/step-up`). Para cada rota: autenticação, corpo, resposta, todos os códigos de erro (`{"error": "<código>"}`) e o step-up (`428 step_up_required`, marcado com `x-lumi-step-up`).
- Dois testes mantêm o arquivo honesto: `internal/admin/openapi_drift_test.go` percorre a tabela de rotas do Fiber e reprova rota registrada que falta no arquivo ou rota documentada que não está registrada; `internal/admin/openapi_samples_test.go` valida contra o esquema toda resposta que os testes de handler do pacote recebem (status não documentado ou corpo fora do esquema reprova).
- `/admin/v1` é estável dentro da v1. Dentro dela só entram mudanças aditivas: rotas novas, campos opcionais novos no corpo de entrada, campos novos nas respostas, códigos de erro novos num status já documentado. Clientes devem ignorar campos que não conhecem e tratar um código desconhecido pelo status.
- Nunca dentro da v1: remover ou renomear rota, campo ou código de erro; mudar o tipo ou o significado de um campo; tornar obrigatório um campo opcional; trocar o status de uma resposta documentada.
- Remoção ou mudança incompatível só numa `/admin/v2`, e a rota ou o campo antigo precisa levar o cabeçalho `Deprecation` (com `Sunset` quando houver data) por pelo menos uma release antes de sair, com aviso nas notas da release.
- Toda mudança de contrato atualiza `docs/openapi/admin-v1.yaml` no mesmo commit. Uma correção que alinha o código ao contrato documentado não conta como quebra.
- As rotas públicas documentadas no mesmo arquivo seguem a mesma regra.
- Contrato em uma linha: o arquivo OpenAPI é o contrato, só crescem rotas e campos, nada some sem aviso de uma release e uma `/admin/v2`, e o teste de deriva (`go test ./internal/admin/ -run OpenAPI`) reprova o commit que deixar código e arquivo divergentes. O resumo para integradores está em `docs/INTEGRATION.md` §9.

## Tokens
- `lpa_` + 32 bytes aleatórios em base64url (47 caracteres); o banco guarda só o SHA-256 (`admin_tokens.token_hash`).
- Criados só no terminal: `lumi-server token create <nome> [--ttl 30d]` imprime o token uma única vez, sozinho no stdout (`TOKEN=$(lumi-server token create painel)`). `token list` e `token revoke <id>` completam. A API lista e revoga, mas nunca cria: um token vazado não se perpetua.
- Nome: 1 a 64 caracteres, sem caracteres de controle. Validade padrão de 30 dias, mínima de 1 minuto e máxima de 1 ano (`--ttl` aceita `720h`, `90m` ou `30d`).
- `last_used_at` é gravado no máximo uma vez por minuto.
- Token ausente, malformado, desconhecido, expirado ou revogado (ou um token de sessão de usuário da API pública): sempre `401 {"error":"unauthorized"}` com `WWW-Authenticate: Bearer realm="lumi-admin"`. Só as falhas gastam e consultam o limite por IP (10 de rajada, uma a mais a cada 6 s; IPv6 agrupado por /64); acima dele, as falhas recebem `429 {"error":"rate_limited","retry_after_s":N}` com `Retry-After`. Um token válido passa sempre, mesmo desse IP.

## Login com conta de usuário (sessões `lps_`)
- Administradores do servidor são usuários comuns com a marca `server_admin` (migração 0009). Quem dá ou tira a marca: o terminal (`lumi-server admin grant|revoke <user>`), a API (`POST /users/{id}/server-admin`) ou a partida inicial. O admin criado por `LUMI_ADMIN_USERNAME`/`LUMI_ADMIN_PASSWORD` num banco vazio já nasce com a marca. Num servidor antigo (antes da 0009) sem nenhum administrador marcado, a partida dá a marca a `LUMI_ADMIN_USERNAME` só se a conta existir, estiver ativa e a senha dela ainda for `LUMI_ADMIN_PASSWORD`; se não, use `lumi-server admin grant <user>`. A migração em si nunca marca ninguém.
- `POST /admin/v1/session` com `{"username", "password"}` (sem token). Passa pelas mesmas regras do login público: bcrypt (com hash falso para usuário inexistente, mesmo custo), limites em memória por IP e por usuário compartilhados com `POST /api/auth/login`, e o bloqueio persistente (`failed_logins`/`locked_until`): senha errada conta, sucesso zera. Por cima, vale o limite de falhas por IP do listener de admin (o mesmo dos tokens): sem saldo, a tentativa é recusada com `429` antes de conferir a senha.
- Exige `server_admin`. Usuário inexistente, senha errada (inclusive durante um bloqueio), conta desativada e conta sem a marca recebem a mesma resposta, `401 {"error":"invalid_credentials"}`. Só um administrador bloqueado que acerta a senha recebe `423 {"error":"account_locked","retry_after":N}` com `Retry-After` (N em segundos); limite estourado, `429 {"error":"rate_limited","retry_after_s":N}` com `Retry-After`. Toda recusa grava `admin.login_failed` na auditoria (`reason`, nome de usuário mascarado, `user_id` quando a conta existe, IP e user agent). Senha certa de quem não é admin não conta para o bloqueio.
- Sucesso: `201 {"token": "lps_…", "id", "name": "session", "kind": "session", "expires_at", "user": {"id", "username"}}`. `lps_` + 32 bytes aleatórios em base64url (47 caracteres), guardado só como SHA-256 em `admin_tokens` (`kind = 'session'`, `user_id`). Vale 12 h, sem renovação (o banco recusa mais que isso). Auditoria `admin.session.create` com o usuário em `user_id`.
- A sessão vale em todas as rotas, como um token. Deixa de valer na hora se o usuário perde a marca, é desativado, troca a senha (pela API pública ou pelo admin), tem as sessões encerradas (`DELETE /users/{id}/sessions`) ou é apagado (as sessões dele somem junto, por `ON DELETE CASCADE`).
- `DELETE /admin/v1/session` encerra a sessão da própria chamada (`204`, auditoria `admin.session.logout`); com um token `lpa_` responde `409` (token se revoga por id). As sessões aparecem em `GET /tokens` com `kind: "session"` e o usuário, e `DELETE /tokens/{id}` também as revoga.
- Sessões expiradas ou revogadas há mais de 30 dias são apagadas quando outra sessão é criada.
- Nas ações feitas com uma sessão, a auditoria leva `token_id` = id da sessão e `token_name` = `"session"`; quem era o usuário se descobre pela sessão (que some no apagamento LGPD dele).

## Rotas
Todas sob `/admin/v1`.

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /status` | — | `{"version", "schema_version", "schema_dirty", "pending_migrations", "users", "sessions", "vaults", "notes", "federations", "feed_connections", "ws_connections", "started_at", "db_latency_ms", "users_disabled", "users_locked", "crdt_bytes", "logins_24h", "login_failures_24h", "invites_active", "go_version", "token": {"id", "name", "expires_at"}}` |
| `GET /users?q={texto}&state=active\|disabled\|locked&server_admin=true` | — | página de usuários por `username`; `q` filtra por trecho do nome de usuário ou de exibição, sem diferenciar maiúsculas; `server_admin=true` deixa só os administradores |
| `GET /users/{id}` | — | um usuário, com `"owned_vault_ids": [...]` (sempre presente; `[]` quando não possui livro) |
| `POST /users` | `{"username", "password", "display_name"?}` | `201` usuário |
| `POST /users/{id}/password` | `{"password"}` | `204`; zera falhas e bloqueio e encerra todas as sessões do usuário; step-up; token `lpa_` não troca a senha de um administrador do servidor (`403 session_required`) |
| `POST /users/{id}/disable` | — | `204`; encerra as sessões; idempotente |
| `POST /users/{id}/enable` | — | `204`; idempotente |
| `POST /users/{id}/unlock` | — | `204`; zera `failed_logins` e `locked_until` |
| `POST /users/{id}/server-admin` | `{"enabled": bool}` | `204`; dá ou tira a marca `server_admin`; idempotente; tirar a do último administrador ativo (não desativado) responde `409 {"error":"conflict","detail":"last_server_admin"}`, inclusive de si mesmo; tirar encerra as sessões `lps_` do usuário; dar e tirar pedem step-up; token `lpa_` não dá a marca (`403 session_required`), só tira |
| `DELETE /users/{id}?delete_owned_vaults=true` | — | `204`; apagamento LGPD (abaixo) |
| `DELETE /users/{id}/sessions` | — | `200 {"revoked": n}`; encerra todas as sessões do usuário (desconecta em todo lugar); auditado mesmo com `n` zero |
| `GET /sessions?user={id}` | — | página de sessões, mais novas primeiro; sem `user`, todas |
| `DELETE /sessions/{id}` | — | `204` |
| `GET /vaults?user={id}&q={texto}` | — | página de cofres por `slug`; com `user`, os que ele possui ou dos quais é membro; `q` filtra por trecho do slug ou do nome |
| `GET /vaults/{id}` | — | um cofre |
| `GET /vaults/{id}/members` | — | `{"members": [...], "roles": [...]}`: membros locais (o dono primeiro, depois por nome) e papéis por nome; cada papel traz `level` (`admin`, `edit`, `comment`, `read` ou `none`) e `sensitive` |
| `PUT /vaults/{id}/members/{user}` | `{"role_id"}` | `201` pessoa adicionada, `200` papel trocado ou igual; o corpo é o membro; regras em "Pessoas nos livros" |
| `DELETE /vaults/{id}/members/{user}` | — | `204`; tira o papel direto; o acesso por grupo ou pela organização continua |
| `GET /users/{id}/books?q=&limit=&cursor=` | — | `{"items": [...], "next_cursor"}`: livros que a pessoa alcança, por `slug`, com `level`, `via`, `ceilings`, papel direto, concessões de grupo e da organização; `managed: false` com `managed_reason` (`personal`, `mirror`, `federated`) quando as duas rotas acima recusam o livro |
| `DELETE /vaults/{id}` | — | `204`; apaga notas, papéis, membros, convites e vínculos de federação, e o diretório |
| `GET /federations?vault={id}&mode=replica\|mirror` | — | página de vínculos de federação por criação; `mode` filtra réplicas ou espelhos |
| `GET /federations/{id}` | — | um vínculo (com o progresso da carga inicial quando é o lado espelho e o servidor está no ar) |
| `DELETE /federations/{id}` | — | `204`; revoga (a linha fica com `status: "revoked"`; o cofre local fica); `409` se já não estava ativo |
| `POST /federations/{id}/pause` | — | `200` vínculo; para o vínculo sem revogar: o seguidor deixa de discar e o servidor de origem recusa o desafio e derruba a sessão aberta; `409` se o vínculo não está ativo |
| `POST /federations/{id}/resume` | — | `200` vínculo; desfaz a pausa |
| `POST /federations/{id}/resync` | `{"note_id"?}` | `200` vínculo; só no lado espelho de um espelho: esquece o progresso (`home_seq`) e reconecta com uma passada completa (manifesto + Step1 de cada nota); com `note_id`, reconstrói só aquela nota (descarta o histórico CRDT local, mesma época, e pede o estado completo à origem); precisa do servidor no ar e do vínculo conectado, senão `409` |
| `GET /invites?vault={id}&state=active\|all` | — | página de convites de cofre, mais novos primeiro; `state` padrão `all` |
| `DELETE /invites/{id}` | — | `204`; revoga o convite; idempotente (já revogado também responde `204` e é auditado) |
| `POST /session` | `{"username", "password"}` | sem token; `201` sessão de admin (acima); `401 mfa_required` com fator (abaixo) |
| `POST /session/mfa` | `{"mfa_token", "method", "code"}` | sem token; `201` sessão de admin |
| `POST /step-up` | `{"password", "method"?, "code"?}` | `200 {"expires_at"}`; só `lps_` |
| `POST /users/{id}/mfa/reset` | `{"username"}` | `200 {"factors": n}`; encerra as sessões e avisa o usuário; token `lpa_` não redefine o de um administrador do servidor (`403 session_required`) |
| `DELETE /session` | — | `204`; encerra a sessão `lps_` da chamada; `409` com token `lpa_` |
| `GET /tokens` | — | página de tokens e sessões de admin por criação |
| `DELETE /tokens/{id}` | — | `204`; revoga (o próprio também, com efeito na próxima chamada); idempotente |
| `GET /audit?before={id}&limit={n}&scope=all\|admin&user={id}&vault={id}&action={ação}&since={data}&until={data}` | — | `{"entries": [...], "more", "next"}`, mais novas primeiro; `limit` padrão e máximo 100; `next` é o `before` da próxima página |

### Pessoas nos livros
Contrato: `docs/SPEC-ADMIN.md` §2.11. Funciona sem organização e nunca toca no conteúdo das notas.

- Só com sessão `lps_`: token `lpa_` recebe `403 session_required` (não há conta a quem atribuir a mudança).
- `PUT` na própria conta é sempre `409 self_action`; `DELETE` da própria conta é permitido. Para entrar num livro de grupo ou da organização, use `POST /vaults/{id}/self-add`.
- Recusas, nesta ordem: livro pessoal `409 book_kind`; espelho `403 mirror_read_only`; livro seguido de outro servidor `409 federated`; conta inexistente (ou, no `DELETE`, que não é membro direto) `404`; papel de outro livro `422 unknown_role`; dono do livro `409 owner_protected`; único com o papel semente Admin `409 sole_admin`; conta desativada `409 conflict` (pode ser removida ou reduzida, nunca adicionada nem ampliada); livro arquivado `423 vault_archived` (só no `PUT`); step-up `428 step_up_required`, sempre por último.
- Step-up: ao adicionar, ao ampliar o papel e quando o papel atual ou o novo é sensível. Repetir o mesmo papel responde `200` sem gravar nada.
- Adicionar apaga o convite pendente dirigido àquela conta para o livro.
- Auditoria no log do próprio livro: `member.add`, `member.role_change` e `member.remove`, com `via: "admin"`, `actor: "admin"` e `token_id`. Os administradores do livro recebem `vault.access` com `reason` `admin_member_add`, `admin_member_role` ou `admin_member_remove`; a pessoa recebe um `notice` com o mesmo `reason`.
- Sockets que perderam o acesso fecham em até 5 s. Livro com seguidores: a mudança vai no próximo estado de controle assinado.

### Organização, grupos e acesso (onda E1)
Contrato: `docs/SPEC-ENTERPRISE.md` (§3–§7, §15.1, §16.1). Sem organização, nada muda: estas rotas respondem `422 org_required` (menos `POST /org`) e os payloads de sempre não ganham campos novos. As rotas de admin agem com a posição do dono da organização, que nunca alcança livro pessoal. Onde a tabela diz "step-up", a sessão `lps_` precisa de `POST /step-up` nos últimos 5 minutos (`428 step_up_required`); token `lpa_` passa onde a rota o aceita. Papel sensível é o que tem curinga, `members.*`, `roles.*`, `vault.*`, `folder.manage` ou `book.kind`.

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /org` | — | a organização, ou `404` sem ela |
| `POST /org` | `{"name", "slug", "default_role"?, "audit_retention_days", "owners": [ids]}` | `201`; todas as contas viram membros, as de `owners` viram `owner`; `409 org_exists` se já há uma; retenção de 30 a 3650 dias; step-up |
| `PATCH /org` | `{"name"?, "default_role"?}` | a organização |
| `DELETE /org` | — | `204`; `409 org_in_use` enquanto houver grupo, livro de grupo ou da organização, ou concessão `org`; step-up |
| `GET /org/members?q=&after=&limit=` | — | página de membros com o papel na organização |
| `PATCH /org/members/{id}` | `{"role": "owner"\|"admin"\|"member"\|"guest"}` | `204`; `409 last_org_owner` ao rebaixar o último dono; step-up quando o papel antigo ou o novo é `owner` ou `admin` |
| `GET /groups`, `GET /groups/tree`, `GET /groups/{id}` | — | grupos (lista plana ou árvore) |
| `POST /groups` | `{"slug", "name", "parent_id"?, "description"?}` | `201`; `409 group_exists`, `409 group_depth` (no máximo 5 níveis), `422 unknown_group` |
| `PATCH /groups/{id}` | `{"name"?, "description"?}` | o grupo |
| `DELETE /groups/{id}` | — | `204`; `409 group_has_children` ou `409 group_owns_books`; step-up |
| `POST /groups/{id}/parent` | `{"parent_id": id\|null}` | `204`; `409 group_cycle`, `409 group_depth`; step-up |
| `GET /groups/{id}/members` | — | membros com `owner`, `maintainer` ou `member` |
| `PUT /groups/{id}/members/{user}` | `{"role"}` | `204`; `409 last_group_owner` se o grupo é dono de livros e perderia o último dono; só sessão `lps_`; step-up para entrar você mesmo e para tornar alguém dono de um grupo que é dono de livros |
| `DELETE /groups/{id}/members/{user}` | — | `204`; livros de grupo que a pessoa possuía passam ao dono mais antigo do grupo (`vault.owner_auto_transfer`); step-up quando algum livro muda de dono |
| `GET /users/{id}/groups` | — | grupos da conta, com papel e origem |
| `GET /vaults/{id}/grants` | — | concessões do livro (`subject_kind` `group` ou `org`, papel, `no_inherit`) |
| `PUT /vaults/{id}/grants` | `{"subject_kind", "subject_id"?, "role_id", "no_inherit"?}` | `200`/`201` concessão; livro pessoal `409 book_kind`; livro federado `409 federated`; espelho `403 mirror_read_only`; só sessão `lps_`; step-up quando o papel novo ou o atual é sensível; conceder à organização inteira ou a um grupo seu avisa os administradores do livro |
| `DELETE /vaults/{id}/grants/{grant}` | — | `204`; step-up quando o papel é sensível |
| `POST /vaults/{id}/self-add` | `{"role"}` ou `{"role_id"}` | `204`; só com sessão `lps_` (é preciso uma pessoa); só livros de grupo ou da organização (`409 book_kind`); auditado (`org.self_add`) e avisado aos administradores do livro; livro seguido de outro servidor `409 federated`; quem é dono do livro ou o único Admin não reduz o próprio papel (`409 owner_protected`, `409 sole_admin`); livro arquivado `423 vault_archived`; repetir o mesmo papel responde `204` sem gravar nada; step-up |
| `PATCH /vaults/{id}` | `{"kind"?, "group_id"?, "read_only"?, "grant_role"?}` | o livro; troca de tipo segue §5.4 (para `personal` nunca daqui); `grant_role` é o papel semente da concessão ao grupo criada com a troca para livro de grupo; arquivar não é feito por aqui; trocar o grupo dono (ou passar o livro de um grupo para a organização e vice-versa) exige uma pessoa (`403 session_required` para token `lpa_`), pede step-up e avisa os administradores do livro; step-up também quando a concessão criada tem papel sensível |
| `GET /access/matrix?user=\|group=\|vault=` | — | `{"items": [{"user", "vault", "level", "via", "ceilings"}]}` (`user` e `vault` são ids); exatamente um filtro |

- Livro pessoal: `GET /vaults/{id}` mostra só metadados (tipo, dono, contagens zeradas de membros, concessões e federação) e `GET /vaults/{id}/members` lista só o dono. Notas, títulos e caminhos nunca aparecem.
- Cofre (com organização): ganha `"kind"`, `"group": {"id", "slug", "name"} | null` e `"read_only"`.
- Auditoria: `payload` de linhas de nota sai sem `note_id`, `path`, `title`, `from`, `to` e afins (o log do livro, `GET /api/vaults/{id}/audit`, continua com eles para quem tem `audit.read`). Ações novas: `org.create`, `org.update`, `org.delete`, `org.member_role`, `org.self_add`, `group.create`, `group.update`, `group.delete`, `group.reparent`, `group.member_add`, `group.member_role`, `group.member_remove`, `group.self_join`, `grant.create`, `grant.update`, `grant.delete`, `vault.kind_change`, `vault.read_only`, `vault.owner_auto_transfer`.
- Propagação: gatilhos no Postgres avisam (`pg_notify('lumi_access', …)`) toda mudança de concessão, grupo, papel e participação; o servidor invalida o cache de acesso, manda `vault.access`/`vault.revoked` no feed e fecha sockets que perderam o acesso em até 5 s. O cache só fica ligado enquanto o `LISTEN` está saudável.

### Segundo fator (onda E4)
Contrato: `docs/SPEC-ENTERPRISE.md` §13 e §7.4. Sem fator cadastrado e sem política que exija um, nada muda.

- Ambiente: `LUMI_SECRET_KEY` (base64 de 32 bytes) ou `LUMI_SECRET_KEY_FILE`, e `LUMI_SECRET_KEY_PREVIOUS` durante uma rotação. Cifra as sementes TOTP e os segredos dos provedores SSO com a mesma chave (AES-256-GCM, dados associados `lumi-secret-v1|<tabela>|<id>|<coluna>`, por exemplo `mfa_factors|<id>|secret_enc`); a chave nunca vai para o banco. Sem chave, cadastrar TOTP responde `409 secret_key_missing` e nenhuma política exige fator (ninguém conseguiria cadastrar). Valor malformado impede a partida. `LUMI_MFA_POLICY`: `off`, `optional`, `required` ou `required_for_admins` (padrão: `optional` com organização, `off` sem; nenhum dos dois exige). Fator cadastrado é sempre pedido, qualquer que seja a política.
- Login do painel de quem tem fator: `POST /session` responde `401 {"error":"mfa_required","mfa_token":"lmf_…","methods":["totp","recovery"],"expires_at"}`; o painel termina com `POST /session/mfa {"mfa_token", "method": "totp"|"recovery", "code"}` (sem token) → `201` como `POST /session`. O `mfa_token` vale 5 min, uma vez, só para o painel (o do login público não serve); 5 códigos errados o matam; cada código errado conta para o bloqueio da conta e para o limite por IP do listener. Erros: `401 invalid_code`, `401 invalid_mfa_token`, `423 account_locked`. Política que exige fator não recusa o painel de um admin sem fator (o painel não cadastra; o app abre a sessão só de cadastro).
- `POST /step-up {"password", "method"?, "code"?}` (só sessão `lps_`): marca a sessão por 5 min (`admin_tokens.step_up_at`). Com fator cadastrado, pede senha **e** fator (`401 mfa_required` sem código, `401 invalid_code`). 5 falhas em 10 min encerram a sessão. Token `lpa_` responde `409`. Auditoria `auth.step_up`.
- `POST /users/{id}/mfa/reset {"username"}` (nome redigitado): `200 {"factors": n}`; apaga fatores e códigos de recuperação, encerra todas as sessões do usuário (app, derivadas e painel, com `session.ended`) e deixa um aviso que ele vê no próximo acesso (`GET /api/users/me/notices`, `kind: "mfa_reset"`). Sessão `lps_` precisa de step-up recente (`428 step_up_required`). Auditoria `auth.mfa.reset`.
- Terminal (quebra-vidro): `lumi-server user mfa-reset <user>`, mesmo efeito, auditado pelo terminal.
- As rotas de organização, grupos, concessões e pessoas nos livros também conferem a marca real da sessão `lps_`; quais pedem está em cada tabela. Token `lpa_` é criado no servidor e conta como step-up feito, mas não pode virar uma pessoa administradora: dar a marca `server_admin`, trocar a senha ou redefinir o MFA de quem a tem responde `403 session_required` (use o painel ou o terminal).

### Provedores de SSO e mapeamentos
Contrato: `docs/SPEC-ENTERPRISE.md` §9, §10, §12 e §15.2. Provedores OIDC (`kind: "oidc"`) e GitHub (`kind: "github"`). O segredo do cliente nunca volta em resposta nenhuma (só `client_secret_set`) e guardar um exige `LUMI_SECRET_KEY` (`409 secret_key_missing`).

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /providers`, `GET /providers/{id}` | — | os provedores; o de um só traz `only_sign_in_accounts`, quantas contas só entram por ele |
| `POST /providers` | `{"slug", "display_name", "kind", "issuer", "client_id", "client_secret"?, "config"?, "enabled"?, …}` | `201` o provedor, com a `callback_url` a cadastrar no provedor; step-up |
| `PATCH /providers/{id}` | os mesmos campos, menos `kind` | o provedor; ligar e desligar também passa por aqui (`enabled`); só desligar é sempre aceito; token `lpa_` tem limites depois do primeiro vínculo (abaixo); step-up |
| `DELETE /providers/{id}` | — | `204`; `409 last_provider` quando contas ficariam sem como entrar; step-up |
| `POST /providers/{id}/test` | — | `200 {"ok", "checks": [{"id", "ok", "code"}]}`; testa a conexão, sem step-up (abaixo). `GET` na mesma rota responde sempre `405 method_not_allowed`: serve para o cliente saber que ela existe |
| `GET /providers/{id}/mappings` | — | mapeamentos de valor do token para grupo |
| `PUT /providers/{id}/mappings` | `{"claim"?, "value", "group_id"}` | `201` o mapeamento; `409 mapping_exists`; step-up |
| `DELETE /providers/{id}/mappings/{m}` | — | `204`; step-up |
| `POST /users/{id}/identities` | `{"provider_id", "subject"}` | `201`; vínculo pendente, que só vale depois que a pessoa confirma na própria conta; encerra as sessões dela; step-up |
| `DELETE /users/{id}/identities/{iid}` | — | `204`; step-up |

- Step-up: sessão `lps_` sem `POST /step-up` nos últimos 5 minutos recebe `428 step_up_required`; token `lpa_` passa.
- Token `lpa_` e contas vinculadas: enquanto ninguém está vinculado ao provedor, um script pode configurar tudo. Depois do primeiro vínculo (os pendentes contam), mudar por token o que decide quem entra e em qual conta responde `403 session_required`: `issuer`, `discovery_url`, `client_id`, `client_secret` e, em `config`, `vendor`, `stable_subject`, `exchange_audiences`, `allow_admin_login`, `email_linking`, `jit_unrestricted` e `trust_idp_mfa`. Reenviar os mesmos valores passa, menos `client_secret`, que sempre conta como mudança. Nome, `enabled` e mapeamentos continuam livres.
- O vínculo é do provedor em que foi feito. Outro provedor com o mesmo `issuer` não entra nas contas do primeiro (`sso_not_provisioned`), e apagar um provedor apaga os vínculos: criar de novo com o mesmo `issuer` ou `slug` não os traz de volta.
- `allowed_tenants` vale em todo login sempre que está preenchido. Como restrição para criar contas por SSO (`jit`), `allowed_tenants` só conta com `vendor: "entra"`, `hosted_domain` com `vendor: "google"` e `allowed_orgs` com `kind: "github"`; `allowed_email_domains` conta em todos. O diretório da Microsoft para contas pessoais é recusado (`422 tenant_not_allowed`). Um provedor gravado antes destas regras continua carregando e pode ser desligado; qualquer outra gravação precisa cumpri-las, e até lá ele não cria contas novas se a restrição dele já não conta.
- Teste de conexão: busca o que um login busca, pelo mesmo cliente protegido (só https, endereço público ou dentro de `LUMI_SSO_ALLOWED_CIDRS`, sem redirecionamento, 5 s por busca), e funciona com o provedor desligado. As etapas são `discovery` (documento de descoberta), `issuer` (o emissor do documento é o configurado) e `jwks` (chaves de assinatura); no GitHub há só `discovery`, a raiz da API. Para na primeira falha: etapa que não rodou não aparece. Códigos: `unreachable`, `address_blocked`, `issuer_mismatch`, `invalid_document`, `no_keys`. Não prova o segredo do cliente e nunca devolve o que o provedor respondeu nem o endereço resolvido. Limite: 10 por minuto por administrador (`429`).

#### Quem ganha conta: regras por domínio e pedidos de acesso
Contrato: `docs/SPEC-ENTERPRISE.md` §10.7. Vale mesmo com o cadastro público fechado.

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /sso/requests?state=pending\|linking\|blocked&provider_id&q&limit&cursor` | — | `{"items", "next_cursor", "pending_total"}`: quem tentou entrar e não tem conta, a tentativa mais nova primeiro |
| `POST /sso/requests/{id}/approve` | `{"username"?, "group_ids"?}` | `200 {"user"}`; cria a conta, nunca de administrador do servidor; step-up |
| `POST /sso/requests/{id}/link` | `{"user_id"}` | `200 {"user", "link": {"expires_at"}}`; vínculo pendente com uma conta ativa; step-up |
| `POST /sso/requests/{id}/block`, `…/unblock` | — | `204`; step-up |
| `DELETE /sso/requests/{id}` | — | `204`; a próxima tentativa registra de novo; step-up |

- Regras: `rules: {"unmatched": "ask"\|"block", "items": [{"domain", "action": "create"\|"ask"\|"block", "group_ids"?}]}` em `POST` e `PATCH /providers`, sempre a lista inteira. A primeira regra cujo domínio é igual ao da pessoa decide; subdomínio não conta. Se nenhuma serve, vale `unmatched`. Lista vazia: tudo como antes, quem decide é o `jit`, e `unmatched` não tem efeito. Até 200 regras, uma por domínio, e até 20 grupos por regra, só com `create`. O corpo dessas duas rotas pode ter até 256 KiB.
- Recusas ao gravar (`422`): `rule_domain_invalid`, `rule_domain_duplicate`, `rule_action_invalid`, `rule_groups_need_create`, `too_many_rules`, `rules_need_tenants` (Microsoft com regras precisa de `allowed_tenants`) e `unknown_group`; `detail` diz o lugar, por exemplo `rules.items[3].domain`. Com regras e o emissor do Google, `config.vendor` precisa ser `google` (`422 invalid`).
- O domínio só conta quando está provado: e-mail verificado; no Google, também `hd` igual ao domínio (ou `gmail.com`); na Microsoft, o nome de usuário serve quando o diretório está em `allowed_tenants` e a pessoa não é convidada dele. Sem prova, vale `unmatched`.
- Com regras, a pessoa que entrou por uma delas, ou que você aprovou, não depende de `allowed_email_domains` nos próximos logins. Contas já vinculadas continuam dependendo.
- Pedidos: com `access_requests` ligado (o padrão, também nos provedores que já existiam), a tentativa fica registrada e a pessoa vê que o pedido está em análise. Desligado, nada é registrado, nem pela ação `ask`, e a pessoa é recusada. A resposta a ela nunca diz se já existe conta com aquele e-mail.
- Vincular não dá acesso na hora: a pessoa confirma na própria conta em até 7 dias e as sessões dela são encerradas. Enquanto isso o pedido fica em `linking`; se o prazo passa ou ela recusa, volta para `pending`. Não vale para administradores do servidor (`409 server_admin_links_itself`).
- Bloqueado vence qualquer regra, `create` inclusive, e continua bloqueado depois de um vínculo desfeito (ao vincular, o pedido bloqueado perde e-mail, domínio e nome). Não tira o acesso de uma conta já vinculada: para isso, desative a conta ou remova o vínculo.
- Vincular, e aprovar com grupos, só com sessão do painel (`403 session_required` para token `lpa_`).
- Limites e guarda: 500 pedidos pendentes por provedor (fila cheia recusa sem registrar, só auditoria); pendente some 30 dias depois da última tentativa; bloqueado perde e-mail, domínio e nome depois de 12 meses sem tentativa, e o bloqueio fica. Apagar o provedor apaga os pedidos dele.
- Auditoria: `sso.request.approve`, `sso.request.link`, `sso.request.block`, `sso.request.unblock`, `sso.request.delete`; as recusas à pessoa ficam em `auth.sso.login_failed`, com o motivo em `reason`.

### Políticas de entrada e de cadastro
Não dependem de SSO, de organização nem de `LUMI_SECRET_KEY`. Ficam em `server_settings` e valem na hora, sem reiniciar.

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /policies` | — | `{"password_login", "sso_session_ttl", "registration": "open"\|"invite-only", "registration_source": "panel"\|"env"}`, sempre os valores em vigor; `500` se o banco não puder ser lido (nunca um padrão no lugar do valor real) |
| `PUT /policies/registration` | `{"value": "open"\|"invite-only"}` | `200` as políticas; outro valor `422 invalid`; abrir pede step-up (`428 step_up_required`) |
| `PUT /policies/password_login` | `{"value": "enabled"\|"admin_only"\|"disabled"}` | `200` as políticas; sair de `enabled` pode responder `409 sso_admin_required`; toda mudança pede step-up (`428 step_up_required`) |
| `PUT /policies/sso_session_ttl` | `{"value": duração de 1h a 720h}` | `200` as políticas; sem step-up |

- Cadastro (`registration`): `open` deixa qualquer pessoa criar conta em `POST /api/auth/register`; com `invite-only` a rota responde `403 registration_closed`. O valor gravado aqui vence `LUMI_REGISTRATION`, que é só o padrão enquanto nada (ou um valor inválido) está gravado; `registration_source` diz qual dos dois vale. `GET /api/info` publica o valor em vigor.
- `invite-only` não bloqueia convites, contas criadas pelo admin nem o SSO (a criação de conta por SSO é regra do provedor).
- Step-up: abrir o cadastro (`open`) e qualquer mudança de `password_login` pedem, e só de sessão `lps_`, que precisa de `POST /step-up` nos últimos 5 minutos; token `lpa_` passa, como nas outras rotas com step-up. Fechar o cadastro nunca pede, para ser sempre rápido; `sso_session_ttl` também não.
- Se `password_login` não puder ser lido em 2 s, só administradores do servidor entram com senha; se o último valor lido era `disabled`, ninguém entra com senha.
- Uma gravação de política que não termina em 5 s (banco parado ou outra gravação em andamento) é desfeita e responde `500`.
- Se o banco não responde em 2 s, o cadastro é recusado e `/api/info` mostra `invite-only`, mesmo com `LUMI_REGISTRATION=open`.
- Auditoria: `policy.set` com `key`, `old` (o valor que estava em vigor) e `new`, na mesma transação da mudança; pelo terminal, `cli.policy_set`.
- Terminal: `lumi-server policy show` e `lumi-server policy set registration open|invite-only`, com efeito imediato no servidor no ar.

### Retenção, exportação da auditoria e histórico de acesso (onda E7)
Contrato: `docs/SPEC-ENTERPRISE.md` §16.2 e §16.3, SPEC-ADMIN §2.6.

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /audit/export?format=csv\|ndjson&…mesmos filtros de GET /audit…` | — | anexo (`Content-Disposition: attachment`); no máximo 100 000 linhas por chamada, mais novas primeiro; uma exportação por token ou sessão por minuto (`429 rate_limited` com `Retry-After`); auditada antes do primeiro byte (`admin.audit.export`, com formato e filtros). CSV: `id,at,actor,vault,action,target,origin,ip_hash`; NDJSON: uma linha por entrada, como `GET /audit` mas com `ip_hash` no lugar de `ip` |
| `GET /policies/audit_retention_days` | — | `{"key", "value", "source": "org"\|"env", "editable", "min": 30, "max": 3650}` |
| `PUT /policies/audit_retention_days` | `{"value": 30..3650}` | a política; sem organização `409 org_required` (vale `LUMI_AUDIT_RETENTION_DAYS`); auditado (`policy.set` com `old` e `new`) |
| `GET /access/history?vault={id}&at={RFC 3339 ou AAAA-MM-DD}` | — | `{"vault_id", "from", "to", "history_starts_at", "holders": [{"user_id", "username", "roles", "via": [{"kind": "direct"\|"group"\|"org", "role", "group_id"?, "through_group_id"?}]}]}`; sem `at`, agora; uma data vale o dia inteiro em UTC (quem teve acesso em algum momento do dia); livro apagado `404`; livro que foi pessoal em algum momento da janela `409 book_kind`; janela inteira antes do início do histórico (ou do corte da retenção) `409 history_unavailable` com `history_starts_at` (um dia que começa antes é respondido a partir do início); auditado (`admin.access.history`) |

- Exportação: o `payload` sai sem referências a notas (como `GET /audit`); o IP vira `ip_hash`, SHA-256 com sal aleatório por exportação (dá para agrupar linhas de uma mesma exportação, não para recuperar o IP nem cruzar exportações). Células que começariam com `=`, `+`, `-` ou `@` ganham `'` na frente (injeção de fórmula).
- Retenção: sem organização vale `LUMI_AUDIT_RETENTION_DAYS` (padrão 90); com organização, o valor dela (escolhido na criação, 30 a 3650). A limpeza é opcional e vem desligada: só com `LUMI_AUDIT_PRUNE=on` (qualquer outro valor, ou a variável ausente, deixa desligada, e o servidor registra isso uma vez ao subir). É uma chave só: mesmo com organização e retenção definida em `PUT /policies/audit_retention_days`, nada é apagado sem ela. Ligada, uma hora depois de subir e depois a cada 24 h o servidor apaga as linhas de `audit_log` e de `access_history` mais velhas que a retenção e grava os resumos `audit.prune` e `access_history.prune` (`before`, `rows`, `retention_days`, `source`) na mesma transação.
- Histórico de acesso: `access_history` recebe uma linha, na mesma transação, a cada mudança em participantes, concessões, membros de grupo, criação, remoção e re-parentesco de grupo e papéis na organização. A limpeza compacta: o estado em vigor no corte vira linhas `baseline`, então a resposta continua certa para qualquer instante dentro da retenção. O tipo do livro também entra no histórico (criação e troca de tipo). A migração 0023 cria linhas `seed` para o que existia antes do histórico, com a data de criação de cada fato. A limpeza apaga em lotes de 10 000 linhas, cada lote na sua transação, e a linha de resumo, gravada no primeiro lote, é atualizada com o total a cada lote. O papel de dono do grupo dono de um livro de grupo (§6.2) e o `read_only` do livro não entram na resposta.
- LGPD: a exportação da conta (`GET /api/users/me/export`) ganha `enterprise.json` (papel na organização, grupos com origem, participações com quem convidou, convites recebidos, linhas do histórico sobre a pessoa). O apagamento remove participações, grupos, papel na organização e convites (recebidos e criados) antes de apagar a conta, e as linhas do histórico ficam sem o id dela.

### Pastas restritas (onda E5, LUMI-351)
Contrato: `docs/SPEC-ENTERPRISE.md` §8.2, §8.9, §15.1 e §15.2. A API de admin mostra prefixos, quem entra e contagens, nunca o caminho de uma nota abaixo de um prefixo. As escritas usam as mesmas verificações, o mesmo armazenamento, a mesma auditoria e os mesmos avisos da rota pública `PUT /api/vaults/{vault}/folders`.

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /vaults/{id}/folders` | — | `{"rules": [{"id", "prefix", "notes", "acl": [{"subject_kind", "subject_id"?, "subject_ref"?, "level"}]}]}`; livro pessoal `404` |
| `PUT /vaults/{id}/folders` | `{"prefix", "acl": [{"subject_kind", "subject_id"?, "subject_ref"?, "level"}]}` (o corpo da rota pública) | `201 {"id", "prefix", "rekeyed"}`; só cria: com `"id"`, `409 rule_update_refused`; step-up |
| `DELETE /vaults/{id}/folders/{rule}` | — | `204`; as notas ficam onde estão e voltam a seguir o acesso do livro; só sessão `lps_`; step-up |
| `POST /vaults/{id}/folders/{rule}/managers` | `{"subject_kind": "user"\|"group", "subject_id"}` | `204`; só para regra cujos gestores (linhas `write`) não têm mais ninguém ativo; só sessão `lps_`; step-up |

- Tipos de livro: só livros de grupo e da organização, como as concessões. Livro pessoal responde `404` (só metadados, §7.1); livro comum é do dono (`409 book_kind`); espelho `403 mirror_read_only`.
- Lista de acesso: `subject_kind` é `user`, `group`, `org`, `remote_user` ou `remote_group` (estes dois com `subject_ref` `nome@servidor`, só com confiança ativa naquele servidor: `422 trust_required`, `422 subject_not_allowed`); `level` é `read` ou `write`; de 1 a 200 linhas (`422 invalid_acl`); grupo desconhecido `422 group_not_found`; linha `org` sem organização `422 org_required`; prefixo inválido `422 invalid_prefix`. Anti-bloqueio: pelo menos uma linha `write` precisa chegar a uma conta ativa (`409 rule_lockout`). Prefixo já com regra: `409 rule_exists`.
- O admin não vê caminhos e não passa por cima dos gestores da pasta: regra nova dentro de outra pasta restrita é recusada (`403 folder_denied`; quem escreve nela aninha pela rota pública), e o admin nunca troca a lista de uma regra (`409 rule_update_refused`): quem muda a lista são os gestores, pela rota pública; quando todos saíram, o admin acrescenta um por `…/managers`. Regra nova troca o id das notas abaixo dela por ids opacos (`rekeyed`, §8.7).
- Gestores: com algum gestor ativo, `409 rule_has_managers` (a regra muda pela rota pública). A verificação e a escrita correm sob a trava da linha da regra: dois admins ao mesmo tempo, um só entra. O sujeito novo (conta ativa, ou grupo com algum membro ativo; senão `409 rule_lockout`) ganha `write` e as outras linhas ficam. O resto da lista e os administradores do livro recebem `vault.access` com `reason: "folder_manager_added"`.
- Pessoa e step-up: apagar uma regra (abre a pasta) e acrescentar gestor (dá escrita) precisam de uma pessoa: token `lpa_` recebe `403 session_required`, como nas concessões e no auto-ingresso. Sessão `lps_` precisa de `POST /step-up` recente em toda escrita (`428 step_up_required`); token `lpa_` só cria.
- Auditoria: `folder.rule.create`, `folder.rule.update` (só a de gestores, que leva `"change": "manager_add"`, `subject_kind` e `subject_id`) e `folder.rule.delete`, com `prefix`, `actor: "admin"` e `token_id`; `user_id` é o admin da sessão `lps_` e fica nulo só numa criação por token `lpa_`. Toda escrita manda `vault.updated {"fields": ["folders"]}` aos membros e regrava o estado de controle da federação.

### Confiança entre servidores (onda E6)
Contrato: `docs/SPEC-ENTERPRISE.md` §14.2–§14.6, §15.1 e §15.2. Confiança por organização: precisa de organização (`422 org_required`).

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /trusted-servers` | — | `{"items": [servidor confiável], "self": {"fingerprint", "url"?}}` (revogados incluídos); `self` é a impressão digital deste servidor, para ler ao admin do outro lado |
| `POST /trusted-servers` | `{"url", "public_key"?, "fingerprint", "org_name"?, "trust_level"?, "ceiling"?, "allowed_subjects"?, "expires_at"?}` | `201`; sem `public_key`, a chave é buscada no par; em qualquer caso precisa bater com `fingerprint`, comparada fora da rede (`409 fingerprint_mismatch`); url com confiança ativa `409 trust_exists`; step-up |
| `GET /trusted-servers/{id}` | — | o servidor confiável |
| `PATCH /trusted-servers/{id}` | `{"org_name"?, "trust_level"?, "ceiling"?, "allowed_subjects"?, "expires_at"?, "file_quota_mb"?}` | o servidor confiável; `url`, `public_key` e `fingerprint` nunca mudam aqui (`400`); `null` limpa `ceiling`, `allowed_subjects`, `expires_at` e `file_quota_mb`; `file_quota_mb` é a cota de anexos recebidos por vínculo com o par em MiB (`null` = padrão do servidor, `0` = nenhum anexo); revogado `409 conflict`; step-up para tudo menos `org_name` e `file_quota_mb` |
| `DELETE /trusted-servers/{id}` | — | `204`; a linha fica com `status: "revoked"` e os vínculos com o par voltam às regras v1 (nada restrito passa); step-up |
| `POST /trusted-servers/{id}/repin` | `{"public_key", "fingerprint"}` | o servidor confiável; fixa a chave dada (nunca uma pendente não verificada) depois de comparar a impressão digital; chave aposentada `400`; todos os vínculos com o par passam à chave nova; step-up |
| `GET /federation/health` | — | `{"items": [{"vault_id", "peer_url", "frames_in", "frames_out", "last_frame_at", "denied", "connected", "files"?}]}`: contadores por vínculo desde a partida; `denied` conta quadros recusados por causa (`ceiling`, `folder`, `trust`, `trust_refused`, `file`); `files` (anexos, protocolo 4): `files_in`, `files_out`, `bytes_in`, `bytes_out`, `pending_fetches`, `removing` (exclusões ainda sem confirmação do par), `skipped` por causa e `quota_used`; só ids e URLs, nunca conteúdo ou caminhos |

- Servidor confiável: `{"id", "url", "public_key", "fingerprint", "org_name", "trust_level": "link"\|"link_groups", "ceiling", "allowed_subjects", "expires_at", "status": "active"\|"expired"\|"revoked", "approved_by", "approved_at", "previous_fingerprint"?, "previous_until"?, "unverified_pending_fingerprint"?, "pending_at"?, "rotated_at"?, "revoked_at"?, "links", "links_key_mismatch"}`. `link_groups` deixa o par usar grupos remotos (`remote_group`) em concessões e pastas; `ceiling` limita as capacidades que sujeitos do par alcançam; `allowed_subjects` restringe quais sujeitos remotos valem. `previous_fingerprint` e `previous_until` cobrem os 7 dias de sobreposição de uma rotação assinada; `unverified_pending_fingerprint` é só informação (nunca fixada por padrão); `links_key_mismatch` conta vínculos ativos presos a outra chave, parados até um `repin`.
- Auditoria: `federation.trust.approve`, `federation.trust.update`, `federation.trust.revoke`, `federation.trust.repin` e `federation.trust.expire`; quando o par troca de chave, `federation.trust.rotate` (rotação assinada pela chave fixada, aceita) ou `federation.trust.key_refused` (chave sem essa assinatura, guardada como pendente para um `repin`).

### Webhooks e eventos do livro (LUMI-347)
Contrato: `docs/SPEC-EVENTS.md`. O registro de eventos (`book_events`) só existe nos livros com assinatura ativa ou com o registro ligado para a API de leitura (`PUT /api/vaults/{vault}/event-log`); livro sem nenhum dos dois não grava nada. As cargas levam só ids, nomes de chaves e nomes de operações: nunca caminho, título, valor ou texto. O que está abaixo de uma pasta restrita nunca é entregue, nem para quem tem acesso à pasta.

Ambiente:
- `LUMI_WEBHOOKS_ENABLED` (padrão `false`): liga os webhooks. Desligado, as rotas `/api/vaults/{vault}/webhooks…` e as de admin respondem `404`; a API de leitura (`GET /api/vaults/{vault}/events`, com `note.read`, aceita token de agente) continua.
- `LUMI_SECRET_KEY` (a mesma do segundo fator): cifra a URL e o segredo de assinatura de cada assinatura (dados associados `webhook_subscriptions|<id>|url_enc`, `secret_enc`, `secret_prev_enc`). Sem chave, criar responde `409 secret_key_missing`.
- `LUMI_WEBHOOK_WORKERS` (padrão `8`, de 1 a 64): envios em paralelo. Um livro, e um dono de assinaturas (somando todos os livros dele), usa no máximo um quarto disso ao mesmo tempo (pelo menos 1; 2 com o padrão), para que ninguém ocupe todos os envios. Limites fixos: 20 envios/s por assinatura (rajada de 100), 2 conexões por host, 10 assinaturas por livro e 500 no servidor.
- `LUMI_WEBHOOK_ALLOW`: lista do operador, separada por vírgula, de sufixos de host e faixas CIDR liberadas para destinos internos (por exemplo `hooks.interno.example, 10.20.0.0/16`). Só no ambiente, nunca pela API. Sem ela, destinos privados, de loopback, link-local (metadados de nuvem), CGNAT, ULA, NAT64 com IPv4 privado e nomes `.local`, `.internal` e `localhost` são recusados (`422 destination_blocked`, sem detalhe). Nem a lista libera loopback, link-local, multicast, endereço não especificado e os endereços de metadados de nuvem conhecidos (`169.254.169.254`, `fd00:ec2::254` e semelhantes), nem embutidos em NAT64: ela abre uma rede privada, nunca a própria máquina. O host é resolvido uma vez por envio, o IP verificado é o discado (com SNI), sem proxy e sem seguir redirecionamento; HTTPS obrigatório fora da lista.
- `LUMI_EVENTS_RETENTION` (padrão `30d`, de `7d` a `90d`): tempo de vida do registro; abaixo do piso a API de leitura responde `410 resync_required` com `head`.
- `LUMI_EVENTS_CONTENT_COALESCE` (padrão `30s`, de `10s` a `5m`): janela de agrupamento de `note.updated` por nota (o primeiro sai na hora, o último da janela sai ao fim dela).

Entrega: pelo menos uma vez, assinatura Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`; as duas assinaturas durante a sobreposição de uma rotação), 12 tentativas com espera crescente (até `Retry-After`, limitado a 1 h); depois disso, letra morta. `410` desliga a assinatura (`gone`); 5 dias falhando ou mais de 1000 letras mortas, `failing`; o dono que perde `webhook.manage` ou `note.read`, ou cuja conta é desativada, desliga na hora (`owner_lost_access`). Toda assinatura desligada, qualquer que seja o motivo, descarta as entregas pendentes (`dropped`), e entrega pendente mais velha que `LUMI_EVENTS_RETENTION` também é descartada. Os horários de entrega usam só o relógio do banco. Um destino lento ocupa no máximo 2 envios ao mesmo tempo; as outras entregas dele esperam a vez sem segurar os demais livros. O ping manual (`POST …/webhooks/{id}/test`) vale uma vez a cada 10 s por assinatura (`429 rate_limited`).

| Método e rota | Corpo | Resposta |
|---|---|---|
| `GET /webhooks?vault=&status=` | — | `{"items": [{"id", "vault_id", "owner_id", "host", "url_masked", "types", "filter", "scope", "ordered", "status", "disabled_reason"?, "sub_seq", "last_success_at"?, "failing_since"?, "rotating", "created_at", "pending", "dead", "success_rate_24h"}]}`; nunca a URL inteira, o segredo ou uma carga |
| `GET /webhooks/stats` | — | `{"subscriptions": {status: n}, "deliveries": {estado: n}, "oldest_pending_seconds"}` |
| `POST /webhooks/{id}/pause` | — | `204`; nada é enviado nem enfileirado; ao retomar, a assinatura recupera do registro o que aconteceu na pausa (dentro da retenção); step-up |
| `POST /webhooks/{id}/resume` | — | `204`; assinatura desligada é verificada de novo (ping com desafio, `422 endpoint_unverified`); step-up |
| `POST /webhooks/{id}/disable` | — | `204`; motivo `admin`; as entregas pendentes são descartadas; step-up |
| `DELETE /webhooks/{id}` | — | `204`; apaga a assinatura, os segredos e as entregas; step-up |

- O dono e os administradores do livro recebem aviso em toda ação do admin e quando o servidor desliga uma assinatura.
- Auditoria: `webhook.create`, `webhook.update`, `webhook.delete`, `webhook.rotate`, `webhook.test`, `webhook.redrive`, `webhook.disable` (o servidor desligou), e `webhook.admin.pause`, `webhook.admin.resume`, `webhook.admin.disable`, `webhook.admin.delete`. Levam o host, nunca a URL nem o segredo.

### Formatos
- Estado (`GET /status`): além das contagens, `db_latency_ms` (ida e volta de uma consulta trivial ao banco, em ms com fração), `users_disabled`, `users_locked` (bloqueados e não desativados), `crdt_bytes` (soma de todos os cofres), `logins_24h` e `login_failures_24h` (linhas `auth.login` e `auth.login_failed` da auditoria nas últimas 24 h), `invites_active` (convites não revogados, não expirados e com usos sobrando) e `go_version`.
- Usuário: `{"id", "username", "display_name", "state", "disabled_at", "failed_logins", "locked_until", "sessions", "owned_vaults", "vaults", "created_at", "last_login_at", "last_seen_at", "server_admin"}`. `state` é `"active"`, `"disabled"` ou `"locked"` (desativado vence). `sessions` conta as não expiradas; `vaults` conta participações (inclui as que possui). `last_login_at` é a linha `auth.login` mais recente da auditoria; `last_seen_at`, o último uso de uma sessão ainda guardada; `null` quando não há.
- Sessão: `{"id", "user_id", "username", "created_at", "last_used_at", "expires_at", "client"}`. `client` é o tipo de cliente da sessão (`web`, `tui`, `apple` ou `cli`). `id` é o SHA-256 (hex, 64 caracteres) do token guardado no banco: identifica a sessão, mas não serve para autenticar.
- Cofre: `{"id", "slug", "name", "owner": {"id", "username"}, "members", "federated_members", "notes", "crdt_bytes", "federation": {"role": "home"|"follower", "active_links", "mode": "replica"|"mirror", "publish": bool} | null, "created_at"}`. `federation.mode` é o modo do primeiro vínculo ativo e `federation.publish` marca um vínculo com o consentimento de publicação da origem. `crdt_bytes` soma snapshots e atualizações Yjs guardados (não o tamanho em disco). Também `"head_seq"` (última sequência de mudança do cofre neste servidor, `0` sem nenhuma), `"last_change_at"` (`null` sem nenhuma) e `"invites_active"`.
- Membro: `{"user": {"id", "username"}, "display_name", "role": {"id", "name"}, "owner", "joined_at"}`. Papel: `{"id", "name", "seed", "members"}`.
- Convite: `{"id", "vault": {"id", "slug", "name"}, "inviter": {"id", "username"}, "role": {"id", "name"}, "email_hint", "max_uses", "use_count", "state", "expires_at", "created_at", "revoked_at"}`. `id` é o SHA-256 (hex, 64 caracteres) do token: identifica o convite, mas não serve para entrar; o token nunca sai pela API de admin. `state` é `revoked`, `expired`, `exhausted` ou `active`, nessa ordem de precedência. `inviter.username` vem vazio se a conta já foi apagada.
- Federação: `{"id", "vault": {"id", "slug", "name"}, "role", "peer_url", "jurisdiction", "status", "last_acked_seq", "control_seq", "created_at", "revoked_at", "mode", "sever_policy", "head_seq", "mirror_acked_seq", "home_seq", "lag_seq", "pending_deletes", "oldest_pending_delete_at", "last_contact_at", "paused_at", "promoted_at", "violations_24h", "backfill", "last_integrity_at", "divergent_24h", "publish"}`. `role` é o papel **deste** servidor; `control_seq` só no lado `home`; `status` é `active`, `revoked` ou `severed`. `mode` é `replica` (bidirecional) ou `mirror` (cópia somente leitura, docs/SPEC-ESPELHO-SELADO.md parte A); `sever_policy` é `keep` ou `purge` (o que o espelho faz com a cópia quando a origem revoga). No lado `home` de um espelho: `head_seq` é a sequência atual do cofre aqui, `mirror_acked_seq` a última que o espelho confirmou ter aplicado, `lag_seq` a diferença, `pending_deletes` quantas exclusões (lápides) o espelho ainda não confirmou e `oldest_pending_delete_at` a mais antiga delas — é a medida de quanto a exclusão/apagamento LGPD ainda não chegou ao espelho. No lado espelho: `home_seq` é a sequência da origem já aplicada, `promoted_at` marca um espelho promovido e `backfill` é `{"active", "synced", "total"}` (só com o servidor no ar e o vínculo conectado; `null` no terminal). `violations_24h` conta as tentativas do espelho de mandar conteúdo nas últimas 24 h (`federation.mirror_violation`). `paused_at` não nulo: vínculo pausado. `last_integrity_at` (lado espelho): última passada de integridade completa. `divergent_24h` (origem): cópias divergentes detectadas em 24 h (`federation.mirror_divergent`). `publish`: o consentimento de publicação da origem (`{"allowed", "scope", "index"}`) num espelho de publicação, senão `null`.
- Token: `{"id", "name", "state", "created_at", "last_used_at", "expires_at", "revoked_at", "current", "kind", "user"}`; `state` é `active`, `expired` ou `revoked`; `current` marca o token da chamada; `kind` é `token` (`lpa_`) ou `session` (`lps_`); `user` é `{"id", "username"}` numa sessão e `null` num token. Em `GET /status`, `token` é `{"id", "name", "expires_at", "kind", "user"}`.
- Auditoria: `{"id", "created_at", "action", "user_id", "vault_id", "ip", "user_agent", "payload"}`. É o `audit_log` inteiro (ações dos usuários também); `scope=admin` filtra as `admin.*`.
- Filtros da auditoria: `action` é uma ação exata (`auth.login`) ou um prefixo terminado em `.*` (`auth.*`), até 64 caracteres de `[a-z_.]`; `since` e `until` em RFC 3339 (`created_at >= since` e `< until`; `until` precisa ser depois de `since`).
- Busca (`q`): de 1 a 64 caracteres, sem caracteres de controle; vazio é o mesmo que ausente; `%` e `_` valem literalmente.
- Páginas: `{"items": [...], "more", "next"}`. `?limit=` de 1 a 200 (padrão 200) e `?after={next}` para a seguinte; `next` é opaco e `null` na última.
- Ids inválidos no caminho respondem `404`, como ids desconhecidos.

### Regras
- Usuário e senha seguem as regras do cadastro: nome com 3 a 32 de `[a-z0-9_-]`, em minúsculas, sem separador nas pontas; senha com 8 a 72 bytes, não só dígitos, e só letras exige 10. `display_name` até 80 caracteres. Nenhum consentimento é registrado em nome do usuário.
- Bloqueio: depois de 10 senhas erradas seguidas numa conta existente, o login é recusado por 2^(n−10) s, até 15 min. Conta desativada recebe no login a mesma resposta de senha errada (`401 invalid_credentials`), e toda sessão de conta desativada deixa de valer. Conta bloqueada: com a senha certa, `POST /api/auth/login` responde `423 {"error":"account_locked","retry_after":N}` com `Retry-After` (sem sessão); com a senha errada, continua `401 invalid_credentials`, sem revelar o bloqueio nem contar a tentativa.
- Apagamento (`DELETE /users/{id}`): o mesmo fluxo do `DELETE /api/users/me`. Quem é dono de cofres é recusado com `409 {"error":"sole_admin_vaults","vault_ids":[...]}`, sem nada apagado nem auditado, a menos que `delete_owned_vaults=true` (os cofres e diretórios vão junto). Cofres em que só é membro continuam sem ele; as linhas de auditoria dele são anonimizadas (`user_id`, `ip`, `user_agent` nulos; `username` vira `<redacted>`); as sessões e streams do feed são encerrados; os servidores seguidores recebem o novo estado de controle.
- Erros no formato da API pública, `{"error": código, "detail"?}`: `400 validation_failed` (com `"field"` e `"detail"`), `401 unauthorized`, `403 mirror_read_only` (escrita num livro espelho), `404 not_found`, `409 conflict` (ex.: nome de usuário em uso, federação já revogada; `detail` diz o motivo), `409 sole_admin_vaults`, `413 payload_too_large`, `429 rate_limited`, `500 internal`. Exceções mantidas por compatibilidade (o OpenAPI as documenta): `POST /federations/{id}/resync` responde `400 invalid_body` a um corpo malformado; as rotas de provedores SSO leem o corpo sem rigor e recusam entrada com `422 invalid`.

## Auditoria
- Toda ação que muda algo grava uma linha em `audit_log` e uma entrada no log do servidor (`component=admin`) com o token usado (id e nome, nunca o valor), o alvo e o IP.
- `action`: `admin.token.create` (só no terminal), `admin.token.revoke`, `admin.user.create`, `admin.user.password`, `admin.user.disable`, `admin.user.enable`, `admin.user.unlock`, `admin.user.delete`, `admin.user.logout`, `admin.user.server_admin` (`payload.enabled`), `admin.session.revoke` (sessão de usuário da API pública), `admin.session.create` e `admin.session.logout` (sessão de admin `lps_`), `admin.login_failed` (login por senha recusado), `admin.invite.revoke`, `admin.vault.delete`, `admin.federation.revoke`, `admin.federation.pause`, `admin.federation.resume`, `admin.mirror.resync` (`payload.note_id` quando é uma nota só), `publish.enable`, `publish.disable` (só no terminal) e `mirror.promote` (só no terminal; `payload` com `federation_id`, `peer_url`, papéis criados e atualizados e as contagens de membros levados, sem conta local e de outros servidores).
- Eventos de espelho gravados pelo próprio servidor, sem ator de admin: `federation.mirror_violation` (na origem: o espelho mandou conteúdo e o vínculo foi fechado; `payload.peer_url`, `frame`, `note_id`; três em uma hora revogam o vínculo), `federation.peer_denied` (na origem: uma réplica mandou uma escrita que o estado de controle não permite aos usuários dela; `payload.frame`, `reason`), `mirror.local_write_blocked` (no espelho: uma escrita local foi recusada) `mirror.purged` (no espelho: cópia apagada ao ser revogada com `sever_policy: purge`), `federation.mirror_divergent` (na origem: o vetor de estado do espelho tinha operações que a origem não tem; `payload.peer_url`, `note_id`), `federation.erasure_lagging` (na origem: a exclusão pendente mais antiga passou de `LUMI_MIRROR_ERASURE_SLA`; no máximo uma por vínculo por dia) e `mirror.integrity` (no espelho: a passada de integridade reescreveu arquivos).
- `payload`: `{"actor": "admin", "token_id", "token_name", ...alvo}`; nunca senha nem token (`admin.invite.revoke` guarda só os 12 primeiros caracteres do id do convite e o `vault_slug`; `admin.user.logout`, o `username` e o número de sessões encerradas). Ações do terminal têm `token_id` nulo e `token_name` `"cli"`. `ip` é o do cliente do painel (nulo no terminal).
- Quando o alvo é um usuário, a linha leva o id dele em `user_id` e o nome em `payload.username`: o apagamento LGPD dele anonimiza também essas linhas (inclusive o IP do admin nelas).
- Mudanças feitas só pelo serviço de administração (senha, desativar, ativar, desbloquear, encerrar sessão, encerrar todas as sessões, revogar convite, tokens e sessões de admin, marca `server_admin`, criar usuário) gravam a auditoria na mesma transação: se a linha não puder ser escrita, nada muda. Apagar usuário, apagar cofre e revogar federação passam pelos serviços de domínio: a linha é gravada antes e, se falhar, a ação não acontece; se a ação falhar depois, o log do servidor registra a falha. Esses serviços gravam ainda os seus próprios eventos (`user.delete`, `vault.delete`, `federation.revoke`).

## Terminal
`lumi-server help` lista os comandos. `lumi-server admin list [--json]` lista os administradores do servidor; `admin grant <user>` e `admin revoke <user>` dão e tiram a marca (com a mesma recusa do último administrador). `token list` mostra também as sessões de admin (colunas `KIND` e `USER`), e `token revoke <id>` também as encerra. `<user>` aceita nome ou id; `<vault>`, slug ou id. As listas aceitam `--json` (mesmos formatos da API, sem paginação). Senhas: `--password-stdin` lê uma linha do stdin; sem ele, pede duas vezes no terminal, sem eco. `user delete` e `vault delete` pedem para digitar o nome do alvo, ou `--yes` quando o stdin não é um terminal. O terminal só precisa do banco e de `LUMI_ROOT` (as mesmas variáveis do servidor); com o servidor rodando, o efeito no banco é imediato, mas streams do feed abertas fecham na próxima checagem (até 1 min), WebSockets de notas ficam até reconectar e um vínculo de federação já aberto continua até reconectar ou reiniciar — por isso, com o servidor no ar, prefira a API. A exceção são pausa, retomada, ressincronização e promoção de vínculos: o servidor no ar confere as linhas de federação a cada 15 s e aplica o que o terminal mudou.

### Organização (`lumi-server org …`)
- `lumi-server org create --name <nome> --slug <slug> --owner <usuário> [--owner …] [--retention-days 365] [--default-role member|guest]`: cria a organização sem o painel (docs/SPEC-ENTERPRISE.md §3.1). Pede ao menos um dono; toda conta existente vira `member` e as de `--owner` viram `owner`; a retenção da auditoria vai de 30 a 3650 dias. Auditado como `org.create`. Recusa (`org_exists`) se já houver uma.
- `lumi-server org show [--json]`: nome, slug, papel padrão, retenção, donos e contagem por papel; sem organização, diz que o servidor segue como antes.

### Espelhos (`lumi-server mirror …`)
Um espelho é uma cópia somente leitura de um livro cuja origem é outro servidor (docs/SPEC-ESPELHO-SELADO.md parte A). A origem cria o convite com `POST /api/vaults/{id}/federation-invites {"mode": "mirror", "sever_policy"?: "keep"|"purge"}` (capacidade `vault.federate`); um operador do servidor espelho entra com `POST /api/federation/join {"home_url", "token", "mode": "mirror"}`. No espelho, todo papel vira no máximo `note.read` + `vault.export`: toda escrita responde `403 {"error":"mirror_read_only"}`, nada de fswatch nem de semeadura do CRDT, e `GET /api/vaults` mostra `"mirror": true` e `federation.role: "mirror"`. Quem lê o espelho são os membros que a origem concede como `usuario@url-do-espelho`.
- `mirror list [--vault v] [--json]`: os vínculos de espelho (dos dois lados), com a defasagem (`LAG`: na origem, sequências atrás e exclusões pendentes; no espelho, a sequência da origem aplicada). `federation list --mode mirror|replica` filtra do mesmo jeito.
- `mirror status <id> [--json]` (também `federation status`): detalhe de um vínculo.
- `mirror pause|resume <id>` (também `federation pause|resume`): para ou retoma o vínculo sem revogar.
- `mirror resync <id>`: só no espelho; esquece o progresso e refaz a passada completa.
- Reconexão incremental: o espelho guarda `home_seq` e, ao reconectar, pede só as mudanças depois dela (anúncios das notas alteradas e exclusões, em ordem de sequência). Se `home_seq` ficou abaixo do piso de lápides (30 dias), a origem manda o manifesto completo.
- Divergência e integridade: a origem confere o vetor de estado de cada Step1 do espelho e manda o seu junto de cada Step2; uma nota divergente é reconstruída no espelho. A cada 24 h (com variação) o espelho pede todas as notas de novo (50 por segundo) e reescreve os arquivos cujo corpo difere do texto CRDT.
- **Livro fechado por documento danificado.** O servidor seguidor guarda o documento assinado da origem em `replicated_control_state.state`. Se ele não puder ser lido, o livro responde com erro aqui (os outros livros seguem normais) e volta sozinho na próxima conexão, quando a origem o reenvia. A exceção é a lista de pastas restritas (`folders`) danificada: o servidor recusa o documento novo e mantém o livro fechado, porque uma pasta que a origem já retirou abriria para todos os membros. O log traz `THIS BOOK STAYS CLOSED` com o id do livro. Para consertar:
  1. Leia o que restou: `SELECT seq, state, held_folders FROM replicated_control_state WHERE vault_id = '<id do livro>';`
  2. Monte a lista com **todas** as pastas restritas que o documento cita. Se algum nome não estiver legível, ou se `state` nem for um objeto, peça os nomes a quem administra a origem, **incluindo as pastas que ela liberou ou removeu há pouco**. Uma pasta esquecida aqui abre para todos os membros.
  3. Grave a lista, com `seq = 0`:
  ```sql
  UPDATE replicated_control_state
     SET seq = 0, state = '{"folders":[{"prefix":"Pasta/","acl":[]},{"prefix":"Outra/","acl":[]}]}'
   WHERE vault_id = '<id do livro>';
  ```
  O `seq = 0` é necessário: sem ele, o documento que a origem reenvia parece repetido e é ignorado, e as pastas ficam fechadas para todos. Até a próxima conexão ninguém entra no livro por aqui; nela a origem reenvia membros, papéis e permissões, e as pastas que ela retirou são resolvidas. Se o vínculo está pausado, retome-o. Se já terminou, a origem não reenvia nada: as pastas da lista continuam fechadas para todos.
  **Se o vínculo já terminou, em cerca de um minuto o servidor apaga daqui as notas e os anexos recebidos dessas pastas, sem volta; confira os nomes antes.** Um vínculo terminado com dano aparece no log como `severed replica: home's document or the held folders are damaged or not readable; restricted notes NOT hidden yet, will retry`: até o conserto, nada é apagado.
  Se o dano estiver em `held_folders` (pastas que a origem retirou e que ainda não foram resolvidas), regrave essa coluna do mesmo jeito, como `[{"prefix":"Pasta/","acl":[]}]`, com todas as pastas; não a esvazie.
- Prazo de apagamento: `LUMI_MIRROR_ERASURE_SLA` (padrão `24h`). Na origem, um vínculo cuja exclusão pendente mais antiga passou do prazo aparece com `erasure_lagging: true` em `GET /api/vaults/{id}/federations` e gera `federation.erasure_lagging`.
- `mirror promote <vault> --confirm`: só no terminal (a API de admin não tem a rota: um token de admin sozinho não pode bifurcar um livro). Numa transação, corta o vínculo com a origem, marca o espelho como promovido (a trava de somente leitura sai, fswatch e semeadura voltam), transforma os papéis do último estado de controle da origem em papéis locais e os membros `usuario@este-servidor` que existem aqui em membros locais (o dono continua Admin). Lista quem não foi levado (contas de outros servidores e contas inexistentes aqui). Não há volta automática: religar à origem antiga é uma federação nova. Depois de promover, reinicie o servidor para que ele largue o vínculo antigo na hora (senão, até 30 s).
- Revogação pela origem: com `sever_policy: keep` (padrão) o espelho guarda uma cópia congelada, ainda somente leitura; com `purge` ele apaga o cofre (`mirror.purged`). O cumprimento disso depende da honestidade do operador do espelho, como qualquer cópia.

## Diferenças em relação ao porvia (ADR 0037)
- Erros em `{"error", "detail"}` como no resto do lumi, em vez de `application/problem+json`; datas em RFC 3339, não milissegundos.
- Auditoria no `audit_log` existente (com filtro `scope=admin`), não numa tabela à parte, para o apagamento LGPD alcançar também as linhas de admin.
- Ids do lumi são UUIDv4: páginas por `username`, `slug` ou `(criação, id)`, com cursor opaco.
- Sessões não têm id próprio: o id é o hash do token.
- Sem TLS no processo: o aviso fora do loopback vale sempre.
- O bloqueio por falhas de login passou a ser persistente (migração 0007), para o painel poder mostrá-lo e desbloquear; os limites em memória da API pública continuam.

### Publicação (`lumi-server publish …`)
Um espelho de publicação serve anonimamente parte de um livro (docs/SPEC-ESPELHO-SELADO.md §A15). Precisa de três consentimentos: o dono na origem (convite `{"mode": "mirror", "publish": {"allowed": true, "scope": "flagged"|"all"|"folder:<pasta>", "index"?: false}}`, com `vault.federate` **e** `vault.manage`; o padrão de `sever_policy` vira `purge`), o operador do espelho (`LUMI_PUBLISH_ENABLED=true`) e o operador por livro:
- `publish enable <vault> --slug s [--robots noindex|index]`: serve o espelho em `/p/<slug>`. Recusa um cofre que não é espelho de publicação.
- `publish disable <vault>`: para de servir (a cópia continua).
- `publish list [--json]`.

A origem filtra: só as notas no escopo cruzam o vínculo (no escopo `flagged`, as que têm `publish: true` no frontmatter, ligado com `PATCH /api/vaults/{id}/notes/{nota} {"publish": true|false}`); uma nota que sai do escopo é apagada no espelho. O espelho recebe um estado de controle reduzido (nome, papéis e só os membros dele). Rotas anônimas: `GET /api/public/books/{slug}` e `GET /api/public/books/{slug}/notes/{id}`; toda recusa é o mesmo `404`; `410` depois de revogado e antes de apagado; 60 req/min por IP e 10 000/min por livro (`429` com `Retry-After`); `X-Robots-Tag: noindex, nofollow` salvo se o dono (`index`) e o operador (`--robots index`) permitirem. Sem auditoria por requisição.

### Métricas
`LUMI_METRICS_ADDR` (vazio: desligado; use loopback, ex. `127.0.0.1:9090`) serve `GET /metrics` no formato Prometheus: `lumi_federation_links{mode,role,status}`, `lumi_mirror_lag_seq`, `lumi_mirror_pending_deletes`, `lumi_mirror_oldest_pending_delete_seconds`, `lumi_mirror_backfill_remaining`, `lumi_mirror_violation_total`, `lumi_mirror_divergent_total`, `lumi_mirror_local_write_blocked_total`, `lumi_mirror_integrity_rewritten_total`, `lumi_relay_frames_total{dir,type}`, `lumi_relay_bytes_total{dir}`, `lumi_publish_requests_total{status}` e `lumi_crdt_refused_total{reason}` (edições e vetores de estado que chegaram de um cliente ou de outro servidor e foram recusados). Sem ids de nota ou de usuário; o rótulo `vault` só aparece com `LUMI_METRICS_VAULT_LABELS=true` (senão os medidores somam todos os vínculos).

### Documentos guardados: `lumi-server crdt check`

`lumi-server crdt check [--json]` lê todos os snapshots e linhas do log de edições, numa transação somente leitura, e conta o que esta versão recusaria. Não abre os documentos, não grava nada e não mostra conteúdo nem ids. Rode com o binário novo antes de atualizar.

- `snapshots`, `updates`: linhas lidas.
- `notes_refused`: notas que **não abririam** nesta versão; `refused` traz as linhas delas por motivo. O esperado é `0`. Uma nota recusada responde com erro ao abrir, o log mostra o cofre, a nota e o motivo (uma vez por nota até o servidor reiniciar) e o arquivo `.md` no disco fica como está.
- `peer_refused`: linhas que abrem, mas que um cliente não poderia mais enviar.
- `alias_notes`: notas com um id de cliente acima de 32 bits e também o seu apelido de 32 bits (protocolo CRDT §15); `alias_ahead`: dessas, as em que o id grande está à frente.

O comando termina com código `0` mesmo quando encontra algo: leia os números. Motivos: `own_ref`, `empty_gc`, `range`, `client_id`, `parent_flag`, `nested`, `content`, `string`, `malformed`.

Uma edição recusada ao vivo fecha o WebSocket com `4403 update_refused` e deixa no log o cofre, o usuário e o motivo.
