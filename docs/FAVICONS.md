# Ícones de sites (proxy de favicons)

Os clientes mostram o ícone do site antes de um link externo, mas nunca falam com sites de terceiros (privacidade e CSP). Quem busca o ícone é o servidor. O contrato normativo está em `SPEC.md` (lista da API) no repositório guarda-chuva; o código fica em `internal/favicons`.

## Rota

`GET /api/favicons/:host` (API pública, sessão obrigatória; tokens `lpk_` de agentes são recusados, e o leitor público anônimo recebe 401 e mostra um globo genérico).

| Resposta | Quando |
|---|---|
| `200` + bytes da imagem | ícone encontrado. `Content-Type` vem da assinatura dos bytes (png, x-icon, gif, webp, jpeg). `Cache-Control: private, max-age=86400`, `ETag` forte, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`. |
| `304` | `If-None-Match` igual ao `ETag`. |
| `400 {"error":"invalid_host"}` | `:host` não é um nome DNS ASCII em minúsculas com ponto (sem porta, sem IP literal, ≤ 253 caracteres). |
| `404 {"error":"favicon_not_found"}` | sem ícone, site fora do ar ou destino bloqueado. As três respostas são idênticas (`Cache-Control: private, max-age=3600`), para a rota não revelar nada sobre a rede interna. |
| `429 {"error":"rate_limited"}` + `Retry-After` | o usuário passou de 120 buscas externas por minuto. Respostas vindas do cache não contam. |

## Como busca

1. `https://<host>/favicon.ico`.
2. Se falhar: a página inicial (`https://<host>/`, no máximo 256 KB de HTML) e os `<link rel="icon" | "shortcut icon" | "apple-touch-icon">` dela (até 3 candidatos, ícones normais primeiro).
3. Só http/https, portas 80 e 443, no máximo 3 redirecionamentos (cada um revalidado), 3 s por requisição, imagem de no máximo 64 KB. SVG e tudo que não seja png/ico/gif/webp/jpeg é recusado. Sem cookies, sem `Referer`, sem proxy, `User-Agent: lumi-favicon/1`. Não há fallback para `http://`.

Proteção contra SSRF: o servidor resolve o DNS ele mesmo e só conecta no IP já verificado. Recusa o host inteiro se qualquer endereço for loopback, privado (RFC 1918, ULA), link-local (inclui 169.254.169.254), CGNAT/tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), multicast, broadcast, não especificado, de documentação, ou um v4 desses embutido em v6 (mapeado, NAT64, 6to4). Nomes `.local`, `.localhost`, `.internal`, `.lan`, `.home.arpa`, `.ts.net` nem são resolvidos.

## Cache

- Em disco, um arquivo por host com nome `sha256(host).bin` (a pasta não guarda nomes de sites). Positivo: 7 dias; negativo: 1 dia. Uma faxina a cada 6 h apaga os vencidos.
- Pasta: `LUMI_FAVICON_CACHE_DIR`, ou `$LUMI_ROOT/.cache/favicons` por padrão (pasta oculta: o fswatch e a lista de livros ignoram, e nenhum slug começa com ponto). Pode ser apagada a qualquer hora; não precisa de backup.
- Busca única por host: pedidos simultâneos esperam a mesma busca. No máximo 16 buscas externas ao mesmo tempo no servidor.

## Logs

Só o host, em nível `debug` (`favicons: fetched` / `favicons: no icon`). Nunca a URL completa, caminho ou query.
