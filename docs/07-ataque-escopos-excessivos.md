# Ataque 4 — Escopos excessivos (violação de mínimo privilégio)

**Onde mora a falha:** `webapp-vulnerable` está configurado com
`defaultClientScopes: ["basic","profile","email","roles","api:read","api:write","api:admin"]`
(`keycloak/seminario-realm.json`) — todos os escopos da API, **sempre**, mesmo que a tela que o
usuário está vendo só precise de leitura. O `client-app` no modo `vulnerable` também sempre pede
esse conjunto completo (`app.py`, lista `ALL_SCOPES`).

## A ideia do ataque

Escopo excessivo não é, por si, uma invasão: é uma **falha de design** que amplia o estrago de
qualquer outro ataque bem-sucedido. Um token roubado por qualquer um dos ataques anteriores
(Ataque 2 ou 3) já vem, de fábrica, com permissão de escrita e administração — mesmo quando a
vítima só pretendia ver o próprio perfil. Compare o que o Ataque 2 obtém em cada modo:

| | `webapp-vulnerable` | `webapp-secure` |
|---|---|---|
| Escopos no token roubado | `api:read api:write api:admin` (sempre) | `api:read` (a menos que a vítima tenha feito step-up para `api:write`/`api:admin` **nesta sessão**) |
| O que o atacante consegue fazer com ele | Ler, **criar notas em nome da vítima** e, se a vítima for `admin`, **listar usuários** | Só ler |

Ou seja: o mesmo ataque de interceptação de código, nos dois modos, resulta em danos muito
diferentes — a diferença inteira está no escopo que o token carrega.

## Reprodução (reaproveitando o Ataque 2)

1. Repita o Ataque 2 (`docs/05-ataque-redirect-uri.md`) autenticado como `alice` (não-admin).
2. No painel do atacante, confira o campo `scope` do token capturado: inclui `api:write` e
   `api:admin`, concedidos sem a aplicação jamais ter pedido isso explicitamente para o que
   `alice` estava fazendo.
3. Use `/replay?token=...`: a chamada `POST /api/notes` com esse token **funciona** (201),
   mesmo a vítima nunca tendo usado a tela de notas naquela sessão. A chamada
   `GET /api/admin/users` falha com 403 — não pela falta do escopo `api:admin` (ele está no
   token), mas porque a `resource-api` também exige a **role** `admin`, que `alice` não tem.
   Isso mostra por que a defesa em profundidade da API (escopo **e** role) importa mesmo
   quando o cliente já está mal configurado.
4. Repita autenticando como `bob` (tem a role `admin`): a mesma chamada a
   `/api/admin/users` com o token roubado **funciona**, porque agora as duas condições (escopo
   no token + role do usuário) são satisfeitas.

## Correção (modo `secure`)

- `webapp-secure` pede só `openid profile email api:read` por padrão
  (`SECURE_BASE_SCOPES` em `app.py`).
- Os escopos `api:write` e `api:admin` são **opcionais** no client Keycloak
  (`optionalClientScopes`) e só entram no token quando o `client-app` os solicita
  explicitamente, via *step-up*: ao visitar `/notes` (escrever) ou `/admin`, a aplicação
  redireciona para um novo `/login?scope=...` pedindo só o escopo daquela ação.
- Resultado: um token roubado nesse modo carrega o mínimo necessário para o que a vítima
  estava fazendo no momento do roubo — nunca mais do que isso.

Teste automatizado equivalente: `client-app/tests/test_client.py::SecureMode::test_step_up_de_escopo`
e `test_escopo_fora_da_lista_e_ignorado`.
