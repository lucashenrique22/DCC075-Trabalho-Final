# Ataque 2 — `redirect_uri` permissivo (roubo do authorization code)

**Onde mora a falha:** o client `webapp-vulnerable`, no Keycloak, registra
`redirectUris: ["http://localhost:*"]` (wildcard de porta e caminho) e não exige PKCE
(`keycloak/seminario-realm.json`). O servidor do atacante automatiza a exploração em
`attacker/app.py` (`/redirect-uri` e `/steal/code`).

## A ideia do ataque

Como o Keycloak aceita qualquer `redirect_uri` que comece com `http://localhost:`, o atacante
pode usar `http://localhost:6666/steal/code` (seu próprio servidor) em vez do legítimo
(`localhost:5000/callback`). Se a vítima já tem sessão ativa no Keycloak (SSO), um único clique
no link do atacante é suficiente: o Keycloak autentica silenciosamente e entrega o
`authorization code` **ao servidor do atacante**. Como o client é público (sem secret) e PKCE é
opcional, o atacante troca esse código por tokens válidos sem precisar de mais nada.

## Reprodução

1. Ambiente no ar, modo vulnerável. Acesse `http://localhost:5000` e autentique como `alice`
   (gera a sessão SSO no Keycloak).
2. Acesse `http://localhost:6666/redirect-uri`: a página mostra o link malicioso pronto.
3. **Sem fazer logout**, abra esse link na mesma aba (simulando a vítima clicando num link
   recebido). Você será redirecionado para `/steal/code`.
4. A página do atacante mostra "Tokens obtidos com sucesso", com o `access_token` e os
   escopos concedidos (inclui `api:write` e `api:admin`, pedidos pelo atacante, mesmo a vítima
   não sendo admin — veja o Ataque 4).
5. Clique em "Testar este token contra a resource-api" (ou acesse `/replay?token=...`): o
   servidor do atacante usa o token roubado para ler `/api/profile`, listar e **criar** notas
   em nome da vítima.

## Captura no Burp Suite / Wireshark

- No Burp (*HTTP history*), mostre a requisição `GET /realms/seminario/.../auth` com o
  `redirect_uri=http://localhost:6666/steal/code` e **ausência** de `code_challenge`.
- No Wireshark, com o filtro `http.request.uri contains "/token"`, mostre a resposta do
  Keycloak ao `POST /token` do atacante contendo o `access_token` em texto claro (o laboratório
  roda em HTTP; em produção isso exigiria TLS, que cifraria esse payload).

## Correção (modo `secure`)

- `webapp-secure` registra `redirectUris: ["http://localhost:5000/callback"]` — exato, sem
  wildcard. O Keycloak recusa qualquer outro valor com `invalid_redirect_uri`.
- `webapp-secure` exige PKCE `S256` (`pkce.code.challenge.method: S256` no client). Mesmo que
  o atacante conseguisse um `redirect_uri` válido por algum outro meio, sem o `code_verifier`
  correto a troca do `code` por tokens falha.

Teste automatizado equivalente: `client-app/tests/test_client.py::SecureMode::test_pkce_verifier_enviado_na_troca`.
Para reproduzir o ataque contra o modo `secure` e mostrar que ele falha, repita o passo 2 trocando
`webapp-vulnerable` por `webapp-secure` na URL gerada: o Keycloak recusa antes mesmo de mostrar
a tela de login.
