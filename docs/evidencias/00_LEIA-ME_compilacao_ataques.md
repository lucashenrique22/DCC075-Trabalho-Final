# Compilação dos 4 ataques — evidências para o relatório

Ambiente rodado localmente (Docker Compose), `APP_MODE=vulnerable`, dia 29/11/2026.
Usuários: `alice` (vítima comum), `bob` (vítima com role admin), `mallory` (atacante).

As falhas, explicações técnicas e correções de cada ataque já estão documentadas em
`docs/04` a `docs/07` do repositório — isto aqui é só a evidência visual (prints) de cada
reprodução, pra usar na seção "Metodologia / Evidências" de cada ataque no relatório.

## Ataque 0 — Ambiente no ar
- `00_ambiente_docker_compose_ps.png`: os 4 serviços (keycloak, client-app, resource-api,
  attacker) rodando.

## Ataque 1 — Ausência de `state` (docs/04)

Requisição de callback interceptada no Burp Suite (sem nenhum parâmetro `state`, só
`session_state` do Keycloak e `code`):
```
GET /callback?session_state=7cbe2d20-6e8c-4fe7-8a84-a4e62eb25112&iss=http%3A%2F%2Flocalhost%3A8080%2Frealms%2Fseminario&code=c5c219ad-8e04-446e-8ff2-97554d85e7a1...
```

- `01a_vitima_logada_como_mallory.png`: a "vítima" (janela separada) abre essa URL
  interceptada e é logada automaticamente como **mallory**, sem nunca ter feito login.
- `01b_atacante_login_completo_mallory.png`: o atacante faz login normal, completo, como
  mallory, em outra janela.
- `01c_nota_da_vitima_aparece_para_mallory.png`: a vítima cria uma nota; ela aparece na
  conta do atacante — prova de que as duas sessões são, na prática, a mesma conta
  (login CSRF / session injection).

## Ataque 2 — `redirect_uri` permissivo (docs/05)

- `02a_painel_redirect_uri_malicioso.png`: painel do atacante com o link malicioso
  (`redirect_uri=http://localhost:7777/steal/code` em vez do legítimo `localhost:5000/callback`).
- `02b_tokens_obtidos_com_sucesso_alice.png`: alice (já logada via SSO) clica no link e o
  atacante recebe o `authorization code` e troca por tokens válidos — sem senha, sem PKCE.
- `02c_reutilizacao_token_alice_403_admin.png`: o atacante usa o token roubado contra a
  `resource-api` — lê o perfil (200), **cria uma nota em nome da alice** (201), mas
  `/api/admin/users` falha com 403 "Role insuficiente" (alice não é admin).

> Nota: o ambiente original usa a porta 6666 pro servidor do atacante, mas o Chrome bloqueia
> por padrão as portas 6665-6669 (reservadas pro protocolo IRC). Remapeamos pra **7777**
> no `docker-compose.yml` — só o endereço externo mudou, o resto do ataque é idêntico ao
> documentado.

## Ataque 3 — Vazamento de token via XSS (docs/06)

- `03a_pagina_search_payload_sem_escape.png`: a página `/search` depois de submeter o
  payload `<script>...</script>` — não aparece o texto do script na tela porque ele foi
  inserido como HTML de verdade (sem escapar), não como texto.
- `03b_painel_atacante_cookie_exfiltrado.png`: painel do atacante recebendo o evento
  `"kind": "xss", "status": "cookie exfiltrado"` — o cookie de sessão (`session_vulnerable=...`)
  inteiro, sem proteção `HttpOnly`, carregando o próprio token de acesso em texto legível.

## Ataque 4 — Escopos excessivos (docs/07)

Reaproveita o Ataque 2 duas vezes, com vítimas diferentes, pra mostrar o impacto do
escopo excessivo combinado com a defesa em profundidade da API:

- **Com alice** (não-admin): `02b`/`02c` acima — o token vem com `api:admin api:write` de
  brinde, mas `/api/admin/users` falha (403), porque falta a *role*.
- **Com bob** (admin): `04a_tokens_obtidos_com_sucesso_bob.png` (mesmo roubo de token) e
  `04b_reutilizacao_token_bob_200_admin.png` — dessa vez `/api/admin/users` retorna **200**
  com a lista de usuários, porque bob tem a role admin.

Conclusão pro relatório: o escopo excessivo por si só já é uma falha de design (amplia o
estrago de qualquer token roubado), mas a defesa em profundidade da `resource-api`
(exigir escopo **e** role) limita esse estrago quando a vítima não tem privilégios elevados.
