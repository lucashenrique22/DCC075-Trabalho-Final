# Ataque 1 — Ausência do parâmetro `state` (Login CSRF)

**Onde mora a falha:** `client-app` modo `vulnerable`, rota `/login` (não gera `state`) e
`/callback` (não exige nem valida `state`). Veja `app.py`, trechos marcados `[VULN]`.

## A ideia do ataque

Sem `state`, o `/callback` aceita **qualquer** `code` que chegue, mesmo que o navegador nunca
tenha passado pelo `/login` desta aplicação. O atacante inicia o próprio login (como `mallory`),
intercepta a própria URL de callback antes que o navegador a complete, e manda essa URL para a
vítima. Quando a vítima clica, o `client-app` troca o `code` do atacante e **loga o navegador da
vítima na conta do atacante**, sem pedir senha. Isso é conhecido como *login CSRF* ou
*session injection*: qualquer dado que a vítima digitar a partir daí (ex.: uma nota em `/notes`)
é salvo na conta do atacante, que depois lê no próprio navegador.

## Reprodução (navegador do atacante + Burp Suite)

1. Suba o ambiente em modo vulnerável (`APP_MODE=vulnerable`) e abra o Burp Suite com o proxy
   de interceptação ligado, navegador apontando para `127.0.0.1:8080` (porta do proxy do Burp,
   não confundir com o Keycloak).
2. No navegador do **atacante**, acesse `http://localhost:5000/login` e autentique como
   `mallory` / `mallory123`.
3. No Burp, segure a requisição `GET /callback?code=...` **antes** que ela chegue à
   aplicação (aba *Proxy → Intercept*). Copie a URL completa, com o `code`.
4. Solte a requisição no Burp (ou cancele-a) para não gastar o `code` no próprio navegador do
   atacante.
5. Envie a URL copiada para a vítima (outro navegador, com a conta `alice` já autenticada no
   Keycloak via SSO, ou disposta a logar).
6. A vítima abre a URL. O `client-app` troca o `code` e passa a tratá-la como `mallory`.
7. Peça para a vítima criar uma nota em `/notes`. Em seguida, no navegador do atacante,
   acesse `/notes` logado como `mallory`: a nota aparece lá.

## Captura no Wireshark

Com o filtro `http.request.uri contains "/callback"`, mostre que a requisição da vítima para
`/callback` **não contém** o parâmetro `state` (ou contém um valor não emitido pelo
`client-app`). Compare com o modo `secure`, em que a mesma captura mostra `state` presente e,
ao tentar repetir a URL, o `client-app` responde `400`.

## Correção (modo `secure`)

- `/login` gera `state = secrets.token_urlsafe(32)` e guarda na sessão do servidor.
- `/callback` compara o `state` recebido com o salvo, em tempo constante
  (`hmac.compare_digest`), e **remove-o após o uso** (`dict.pop`), então o mesmo `state` não
  serve duas vezes.
- Qualquer `code` que chegue sem um `state` correspondente a um login iniciado por este
  navegador é rejeitado com `400`.

Teste automatizado equivalente: `client-app/tests/test_client.py::SecureMode::test_state_ausente_ou_errado_nao_troca_code`
e `test_state_uso_unico`.
