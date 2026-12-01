# Segurança em fluxos OAuth2 / OpenID Connect

Trabalho da disciplina de **Segurança em Sistemas de Computação**.

Laboratório que implementa **Authorization Code Flow + PKCE** com **RBAC** nos endpoints,
explora falhas comuns de configuração e demonstra as correções. Inclui também a análise de
um ambiente real, com escopo e autorização documentados.

> ⚠️ **Aviso:** todo o código vulnerável deste repositório é didático e deve ser executado
> apenas localmente. Os testes em ambiente real seguem estritamente o escopo descrito em
> [`docs/ambiente-real.md`](docs/ambiente-real.md).

## Integrantes

| Nome | Responsabilidade |
|------|------------------|
| Lucas Henrique de Arruda Ferreira | Código e documentação |
| Gustavo Ribeiro Martins | Slides |
| Lucas Gonçalves Rocha | Relatório |

## Status do projeto

- [x] Estrutura do repositório e Docker Compose com Keycloak
- [x] Realm do Keycloak (clients, roles, usuários)
- [x] Resource API com RBAC
- [x] Client app (Authorization Code + PKCE, modos `vulnerable` e `secure`)
- [x] Ataque 1: ausência de `state` (CSRF no login)
- [x] Ataque 2: `redirect_uri` permissivo (roubo de authorization code)
- [x] Ataque 3: vazamento de token (XSS + cookie sem `HttpOnly`)
- [x] Ataque 4: escopos excessivos
- [x] Correções de cada ataque (modo `secure`)
- [x] Testes automatizados (`client-app/tests`, `resource-api/tests`, `tests/test_attacker.py`)
- [x] Capturas Burp Suite / Wireshark dos 4 ataques (evidência para o relatório) — ver [`docs/evidencias/`](docs/evidencias/)
- [x] Teste em ambiente real (`docs/ambiente-real.md`)
- [x] Slides da apresentação — ver [`docs/apresentacao/`](docs/apresentacao/)

## Arquitetura

```
 Navegador ──► client-app (Flask :5000) ──► Keycloak (:8080)
                    │                            ▲
                    └──► resource-api (Flask :5001, valida JWT + RBAC)
 attacker (Flask :7777→6666) ── servidor controlado pelo atacante (demonstrações)
```

| Componente | Porta | Função |
|------------|-------|--------|
| Keycloak | 8080 | Identity Provider (realm `seminario`) |
| client-app | 5000 | Aplicação web, Authorization Code + PKCE |
| resource-api | 5001 | API protegida, autorização por role/escopo |
| attacker | 7777 (host) → 6666 (container) | Simula o servidor malicioso |

Detalhes do realm (usuários, clients, escopos): [`docs/01-keycloak-realm.md`](docs/01-keycloak-realm.md)

## Pré-requisitos

- Docker e Docker Compose v2
- Python 3.11+ (apenas se for rodar fora do Docker)
- Burp Suite Community e Wireshark (para reproduzir as capturas)

## Como executar

```bash
git clone <URL-DO-REPOSITORIO>
cd oauth2-security-lab
cp .env.example .env
docker compose up -d
```

Console de administração do Keycloak: http://localhost:8080 (`admin` / `admin`).

_As seções abaixo serão preenchidas conforme o projeto evolui._

## Reprodução dos ataques

Cada ataque tem um documento próprio com a explicação da falha, o passo a passo de
reprodução (Burp Suite / navegador) e a correção aplicada no modo `secure`:

| Ataque | Falha explorada | Documento |
|---|---|---|
| 1 | Ausência de `state` → login CSRF / session injection | [`docs/04-ataque-ausencia-state.md`](docs/04-ataque-ausencia-state.md) |
| 2 | `redirect_uri` permissivo → roubo do authorization code | [`docs/05-ataque-redirect-uri.md`](docs/05-ataque-redirect-uri.md) |
| 3 | XSS refletido + cookie sem `HttpOnly` → vazamento de token | [`docs/06-ataque-vazamento-token.md`](docs/06-ataque-vazamento-token.md) |
| 4 | Escopos excessivos → amplifica o estrago de qualquer token roubado | [`docs/07-ataque-escopos-excessivos.md`](docs/07-ataque-escopos-excessivos.md) |

Todos os quatro são reproduzíveis localmente, com `docker compose up -d` e o `client-app`
em `APP_MODE=vulnerable`. As capturas de Burp Suite / Wireshark que ilustram cada um ainda
precisam ser geradas e anexadas ao relatório.

## Correções aplicadas

Todas no modo `APP_MODE=secure` do `client-app` (e no client `webapp-secure` do Keycloak),
lado a lado com cada falha no modo `vulnerable` — veja a seção "Correção" de cada documento
em `docs/04` a `docs/07`:

- **`state`** aleatório, validado em tempo constante e de uso único (invalida replay).
- **PKCE `S256`** obrigatório + `redirect_uri` exato (sem wildcard) no client Keycloak.
- **XSS**: autoescape do Jinja + `Content-Security-Policy`; tokens nunca saem do servidor
  (sessão guardada em um dicionário no backend, o cookie carrega só um id opaco).
- **Escopos mínimos** por padrão, com *step-up* sob demanda para `api:write` / `api:admin`.
- **Defesa em profundidade na API**: cada endpoint exige escopo **e** role, então um token
  com escopo de mais não basta sem a role correspondente no usuário.

Cobertura automatizada: `client-app/tests/test_client.py` (7 testes, um grupo por ataque).

## Teste em ambiente real

Como não é permitido atacar a implementação de um serviço de terceiros sem
autorização, o teste foi conduzido de forma **observacional** sobre o **Google
OAuth 2.0 Playground**, ambiente oficial da Google para explorar fluxos
OAuth2/OIDC reais, usando apenas uma conta de teste do grupo.

Inspecionando a requisição de autorização real (DevTools → Network), confirmou-se
que a Google registra e exige um `redirect_uri` **exato**, sem curinga — justamente
o controle que o modo `vulnerable` relaxa. Por ser um cliente confidencial, o
Playground autentica-se por *client secret* e não usa PKCE na requisição; o PKCE é
exigência documentada da Google para clientes públicos.

Detalhes e evidência: [`docs/ambiente-real.md`](docs/ambiente-real.md).

## Referências

- RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), RFC 9700 (OAuth 2.0 Security Best Current Practice)
- OpenID Connect Core 1.0
- Documentação do Keycloak
