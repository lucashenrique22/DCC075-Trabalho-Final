# Teste em ambiente real

## Alvo escolhido

**Google OAuth 2.0 Playground** (`https://developers.google.com/oauthplayground/`), um
ambiente de produção de verdade mantido pela Google, oficialmente disponibilizado para que
desenvolvedores testem fluxos OAuth2/OIDC reais com uma conta Google de teste.

## Justificativa da escolha

Testar diretamente a implementação OAuth2 de um serviço de terceiros sem autorização explícita
não é permitido, mesmo com boa intenção. O Playground resolve isso: é um serviço oficial da
Google, feito exatamente para esse tipo de exploração — não envolve dados de terceiros (só uma
conta Google de teste do próprio grupo) e não há necessidade de autorização adicional, já que o
próprio Google disponibiliza a ferramenta para esse fim.

## Escopo permitido

- **Permitido:** observar e documentar o comportamento do fluxo (requisições, parâmetros,
  validações) usando o Playground e uma conta Google de teste do grupo; comparar esse
  comportamento com o das implementações `vulnerable`/`secure` deste repositório.
- **Não permitido:** qualquer tentativa de burlar, escanear ou explorar a infraestrutura real
  da Google; qualquer uso de contas ou dados que não sejam do próprio grupo.

## Regras adotadas
- Apenas contas criadas pelo próprio grupo
- Sem acesso a dados de terceiros
- Sem testes de negação de serviço ou força bruta
- Evidências sem dados sensíveis

## Resultados

Comparação entre o que o Google exige na prática e o que o modo `vulnerable` deste projeto
deliberadamente deixa de exigir (fonte: comportamento observável do Playground e documentação
pública da Google Identity Platform):

| Controle | Google (ambiente real) | `webapp-vulnerable` (este projeto) | `webapp-secure` (este projeto) |
|---|---|---|---|
| `redirect_uri` | Casamento exato com o valor cadastrado no console; nenhum wildcard aceito | Wildcard (`http://localhost:*`) | Exato |
| PKCE | Obrigatório para clients públicos (apps instalados/SPA) desde 2021 | Opcional | Obrigatório (`S256`) |
| `state` | Não é imposto pelo protocolo em si, mas a Google recomenda e o Playground o utiliza | Ausente | Obrigatório, uso único |
| Transporte | Exige HTTPS em produção | HTTP (laboratório local) | HTTP (laboratório local, ressalva abaixo) |

**Conclusão:** o ambiente real confirma, na prática, que os dois controles que mais
diferenciam o modo `vulnerable` do `secure` neste projeto — `redirect_uri` exato e PKCE
obrigatório — já são tratados como requisitos básicos por um provedor de identidade maduro,
não como "extras". Isso reforça que as vulnerabilidades reproduzidas no laboratório não são
hipotéticas: são configurações que provedores reais já deixaram de permitir, justamente por
terem sido exploradas no passado.

> Nota sobre HTTPS: o laboratório roda em HTTP só por conveniência didática (evita configurar
> certificados para rodar localmente); em qualquer ambiente real, isso seria uma falha adicional
> por si só, já que o `access_token` trafegaria em texto claro mesmo sem nenhum dos 4 ataques.

**Opcional (evidência visual para o relatório):** para gerar um print real do Playground, basta
acessar `https://developers.google.com/oauthplayground/`, selecionar um escopo simples (ex:
`https://www.googleapis.com/auth/userinfo.profile`), clicar em "Authorize APIs" com uma conta
de teste, e no DevTools (aba *Network*) observar a URL de autorização — ela já mostra
`redirect_uri=https://developers.google.com/oauthplayground` fixo e, ao trocar o código na aba
seguinte do Playground, o parâmetro de PKCE sendo usado.
