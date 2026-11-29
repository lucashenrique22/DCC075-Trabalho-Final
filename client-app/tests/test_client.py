"""Testes offline do client-app: cobre os comportamentos [SEC] do modo secure
citados nos docs/04 a docs/07. Roda sem Keycloak de verdade: a troca de code
por token é simulada (requests.post mockado) e o ID token é assinado com uma
chave RSA só de teste, usando o KEY_GETTER que o create_app já aceita pra isso.

Execução (dentro de client-app/):  python -m unittest discover -s tests -v
"""
import os
import sys
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app as client_app  # noqa: E402

PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ISSUER = "http://localhost:8080/realms/seminario"


def make_id_token(nonce, sub="alice-id", username="alice", client_id="webapp-secure",
                   exp_delta=300, key=PRIVATE):
    now = int(time.time())
    claims = {
        "iss": ISSUER, "aud": client_id, "sub": sub, "iat": now, "exp": now + exp_delta,
        "nonce": nonce, "preferred_username": username,
    }
    return jwt.encode(claims, key, algorithm="RS256")


class FakeResp:
    """Imita o objeto que requests.post devolveria, só com o que o app usa."""
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = str(self._payload)

    def json(self):
        return self._payload


def start_login(client, scope=None):
    """GET /login e devolve os parâmetros da URL de autorização pra onde o
    app redirecionou (state, nonce, scope, code_challenge etc)."""
    kwargs = {"query_string": {"scope": scope}} if scope else {}
    resp = client.get("/login", **kwargs)
    location = resp.headers["Location"]
    return parse_qs(urlparse(location).query)


class SecureMode(unittest.TestCase):
    def setUp(self):
        self.app = client_app.create_app(mode="secure", KEY_GETTER=lambda token: PRIVATE.public_key())
        self.c = self.app.test_client()

    def fake_token_exchange(self, nonce, scope="openid profile email api:read"):
        return FakeResp(200, {
            "access_token": "token-de-teste",
            "id_token": make_id_token(nonce),
            "scope": scope,
        })

    # ---- Ataque 1 (docs/04): ausência/validade do state ------------------

    def test_state_ausente_ou_errado_nao_troca_code(self):
        start_login(self.c)   # deixa um login pendente na sessão
        sem_state = self.c.get("/callback?code=abc123")
        self.assertEqual(sem_state.status_code, 400)
        state_errado = self.c.get("/callback?code=abc123&state=valor-que-ninguem-emitiu")
        self.assertEqual(state_errado.status_code, 400)

    def test_state_uso_unico(self):
        params = start_login(self.c)
        state, nonce = params["state"][0], params["nonce"][0]
        with patch("app.requests.post", return_value=self.fake_token_exchange(nonce)):
            primeira = self.c.get(f"/callback?code=abc123&state={state}")
            self.assertEqual(primeira.status_code, 302)  # login concluído com sucesso
            segunda = self.c.get(f"/callback?code=outro-code&state={state}")
        self.assertEqual(segunda.status_code, 400)   # o mesmo state não serve de novo

    # ---- Ataque 2 (docs/05): PKCE -----------------------------------------

    def test_pkce_verifier_enviado_na_troca(self):
        params = start_login(self.c)
        state, nonce = params["state"][0], params["nonce"][0]
        self.assertIn("code_challenge", params)   # o pedido de login já inclui o desafio
        with patch("app.requests.post", return_value=self.fake_token_exchange(nonce)) as post:
            self.c.get(f"/callback?code=abc123&state={state}")
        enviado = post.call_args.kwargs["data"]
        self.assertIn("code_verifier", enviado)   # prova de posse enviada na troca pelo code

    # ---- Ataque 3 (docs/06): XSS + cabeçalhos de segurança ----------------

    def test_xss_escapado_e_csp(self):
        payload = "<script>alert(1)</script>"
        r = self.c.get("/search", query_string={"q": payload})
        self.assertNotIn(payload, r.get_data(as_text=True))   # veio escapado, não executa
        self.assertIn("Content-Security-Policy", r.headers)

    def test_cookie_sem_token_e_com_flags(self):
        params = start_login(self.c)
        state, nonce = params["state"][0], params["nonce"][0]
        with patch("app.requests.post", return_value=self.fake_token_exchange(nonce)):
            resp = self.c.get(f"/callback?code=abc123&state={state}")
        cookie_header = resp.headers.get("Set-Cookie", "")
        self.assertNotIn("token-de-teste", cookie_header)  # o cookie só leva um id opaco (sid)
        self.assertIn("HttpOnly", cookie_header)
        self.assertIn("SameSite=Lax", cookie_header)

    # ---- Ataque 4 (docs/07): escopo mínimo + step-up -----------------------

    def test_step_up_de_escopo(self):
        params = start_login(self.c)
        state, nonce = params["state"][0], params["nonce"][0]
        self.assertNotIn("api:write", params["scope"][0])   # login inicial não pede escopo extra
        with patch("app.requests.post", return_value=self.fake_token_exchange(nonce)):
            self.c.get(f"/callback?code=abc123&state={state}")
        # tentar criar nota sem api:write -> a app manda pro próprio /login pedindo o que falta
        pedido_nota = self.c.post("/notes", data={"text": "oi"})
        self.assertEqual(pedido_nota.status_code, 302)
        self.assertIn("scope=api", pedido_nota.headers["Location"])
        # seguindo esse redirecionamento, agora o pedido ao Keycloak já inclui api:write
        novo_pedido = self.c.get(pedido_nota.headers["Location"])
        novo = parse_qs(urlparse(novo_pedido.headers["Location"]).query)
        self.assertIn("api:write", novo["scope"][0])

    def test_escopo_fora_da_lista_e_ignorado(self):
        params = start_login(self.c, scope="api:admin api:fantasia")
        self.assertNotIn("api:fantasia", params["scope"][0])   # não existe, foi descartado
        self.assertIn("api:admin", params["scope"][0])         # esse é válido, foi incluído


if __name__ == "__main__":
    unittest.main()
