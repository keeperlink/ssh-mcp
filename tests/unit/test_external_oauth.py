"""External OIDC contracts using synthetic keys and no network."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from app import external_oauth as ext
from app.client_registry import external_client_ids, labels, parse_clients, sources_for
from tests.tools._offline_env import offline_environment

ISSUER = "https://identity.example.org/realms/agents"
RESOURCE = "https://mcp.example.org/mcp"
OPERATOR = "ssh-mcp-operator"
SUBJECT = "synthetic-subject"
CLIENT = "synthetic-agent-a"
SCOPES = ("mcp.access", "ssh.execute")


class ExternalOAuthTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.private.public_key()))
        cls.jwk.update({"kid": "test-key", "alg": "RS256", "use": "sig"})

    def verifier(self):
        return ext.ExternalTokenVerifier(
            issuer=ISSUER, resource=RESOURCE, subjects=[SUBJECT, "another-subject"],
            clients=[CLIENT, "synthetic-agent-b"], scopes=SCOPES, operator=OPERATOR)

    def token(self, *, header=None, key=None, **overrides):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": RESOURCE, "sub": SUBJECT, "azp": CLIENT,
                  "scope": " ".join(SCOPES), "typ": "Bearer", "iat": now, "exp": now + 1800,
                  "sid": "session-test"}
        claims.update(overrides)
        return jwt.encode(claims, key or self.private, algorithm="RS256",
                          headers={"kid": "test-key", **(header or {})})

    async def test_valid_access_identity_and_session_isolation(self):
        verifier = self.verifier()
        with patch.object(verifier, "_fetch_keys", AsyncMock(
                return_value={"test-key": self.private.public_key()})) as fetch:
            first = await verifier.verify_token(self.token())
            again = await verifier.verify_token(self.token())
            second = await verifier.verify_token(self.token(azp="synthetic-agent-b"))
            third = await verifier.verify_token(self.token(sub="another-subject"))
            fourth = await verifier.verify_token(self.token(sid="different-session"))
            self.assertIsNotNone(first)
            self.assertEqual(first.subject, OPERATOR)
            self.assertEqual(first.client_id, CLIENT)
            self.assertEqual(first.claims, again.claims)
            self.assertNotEqual(first.claims["actor"], second.claims["actor"])
            self.assertNotEqual(first.claims["actor"], third.claims["actor"])
            self.assertNotEqual(first.claims["sid"], second.claims["sid"])
            self.assertNotEqual(first.claims["sid"], third.claims["sid"])
            self.assertNotEqual(first.claims["sid"], fourth.claims["sid"])
            self.assertEqual(first.claims["actor"], fourth.claims["actor"])
            self.assertNotIn("sid", (await verifier.verify_token(self.token(sid=None))).claims)
            fetch.assert_awaited_once()

    async def test_invalid_tokens_fail_closed(self):
        verifier = self.verifier()
        now = int(time.time())
        bad = [
            self.token(iss="https://other.example.org"),
            self.token(aud="https://other.example.org/mcp"),
            self.token(aud=[RESOURCE, "account"]),
            self.token(sub="wrong-subject"),
            self.token(azp="unknown-client"),
            self.token(scope="mcp.access"),
            self.token(scope=list(SCOPES)),
            self.token(typ="ID"),
            self.token(typ=None),
            self.token(exp=now-100),
            self.token(iat=now+120),
            self.token(exp=now+7200),
            self.token(exp=str(now+100)),
            self.token(nbf=now+100),
            self.token(sid=[]),
            self.token(key=self.other),
            self.token(header={"crit": ["test"]}),
            self.token(header={"kid": "unknown"}),
            jwt.encode({"iss": ISSUER}, "synthetic-key-"+"a"*40, algorithm="HS256"),
            "not.a.token", "x" * (ext.MAX_TOKEN_BYTES + 1),
        ]
        with patch.object(verifier, "_fetch_keys", AsyncMock(
                return_value={"test-key": self.private.public_key()})):
            for token in bad:
                with self.subTest(token_length=len(token)):
                    self.assertIsNone(await verifier.verify_token(token))

    async def test_cache_refresh_retirement_and_outage(self):
        verifier = self.verifier()
        clock = [100.0]
        async def fake_fetch():
            if clock[0] < 500:
                return {"test-key": self.private.public_key()}
            if clock[0] < 900:
                raise httpx.ConnectError("synthetic outage")
            return {"other-key": self.other.public_key()}
        with patch.object(ext.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(verifier, "_fetch_keys", AsyncMock(side_effect=fake_fetch)) as fetch:
            token = self.token()
            self.assertIsNotNone(await verifier.verify_token(token))
            clock[0] = 501
            self.assertIsNotNone(await verifier.verify_token(token))
            self.assertIsNotNone(await verifier.verify_token(token))
            self.assertEqual(fetch.await_count, 2)
            clock[0] = 901
            self.assertIsNone(await verifier.verify_token(token))
            self.assertEqual(fetch.await_count, 3)
        verifier = self.verifier()
        with patch.object(verifier, "_fetch_keys", AsyncMock(side_effect=ValueError("outage"))):
            self.assertIsNone(await verifier.verify_token(self.token()))
            verifier._keys = {"test-key": self.private.public_key()}
            verifier._updated = time.monotonic() - ext.MAX_STALE_SECONDS - 1
            self.assertIsNone(await verifier.verify_token(self.token()))

    async def test_issuer_discovery_is_origin_bound(self):
        verifier = self.verifier()
        for discovery in (
            {"issuer": "https://other.example.org", "jwks_uri": ISSUER+"/keys"},
            {"issuer": ISSUER, "jwks_uri": "https://other.example.org/keys"},
            {"issuer": ISSUER, "jwks_uri": "http://identity.example.org/keys"},
            {"issuer": ISSUER, "jwks_uri": None},
        ):
            with patch.object(ext, "_get_document", AsyncMock(return_value=discovery)) as get:
                with self.assertRaises(ValueError):
                    await verifier._fetch_keys()
                get.assert_awaited_once()
        with patch.object(ext, "_get_document", AsyncMock(side_effect=[
            {"issuer": ISSUER, "jwks_uri": ISSUER+"/keys"}, {"keys": [self.jwk]},
        ])) as get:
            self.assertIn("test-key", await verifier._fetch_keys())
            self.assertEqual(get.await_count, 2)

    async def test_bounded_document_streaming(self):
        for body, headers, status, expected in (
            (b'{"keys":[]}', {}, 200, {"keys": []}),
            (b'[]', {}, 200, ValueError),
            (b'{}', {"Content-Encoding": "gzip"}, 200, ValueError),
            (b'x' * (ext.MAX_DOCUMENT_BYTES + 1), {}, 200, ValueError),
            (b'{}', {}, 503, httpx.HTTPStatusError),
            (b'{}', {"Location": ISSUER + "/other"}, 302, httpx.HTTPStatusError),
        ):
            with self.subTest(status=status, length=len(body), headers=headers):
                def response(request):
                    self.assertEqual(request.headers["Accept-Encoding"], "identity")
                    return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))
                async with httpx.AsyncClient(transport=httpx.MockTransport(response)) as client:
                    if isinstance(expected, dict):
                        self.assertEqual(await ext._get_document(client, ISSUER), expected)
                    else:
                        with self.assertRaises(expected):
                            await ext._get_document(client, ISSUER)

    def test_https_origin_and_incomplete_constructor(self):
        self.assertEqual(ext.https_origin(ISSUER), ("identity.example.org", 443))
        self.assertEqual(ext.https_origin("https://identity.example.org:8443/a"),
                         ("identity.example.org", 8443))
        for url in ("", "https://identity.example.org/a b", "https://user@identity.example.org",
                    "https://identity.example.org:0", "https://identity.example.org/?x=1",
                    "https://identity.example.org/#x", "https://identity.example.org/a\\\\b"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                ext.https_origin(url)
        options = {"issuer": ISSUER, "resource": RESOURCE, "subjects": [SUBJECT],
                   "clients": [CLIENT], "scopes": SCOPES, "operator": OPERATOR}
        for changes in ({"issuer": ISSUER+"/"}, {"subjects": []}, {"clients": []}, {"scopes": []}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                ext.ExternalTokenVerifier(**{**options, **changes})

    def test_key_validation(self):
        self.assertIn("test-key", ext._parse_keys({"keys": [
            {**self.jwk, "use": "enc"}, {**self.jwk, "kty": "EC"}, self.jwk]}))
        for keys in ([{**self.jwk, "use": "enc"}],
                     [{**self.jwk, "kty": "EC"}]):
            with self.assertRaisesRegex(ValueError, "No trusted"):
                ext._parse_keys({"keys": keys})
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        small = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(weak.public_key()))
        with self.assertRaisesRegex(ValueError, "too small"):
            ext._parse_keys({"keys": [{**small, "kid": "weak"}]})
        for keys in ([], [self.jwk, self.jwk], [{**self.jwk, "d": "x"}],
                     [{**self.jwk, "key_ops": ["sign"]}], [{**self.jwk, "kid": ""}],
                     [None], [self.jwk] * (ext.MAX_KEYS + 1)):
            with self.assertRaises(ValueError):
                ext._parse_keys({"keys": keys})

    def test_external_registry_preserves_legacy_labels(self):
        legacy = "https://chat.example.org/client.json"
        source = {"type": "header", "name": "X-Synthetic-Thread"}
        raw = {"Synthetic": {"identities": [legacy], "external_identities": [CLIENT],
                             "conversation_id": {"sources": [source]}}}
        with self.assertRaises(ValueError):
            parse_clients(raw)
        registry = parse_clients(raw, external=True)
        self.assertEqual(external_client_ids(registry), {CLIENT})
        self.assertEqual(labels(registry), {legacy: "Synthetic", CLIENT: "Synthetic"})
        self.assertEqual(sources_for(CLIENT, registry), [source])
        with self.assertRaises(ValueError):
            parse_clients({"Synthetic": {**raw["Synthetic"], "external_identities": ["dcr_bad"]}},
                          external=True)


class ExternalApplicationTests(unittest.TestCase):
    def test_external_application_metadata_and_no_builtin_issuance(self):
        env = offline_environment()
        env.update({
            "MCP_OAUTH_MODE": "external", "MCP_ISSUER": "https://mcp.example.org",
            "MCP_RESOURCE": RESOURCE, "MCP_EXTERNAL_ISSUER": ISSUER,
            "MCP_EXTERNAL_ALLOWED_SUBJECTS": SUBJECT,
            "MCP_CLIENTS": json.dumps({"Synthetic": {"identities": [],
                "external_identities": [CLIENT], "conversation_id": {"sources": []}}}),
            "MCP_LOGIN_KEY": "", "MCP_TOKEN_SIGNING_SECRET": "",
            "MCP_ALLOWED_HOSTS": "mcp.example.org,testserver",
        })
        code = """
from fastapi.testclient import TestClient
from app.main import app
from app import config
with TestClient(app) as client:
    assert client.get("/ready").status_code == 200
    for path in ("/.well-known/oauth-protected-resource",
                 "/.well-known/oauth-protected-resource/mcp"):
        response = client.get(path)
        assert response.status_code == 200, response.text
        assert response.json()["resource"] == config.MCP_RESOURCE
        assert response.json()["authorization_servers"] == [config.MCP_EXTERNAL_ISSUER]
        assert "offline_access" in response.json()["scopes_supported"]
    for path in ("/.well-known/oauth-authorization-server", "/oauth/authorize",
                 "/oauth/token", "/oauth/register"):
        assert client.get(path).status_code == 404, path
        assert client.post(path).status_code == 404, path
    response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1,
                            "method": "tools/list"},
                           headers={"Accept": "application/json, text/event-stream"})
    assert response.status_code == 401, response.text
    assert "resource_metadata" in response.headers.get("WWW-Authenticate", "")
"""
        result = subprocess.run([sys.executable, "-c", code], env=env,
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def external_config(self):
        return {"MCP_OAUTH_MODE": "external", "MCP_ISSUER": "https://mcp.example.org",
                "MCP_RESOURCE": RESOURCE, "MCP_EXTERNAL_ISSUER": ISSUER,
                "MCP_EXTERNAL_ALLOWED_SUBJECTS": [SUBJECT],
                "MCP_CLIENTS": {"Synthetic": {"identities": [], "external_identities": [CLIENT],
                    "conversation_id": {"sources": []}}},
                "MCP_LOGIN_KEY": "", "MCP_TOKEN_SIGNING_SECRET": ""}

    def test_external_config_validation_branches(self):
        from app import config
        settings = self.external_config()
        with patch.multiple(config, **settings):
            config.validate_mcp_config()
        for changes in (
            {"MCP_OAUTH_MODE": "unknown"}, {"MCP_OAUTH_MODE": "builtin"},
            {"MCP_EXTERNAL_ISSUER": "http://identity.example.org"},
            {"MCP_ISSUER": "https://mcp.example.org/path"},
            {"MCP_EXTERNAL_ISSUER": ISSUER + "/"},
            {"MCP_EXTERNAL_ISSUER": "https://mcp.example.org"},
            {"MCP_CLIENTS": {}}, {"MCP_EXTERNAL_ALLOWED_SUBJECTS": []},
            {"MCP_EXTERNAL_ALLOWED_SUBJECTS": ["a", "a"]},
            {"MCP_EXTERNAL_ALLOWED_SUBJECTS": ["invalid subject"]},
            {"MCP_RESOURCE": "https://different.example.org/mcp"},
        ):
            with self.subTest(changes=changes), patch.multiple(config, **{**settings, **changes}):
                with self.assertRaises(RuntimeError):
                    config.validate_mcp_config()

    def test_external_inprocess_gateway_and_local_readiness(self):
        from app import config, main, mcp_gateway, oauth, operational
        from fastapi.testclient import TestClient
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": RESOURCE, "sub": SUBJECT, "azp": CLIENT,
                  "scope": " ".join(SCOPES), "typ": "Bearer", "iat": now, "exp": now + 1800,
                  "sid": "session-test"}
        signed = jwt.encode(claims, private, algorithm="RS256", headers={"kid": "synthetic"})
        fake_executor = SimpleNamespace(discover_hosts=Mock(return_value={"demo-node-a": {}}))
        settings = {**self.external_config(), "MCP_SSH_TOOLS_ENABLED": True}
        spec = importlib.util.spec_from_file_location("app._external_main_test", main.__file__)
        module = importlib.util.module_from_spec(spec)
        with patch.multiple(config, **settings), patch.multiple(
            mcp_gateway, MCP_RESOURCE=RESOURCE, MCP_ISSUER=settings["MCP_ISSUER"],
            MCP_ALLOWED_HOSTS=["mcp.example.org"], MCP_ALLOWED_ORIGINS=["https://agent.example.org"]
        ), patch.dict(os.environ, {"SSH_JOBS_ENABLED": "false", "HISTORY_VIEWER_ENABLED": "false",
                                   "MCP_METRICS_ENABLED": "false"}), patch.object(
            mcp_gateway.SSHExecutor, "from_environment", return_value=fake_executor
        ), patch.object(oauth, "session_store", side_effect=AssertionError("legacy session store")), \
                patch.object(ext.ExternalTokenVerifier, "_fetch_keys", AsyncMock(
                    return_value={"synthetic": private.public_key()})):
            spec.loader.exec_module(module)
            with TestClient(module.app, base_url="https://mcp.example.org") as client:
                self.assertEqual(client.get("/ready").status_code, 200)
                self.assertEqual(client.get("/.well-known/oauth-protected-resource").json()[
                    "authorization_servers"], [ISSUER])
                payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "list_servers", "arguments": {}}}
                headers = {"Accept": "application/json, text/event-stream",
                           "Authorization": "Bearer " + signed}
                response = client.post("/mcp", json=payload, headers=headers)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertNotIn("error", response.json())
                fake_executor.discover_hosts.assert_called_once_with(
                    ext.external_actor(ISSUER, SUBJECT, CLIENT, OPERATOR), [])
                response = client.post("/mcp", json=payload, headers={
                    **headers, "Origin": "https://untrusted.example.org"})
                self.assertIn(response.status_code, (400, 403, 421))
                fake_executor.discover_hosts.assert_called_once()
            self.assertTrue(operational.service_status(None, started_monotonic=time.monotonic())[
                "storage"]["oauth_ready"])

    def test_invalid_external_configuration_is_rejected(self):
        env = offline_environment()
        env.update({"MCP_OAUTH_MODE": "external", "MCP_EXTERNAL_ISSUER": ISSUER,
                    "MCP_ISSUER": "https://mcp.example.org", "MCP_RESOURCE": RESOURCE})
        result = subprocess.run([sys.executable, "-c",
            "from app.config import validate_mcp_config; validate_mcp_config()"],
            env=env, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid external OAuth settings", result.stderr)
