"""What the redaction engine hides, and what it has to leave alone.

In the examples, everything that has to be hidden contains "SECRET".
"""

import base64
import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, quote_plus

import pytest

from mitmproxy_mcp.privacy import (
    RedactionEngine,
    get_redaction_engine,
    init_redaction_engine,
    reset_redaction_engine,
)

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJTRUNSRVQifQ.c2lnbmF0dXJl"


@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "X-Api-Key",
        "X-API-KEY",
        "apikey",
        "X-Goog-Api-Key",
        "x-rapidapi-key",
        "Private-Token",
        "X-Vault-Token",
        "X-Csrf-Token",
        "X-Auth-Token",
        "X-Auth-Key",
        "X-Amz-Security-Token",
        "Ocp-Apim-Subscription-Key",
        "X-Functions-Key",
        "X-Hub-Signature-256",
    ],
)
def test_headers(name: str) -> None:
    result = RedactionEngine().redact({"headers": {name: "SECRET1", "Accept": "a"}})
    assert result == {"headers": {name: "[REDACTED]", "Accept": "a"}}


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("Authorization", "Bearer SECRET", "Bearer [REDACTED]"),
        ("Authorization", "bearer SECRET", "bearer [REDACTED]"),
        ("Authorization", f"Bearer {JWT}", "Bearer [REDACTED_JWT]"),
        ("Authorization", "Basic U0VDUkVU", "Basic [REDACTED]"),
        ("Authorization", "Token SECRET", "Token [REDACTED]"),
        (
            "Authorization",
            'Digest username="SECRET", response="SECRET"',
            "Digest [REDACTED]",
        ),
        ("Cookie", "a=SECRET1; b=SECRET2", "a=[REDACTED]; b=[REDACTED]"),
        ("Cookie", "SECRET", "[REDACTED]"),
        (
            "Set-Cookie",
            ["a=SECRET; Path=/; HttpOnly", "b=SECRET=; Secure"],
            ["a=[REDACTED]; Path=/; HttpOnly", "b=[REDACTED]; Secure"],
        ),
        (
            "Location",
            "https://app/cb?code=SECRET&state=1#access_token=SECRET",
            "https://app/cb?code=[REDACTED]&state=1#access_token=[REDACTED]",
        ),
        (
            "Referer",
            "https://h/?next=%2Fcb%3Ftoken%3DSECRET%26a%3D1",
            "https://h/?next=%2Fcb%3Ftoken%3D[REDACTED]%26a%3D1",
        ),
    ],
)
def test_header_values(name: str, value: Any, expected: Any) -> None:
    """Enough stays to see what kind of credential it was."""
    result = RedactionEngine().redact({"headers": {name: value}})
    assert result == {"headers": {name: expected}}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"token": "SECRET"}', '{"token": "[REDACTED]"}'),
        ('{"refresh_token":"SECRET"}', '{"refresh_token":"[REDACTED]"}'),
        ('{"accessToken": "SECRET"}', '{"accessToken": "[REDACTED]"}'),
        (
            '{"password": "a,b}SECRET\\"SECRET", "user": "bob"}',
            '{"password": "[REDACTED]", "user": "bob"}',
        ),
        ('{"pin": 123456, "n": 1}', '{"pin": "[REDACTED]", "n": 1}'),
        (
            '{"secret": {"a": "SECRET", "b": [1.5, {"c": "SECRET"}]}, "n": 1}',
            '{"secret": {"a": "[REDACTED]", "b": ["[REDACTED]", '
            '{"c": "[REDACTED]"}]}, "n": 1}',
        ),
        (
            '{"tokens": ["SECRET", "SECRET"]}',
            '{"tokens": ["[REDACTED]", "[REDACTED]"]}',
        ),
        ("{'password': 'SECRET', 'a': 'b'}", "{'password': '[REDACTED]', 'a': 'b'}"),
        (
            '[{"name": "DB_PASSWORD", "value": "SECRET"}, {"key": "PIN", "value": 1234}]',
            '[{"name": "DB_PASSWORD", "value": "[REDACTED]"}, '
            '{"key": "PIN", "value": "[REDACTED]"}]',
        ),
        ("user=bob&password=SECRET", "user=bob&password=[REDACTED]"),
        (
            "client_secret=SECRET&code=SECRET&grant_type=x",
            "client_secret=[REDACTED]&code=[REDACTED]&grant_type=x",
        ),
        ("user%5Bpassword%5D=SECRET&a=1", "user%5Bpassword%5D=[REDACTED]&a=1"),
        ("https://h/x?key=SECRET&page=2", "https://h/x?key=[REDACTED]&page=2"),
        ("https://h/x?pin=1234&page=2", "https://h/x?pin=[REDACTED]&page=2"),
        ("https://bob:SECRET@h/x", "https://bob:[REDACTED]@h/x"),
        ("postgres://app:SECRET@db/x", "postgres://app:[REDACTED]@db/x"),
        ("password: SECRET SECRET\nuser: bob", "password: [REDACTED]\nuser: bob"),
        ('DB_PASSWORD="SECRET SECRET"\nA=1', 'DB_PASSWORD="[REDACTED]"\nA=1'),
        ("JSESSIONID=SECRET", "JSESSIONID=[REDACTED]"),
        ("connect.sid=s%3ASECRET.SECRET", "connect.sid=[REDACTED]"),
        ("user=bob token=SECRET, ip=::1", "user=bob token=[REDACTED], ip=::1"),
        ("<Password>SECRET</Password>", "<Password>[REDACTED]</Password>"),
        (
            '<input type="hidden" name="csrf_token" value="SECRET">',
            '<input type="hidden" name="csrf_token" value="[REDACTED]">',
        ),
        (
            "curl -H 'Cookie: a=SECRET; b=SECRET' https://h/",
            "curl -H 'Cookie: a=[REDACTED]; b=[REDACTED]' https://h/",
        ),
        (
            '{"body": "{\\"password\\": \\"SECRET\\"}"}',
            '{"body": "{\\"password\\": \\"[REDACTED]\\"}"}',
        ),
        (f"see {JWT} here", "see [REDACTED_JWT] here"),
        ("Bearer SECRET12345", "Bearer [REDACTED]"),
        (
            "Basic " + base64.b64encode(b"bob:SECRET").decode(),
            "Basic [REDACTED]",
        ),
        ("id AKIASECRETSECRET1234 x", "id [REDACTED] x"),
        ("ghp_SECRETabcdefghijklmnopqrstuvwxyz0123456789", "[REDACTED]"),
        ("sk-ant-api03-SECRETabcdefghij1234567890", "[REDACTED]"),
        ('{"note": "pin: 123456"}', '{"note": "pin: [REDACTED]"}'),
        ("https://h/x?token===SECRET&a=1", "https://h/x?token=[REDACTED]&a=1"),
        (
            'GET / cookie: a=SECRET; b="SECRET SECRET"; c=SECRET 200',
            "GET / cookie: a=[REDACTED]; b=[REDACTED]; c=[REDACTED] 200",
        ),
        ("a=1&h=Bearer+SECRET1234&b=2", "a=1&h=Bearer%20[REDACTED]&b=2"),
        ('b=c+d;e={token:"SECRET"}+f', 'b=c+d;e={token:"[REDACTED]"}+f'),
        (
            '{"log": "GET /\\r\\ncookie: a=SECRET; b=SECRET\\r\\n", "n": 1}',
            '{"log": "GET /\\r\\ncookie: a=[REDACTED]; b=[REDACTED]\\r\\n", "n": 1}',
        ),
    ],
)
def test_text(text: str, expected: str) -> None:
    assert RedactionEngine().redact_string(text) == expected


SECRETS = [
    "Bearer SECRET12345",
    "bearer SECRET1234567890abcdef",
    "Bearer SECRET1234567890abcde=",
    "Bearer SECRET1234567890abcd==",
    "Basic Ym9iOnBhSECRETaa",
    f"{JWT}SECRET",
    "AKIASECRETSECRET1234",
    "ghp_SECRETabcdefghijklmnopqrstuvwxyz0123456789",
    "sk-ant-api03-SECRETabcdefghij1234567890",
    "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
    "password=SECRET",
    "pin: SECRET",
    "cookie: a=SECRET; b=SECRET",
    "authorization: Basic SECRET",
    '{"token": "SECRET"}',
    "https://bob:SECRET@h/x",
    "https://h/x?key=SECRET&a=1",
]
PLACES: dict[str, Callable[[str], str]] = {
    "alone": str,
    "sentence": "it is {} now".format,
    "lines": "first\r\n{}\r\nlast".format,
    "header": "Host: h\r\nX-Note: {}\r\n\r\n".format,
    "parentheses": "({})".format,
    "element": "<b>{}</b>".format,
    "attribute": "<a data-note='{}'>".format,
    "script": "note = '{}';".format,
    "template": "f(`{}`)".format,
    "YAML": "note: {}\nlast: 1".format,
    "curl": "curl -H 'X-Note: {}' https://h/".format,
    "Python": lambda secret: repr({"note": secret}),
    "form": lambda secret: f"a=1&note={quote_plus(secret)}&b=2",
    "link": lambda secret: f"https://h/?note={quote(secret, safe='')}#top",
    "link in a link": lambda secret: f"https://h/?note={quote(quote(secret))}",
    "JSON": lambda secret: json.dumps({"note": secret}),
    "JSON list": lambda secret: json.dumps([["note", secret], 1]),
    "JSON key": lambda secret: json.dumps({secret: 1}),
    "JSON lines": lambda secret: json.dumps({"note": f"first\n{secret}\nlast"}),
    "JSON tab": lambda secret: json.dumps({"note": f"first\t{secret}\tlast"}),
    "JSON quote": lambda secret: json.dumps({"note": f'it is "{secret}" now'}),
    "JSON escapes": lambda secret: (
        json.dumps({"note": secret})
        .replace("/", "\\/")
        .replace("=", "\\u003d")
        .replace("&", "\\u0026")
    ),
    "JSON twice": lambda secret: json.dumps({"a": json.dumps({"note": secret})}),
}


@pytest.mark.parametrize("place", PLACES)
def test_every_secret_in_every_place(place: str) -> None:
    """What is around a secret, or the name of what it is in, makes no difference."""
    for secret in SECRETS:
        text = PLACES[place](secret)
        redacted = RedactionEngine().redact_string(text)
        assert "SECRET" not in redacted, text
        if place.startswith("JSON"):
            json.loads(redacted)


@pytest.mark.parametrize(
    "text",
    [
        '{"password": "SECRET',
        '{"secret": {"a": "SECRET", "b": ["SECRET"',
        '{"data": "{\\"token\\": \\"SECRET',
        '{"data": "{\\"token\\": \\"SECRET\\',
        '{"data": "{\\"token\\": \\"SECRET\\"',
        '{"link": "https:\\/\\/h\\/?token\\u003dSECRET\\u00',
        "https://h/?next=https%253A%252F%252Fh%252F%253Ftoken%253DSECRET%2",
        "Basic Ym9iOnBhSECRETa",
        "-----BEGIN RSA PRIVATE KEY-----\nSECRET\nabc",
    ],
)
def test_text_that_was_cut_off(text: str) -> None:
    assert "SECRET" not in RedactionEngine().redact_string(text)


def test_binary_data() -> None:
    engine = RedactionEngine()
    secret = b"\0\xff\x01password=SECRET123\0\xfe"
    assert engine.redact_bytes(secret) == b"\0\xff\x01password=[REDACTED]\0\xfe"
    latin = "Straße, password=SECRET".encode("latin-1")
    assert engine.redact_bytes(latin) == "Straße, password=[REDACTED]".encode("latin-1")
    form = (
        b'--b\r\nContent-Disposition: form-data; name="pin"\r\n\r\n%s\r\n'
        b'--b\r\nContent-Disposition: form-data; name="file"\r\n\r\n\0\xff\r\n--b--\r\n'
    )
    assert engine.redact_bytes(form % b"1234") == form % b"[REDACTED]"


def test_form_upload() -> None:
    form = (
        '--b\r\nContent-Disposition: form-data; name="user"\r\n\r\nbob\r\n'
        '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\n{}\r\n--b--\r\n'
    )
    result = RedactionEngine().redact_string(form.format("SECRET\nSECRET"))
    assert result == form.format("[REDACTED]")


@pytest.mark.parametrize(
    "value",
    [
        "Hello, this is normal text",
        "",
        {},
        '{"author": "bob", "max_tokens": 4096, "usage": {"prompt_tokens": 12}}',
        '{"token_type": "bearer", "expires_in": 3600}',
        '{"code": 404, "key": "color", "value": "red"}',
        '[{"name": "code", "value": "US"}, {"name": "token_type", "value": "x"}]',
        '{"session": {"user": "bob", "started": 5}}',
        '{"password": true, "secret": null, "token": ""}',
        '{"error": "invalid_token"}',
        '{"tokenExpiresAt": "2026-01-01", "authUrl": "https://h/login"}',
        '{"public_key": "abc", "sortKey": "x", "issueKey": "P-1"}',
        '{"plan": "Basic monthly"}',
        "https://h/x?page=2&sort_key=name&q=a%20b",
        "body { color: red; background: url(x.png) }",
        "function author(a){return a.name}",
        "if (token === null || a.session == undefined) return",
        "3TLaORMuxYygBHXGQQXQD5ddgQ43pw==",
        '{"completion_tokens_details": {"reasoning_tokens": 448}}',
        '{"tokens_per_second": 3.5}',
        '<input type="password" name="pw">',
        'Bearer oauth2_metadata="https://h/x", scope="a b"',
        '{"text": "Bearer oauth2_metadata=\\"https://h/x\\""}',
        '{"text": "one\\ntwo: \\u4e2d", "url": "https:\\/\\/h\\/x?a=1\\u0026b=2"}',
        "for(a=b+c,d=e%20+f;a<d;a++)g(a)",
        {
            "headers": {
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Headers": "Authorization, X-Api-Key",
                "Idempotency-Key": "k1",
                "Sec-WebSocket-Key": "abc==",
                "WWW-Authenticate": 'Bearer realm="api", error="invalid_token"',
                "x-ratelimit-limit-tokens": "150000",
                "x-ratelimit-reset-tokens": "1m30.5s",
            }
        },
        # What the tools themselves return
        {"key": "mcp_port", "value": 9011, "intercept_filter": "~u token"},
    ],
)
def test_ordinary_text_stays(value: Any) -> None:
    assert RedactionEngine().redact(value) == value


@pytest.mark.parametrize(
    "text",
    [
        '{"password": "a", "n": 1}',
        '{"pin": 1234, "x": [1, 2]}',
        '{"secret": {"a": 1, "b": [true, null, 2.5, "x"]}, "t": 1}',
        '{"tokens": [1, "a", {"k": "v"}]}',
        '{"body": "{\\"password\\": \\"x\\"}"}',
    ],
)
def test_json_stays_valid(text: str) -> None:
    redacted = RedactionEngine().redact_string(text)
    assert redacted != text
    json.loads(redacted)


def test_har_entries() -> None:
    entry = {
        "request": {
            "url": "http://h/?api_key=SECRET",
            "headers": [
                {"name": "Authorization", "value": "Bearer SECRET"},
                {"name": "Content-Type", "value": "application/json"},
            ],
            "queryString": [
                {"name": "api_key", "value": "SECRET"},
                {"name": "page", "value": "2"},
            ],
            "cookies": [{"name": "theme", "value": "SECRET", "path": "/"}],
            "postData": {"text": "password=SECRET"},
        },
        "response": {"content": {"text": '{"token": "SECRET"}'}},
    }
    assert RedactionEngine().redact(entry) == {
        "request": {
            "url": "http://h/?api_key=[REDACTED]",
            "headers": [
                {"name": "Authorization", "value": "Bearer [REDACTED]"},
                {"name": "Content-Type", "value": "application/json"},
            ],
            "queryString": [
                {"name": "api_key", "value": "[REDACTED]"},
                {"name": "page", "value": "2"},
            ],
            "cookies": [{"name": "theme", "value": "[REDACTED]", "path": "/"}],
            "postData": {"text": "password=[REDACTED]"},
        },
        "response": {"content": {"text": '{"token": "[REDACTED]"}'}},
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ticket ACME-42 is open", "ticket [REDACTED] is open"),
        # When the pattern is a name, the value is what matters.
        ({"headers": {"X-Custom": "SECRET"}}, {"headers": {"X-Custom": "[REDACTED]"}}),
        ("/items?internal_id=SECRET&a=1", "/items?[REDACTED]=[REDACTED]&a=1"),
        ("/items?internal_id=1234&a=1", "/items?[REDACTED]=[REDACTED]&a=1"),
        (
            '{"internal_id": {"a": "SECRET"}, "b": 1}',
            '{"[REDACTED]": {"a": "[REDACTED]"}, "b": 1}',
        ),
    ],
)
def test_custom_patterns(value: Any, expected: Any) -> None:
    engine = RedactionEngine(["internal_id", "x-custom", r"ACME-\d+"])
    assert engine.redact(value) == expected


@pytest.mark.parametrize(
    "text",
    [
        '"' * 200_000,
        '{"password":' * 20_000,
        "password=" * 25_000,
        "a:" * 100_000,
        "<a " * 70_000,
        "eyJ" * 70_000,
        "Bearer " * 30_000,
        "://" * 70_000,
        "\\" * 200_000,
        "[{" * 100_000,
        "-----BEGIN PRIVATE KEY-----" * 8_000,
        "name=" + "x" * 200_000,
        "&token=" + "=" * 200_000,
        "&a==" * 50_000,
        "tokens: " + "1" * 200_000 + "x",
        "note:" * 40_000,
        '"\\n" ' * 40_000,
        "cookie: " + "a=b; " * 40_000,
        "Bearer " + "a_-=" * 50_000,
        "a=" + "%25" * 70_000,
        '"key": "name",' * 15_000,
        '"name": "pin", "value": "' * 9_000,
    ],
)
def test_hostile_text_is_no_problem(text: str) -> None:
    """Servers can send what they want, and long redactions hold up the tools."""
    started = time.monotonic()
    RedactionEngine().redact_string(text)
    RedactionEngine().redact_bytes(b"\xff\0" + text.encode())
    # Takes about 0.1 seconds. Without care it would be minutes.
    assert time.monotonic() - started < 10


def test_switching_it_on_and_off() -> None:
    assert get_redaction_engine() is None
    init_redaction_engine(["ACME"])
    engine = get_redaction_engine()
    assert engine is not None
    assert engine.redact_string("ACME token=abc") == "[REDACTED] token=[REDACTED]"
    reset_redaction_engine()
    assert get_redaction_engine() is None
