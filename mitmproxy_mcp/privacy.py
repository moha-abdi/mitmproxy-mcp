"""Hides secrets in captured traffic before a model sees them.

A value is hidden when the name it goes by says that it is a secret (a header,
query parameter, form field, cookie or JSON key), or when it has the form of one
whatever it is called, like a JWT. Only the value is replaced, so JSON stays valid
and the model can still tell which credentials a request carries.

Captured traffic can be hostile, so every regex here has to run in linear time. Long
texts are redacted in a thread, where `re` stops all others until it finds something.
Patterns that rarely match therefore use the `regex` package, which doesn't.
"""

import base64
import binascii
import json
import re
from functools import lru_cache
from re import Pattern
from typing import Any
from urllib.parse import quote, unquote_plus

import regex

REDACTED = "[REDACTED]"
REDACTED_JWT = "[REDACTED_JWT]"

# How often to look inside encoded text, such as JSON within a JSON string.
_MAX_DEPTH = 3

# --- Names -------------------------------------------------------------------
#
# A name is split into words, so "author" is not mistaken for "auth". Words are
# also matched by their ending ("accesstoken") and in pairs ("api" + "key").

# Everything stored under these is secret, including whole objects.
_SECRET_ENDINGS = tuple(
    word + plural
    for word in (
        *("password", "passwd", "passphrase", "passcode", "secret", "token"),
        *("credential", "apikey", "privatekey", "secretkey", "sessionid", "sessid"),
    )
    for plural in ("", "s")
)
_SECRET_OBJECTS = {"cookie", "cookies"}

# These hold a secret as text, but can also name an ordinary object ("session").
_SECRET_TEXT = {
    *("auth", "authorization", "proxyauth", "authkey", "authcode"),
    *("pass", "pwd", "pw", "pin", "otp", "totp", "verificationcode", "securitycode"),
    *("session", "sess", "sid", "setcookie", "csrf", "xsrf", "sessionkey"),
    *("jwt", "sig", "signature", "hmac", "assertion", "samlresponse", "codeverifier"),
    *("accesskey", "signingkey", "encryptionkey", "sharedkey", "masterkey", "appkey"),
    *("subscriptionkey", "functionskey", "accountkey", "servicekey", "licensekey"),
    *("consumerkey", "clientkey"),
}

# A name that ends in one of these is about a secret: token_type, session_count.
_DESCRIBES_A_SECRET = {
    *("type", "types", "name", "names", "count", "limit", "size", "length", "max"),
    *("min", "remaining", "used", "usage", "url", "uri", "urls", "endpoint", "path"),
    *("domain", "host", "method", "methods", "mode", "kind", "status", "state"),
    *("required", "enabled", "disabled", "supported", "valid", "verified", "expired"),
    *("expires", "expiry", "expiration", "exp", "ttl", "age", "lifetime", "timeout"),
    *("duration", "time", "timestamp", "date", "at", "in", "start", "started", "end"),
    *("ended", "created", "updated", "version", "algorithm", "alg", "format", "policy"),
    *("consent", "hint", "strength", "issuer", "audience", "user", "username", "email"),
    *("error", "errors", "description", "message", "label", "param", "field", "header"),
    *("details", "second", "minute", "hour", "day"),
}

# In a header or query string "key" and "code" on their own are credentials
# (Google API keys, OAuth codes). In JSON they are ordinary names.
_SECRET_PARAMETERS = {"key", "code"}
_ORDINARY_KEYS = {
    *("idempotency", "socket", "surrogate", "cache", "public", "sort", "partition"),
    *("primary", "foreign", "object"),
}

_NOT_SECRET, _TEXT_IS_SECRET, _ALL_IS_SECRET = range(3)


@lru_cache(maxsize=8192)
def _secrecy(name: str, is_parameter: bool) -> int:
    spaced = re.sub(r"([a-z\d])([A-Z])", r"\1 \2", name[:200])
    spaced = re.sub(r"([A-Z])([A-Z][a-z])", r"\1 \2", spaced)
    words = re.findall(r"[a-z]+", spaced.lower())
    if not words or words[-1] in _DESCRIBES_A_SECRET:
        return _NOT_SECRET

    candidates = {*words, *(a + b for a, b in zip(words, words[1:]))}
    if any(w.endswith(_SECRET_ENDINGS) or w in _SECRET_OBJECTS for w in candidates):
        return _ALL_IS_SECRET
    if candidates & _SECRET_TEXT:
        return _TEXT_IS_SECRET
    if is_parameter:
        if len(words) == 1 and words[0] in _SECRET_PARAMETERS:
            return _TEXT_IS_SECRET
        if words[-1] == "key" and words[-2] not in _ORDINARY_KEYS:
            return _TEXT_IS_SECRET
    return _NOT_SECRET


# --- Values ------------------------------------------------------------------

_JWT = r"eyJ[\w-]{8,}(?:\.[\w-]*){2,4}"

# Secrets that can be recognized without knowing their name.
_KNOWN_SECRET = regex.compile(
    rf"""
    \b (?:
        (?P<jwt> {_JWT} )
      | [Bb](?:earer|EARER)\s+
        (?! [a-z][a-z\d_-]*+ = \\*+["'] [^\s,;\\}}\])] )        # not realm="api"
        (?P<bearer> (?=[\w.~+/-]*\d|[\w.~+/-]{{20}}) [\w.~+/-]{{6,}}+ =*+ )
      | [Bb](?:asic|ASIC)\s+ (?P<basic> [A-Za-z0-9+/]{{4,}}+ ={{0,2}} )
      | A(?:KIA|SIA)[A-Z0-9]{{16}}\b                    # AWS
      | gh[pousr]_[A-Za-z0-9]{{36,}}+                   # GitHub
      | github_pat_\w{{40,}}+
      | glpat-[\w-]{{20,}}+                             # GitLab
      | xox[a-z]-[\w-]{{10,}}+                          # Slack
      | [sr]k_(?:live|test)_\w{{10,}}+                  # Stripe
      | sk-(?=[\w-]{{0,80}}\d)[\w-]{{20,}}+             # OpenAI, Anthropic
      | AIza[\w-]{{35}}                                 # Google
      | npm_[A-Za-z0-9]{{36}}                           # npm
    )
    | -----BEGIN\ [A-Z ]{{0,30}}PRIVATE\ KEY-----(?s:(?!-----END).)*+
    """,
    regex.VERBOSE,
)
_SCHEME = (
    r"(?i:Basic|Bearer|Digest|Negotiate|NTLM|Token|ApiKey|OAuth|Hawk|AWS4-HMAC-SHA256)"
    r"[ \t]+(?=\S)"
)
_ALREADY_HIDDEN = re.compile(r"(?:[\w-]+\s+)?\[REDACTED(?:_JWT)?\]")
_NO_SECRET = {"", "true", "false", "null", "none", "undefined", "0", "1"}
# max_tokens: 4096, x-ratelimit-reset-tokens: 1m30.5s
_AMOUNT = re.compile(r"(?:\d[\d.]*+(?:ms|[dhms])?+)++")

_STRING = r'"[^"\\]*+(?:\\.[^"\\]*+)*+"?+'
_QUOTED = rf"(?:{_STRING}|{_STRING.replace(chr(34), chr(39))})"
_NUMBER = r"-?\d[\d.eE+-]*+"
_BARE_WORD = rf"""(?:{_SCHEME})?[^\s&,;"'<>(){{}}\[\]]++"""
_SEPARATOR = r"[ \t]{0,8}(?:=>|:=|[:=])\s{0,8}"

_JSON_STRING = re.compile(_STRING, re.DOTALL)
_ESCAPE = re.compile(r"\\(?:[^u]|u00[0-7])")  # But not \u4e2d, an ordinary letter.
_HALF_ESCAPE = re.compile(r"\\u[\dA-Fa-f]{0,3}\Z")
_KEY_OR_LEAF = re.compile(rf"(?P<key>{_QUOTED}\s*+:)|{_QUOTED}|{_NUMBER}", re.DOTALL)
_BRACKET = re.compile(rf"{_QUOTED}|[\[\]{{}}]", re.DOTALL)

# "name": value, in JSON and JavaScript
_QUOTED_NAME = re.compile(r"""["'](?P<name>[^"'\\\r\n]{1,100}+)["']\s{0,8}:\s{0,8}""")
_QUOTED_VALUE = re.compile(rf"{_QUOTED}|{_NUMBER}|[\[{{]", re.DOTALL)
# "name": "DB_PASSWORD", "value": "abc", as lists of settings are written
_NAMED_VALUE = regex.compile(
    rf"""["'](?:name|key)["']\s{{0,8}}:\s{{0,8}}["'](?P<name>[^"'\\\r\n]{{1,100}}+)["']"""
    rf"""\s{{0,8}},\s{{0,40}}["']value["']\s{{0,8}}:\s{{0,8}}(?P<value>{_QUOTED}|{_NUMBER})""",
    regex.DOTALL | regex.IGNORECASE,
)
# ?name=value&name=value, in URLs and form bodies. But not the end of base64 data.
_PARAMETER = regex.compile(
    r"""(?:(?<=[?&#;])|(?<=\\u0026)|\A)(?P<name>[^=&#?;\s"'<>\\/]{1,100}+)="""
    r"""(?P<value>(?!=++(?:[&#\s"'<>\\]|\Z))[^&#\s"'<>\\]++)"""
)
_ENCODED = re.compile(r"(?=[^%+]*+[%+])(?:[\w.~*!()/+-]|%[\dA-Fa-f]{2})++(?:%.?)?")
# name=value and name: value, anywhere else. But not name == value.
_BARE_NAME = re.compile(
    rf"""(?<![\w.-])(?P<name>[\w.-]{{2,100}}+)["']?{_SEPARATOR}(?!=)"""
)
_BARE_VALUE = re.compile(rf"{_QUOTED}|{_BARE_WORD}|(?<!>)(?<!>\s)[\[{{]", re.DOTALL)
_COOKIE = r"""[^\s;="'<>]++=(?:"[^"\r\n]*+"|[^\s;"'<>]*+)"""
_COOKIES = re.compile(rf"{_COOKIE}(?:;[ ]{_COOKIE})*+")
# Name: value up to the end of the line, in raw headers and YAML
_LINE = regex.compile(
    r"^[ \t]*+(?P<name>[\w-]{1,100}+):[ \t]++(?P<value>(?![\[{]\s*$)[^\r\n]++)",
    regex.MULTILINE,
)
# "Name: value", a header in a curl command
_QUOTED_LINE = regex.compile(
    r"""(?P<quote>["'])(?P<name>[\w-]{1,100}+):[ \t]++"""
    r"""(?P<value>(?:(?!(?P=quote))[^\r\n])++)"""
)
_URL_PASSWORD = re.compile(
    r"""(?<=://)[^\s/:@"'<>]{0,200}+:(?P<value>[^\s/@"'<>]{1,200}+)(?=@)"""
)
# <name>value</name>
_ELEMENT = re.compile(
    r"<(?P<name>[\w:.-]{1,100}+)(?:\s[^<>]*+)?>(?:<!\[CDATA\[)?"
    r"(?P<value>(?:(?!\]\]>)[^<])++)"
)
_HTML_FIELD = re.compile(r"<(?:input|meta)\b[^<>]*+>", re.IGNORECASE)
_HTML_NAME = re.compile(
    r"""\b(?:name|id|type)\s*=\s*["']?(?P<name>[^"'\s>]+)""", re.IGNORECASE
)
_HTML_VALUE = re.compile(
    r"""\b(?:value|content)\s*=\s*(?P<value>"[^"]*"|'[^']*'|[^\s>]+)""", re.IGNORECASE
)
_FORM_FIELD = re.compile(r'\bname="(?P<name>[^"\r\n]{1,100})"')
_CONTROL_BYTE = re.compile(rb"[\0-\x08\x0e-\x1f]")
_READABLE = re.compile(rb"[\t\n\r -~]{12,}")
_AFTER_NAME = re.compile(rf"""[\w.-]{{0,100}}+["']?{_SEPARATOR}""")
_VALUE = re.compile(rf"{_QUOTED}|{_BARE_WORD}", re.DOTALL)


def _hide_known_secret(match: "re.Match[str]") -> str:
    kind = match.lastgroup or ""
    if kind == "jwt":
        return REDACTED_JWT
    if kind == "bearer":
        return f"Bearer {REDACTED}"
    if kind == "basic":
        # The last characters can be missing. Four of them are three bytes.
        whole = len(match["basic"]) // 4 * 4
        try:
            if b":" not in base64.b64decode(match["basic"][:whole], validate=True):
                return match[0]  # "Basic monthly"
        except binascii.Error:
            return match[0]
        return f"Basic {REDACTED}"
    return REDACTED


def _hide_cookies(name: str, value: str) -> str:
    """Keep the names of cookies, and the attributes that Set-Cookie gives them."""
    parts = value.split(";")
    secrets = 1 if name == "set-cookie" else len(parts)
    for i, part in enumerate(parts[:secrets]):
        cookie, equals, _ = part.partition("=")
        parts[i] = f"{cookie}={REDACTED}" if equals else REDACTED
    return ";".join(parts)


def _hide(name: str, value: Any) -> Any:
    """What to show instead of a value that is stored under the name of a secret."""
    if value is None or isinstance(value, bool):
        return value
    text = str(value).strip()
    if text.lower() in _NO_SECRET or _ALREADY_HIDDEN.fullmatch(text):
        return value
    if name.lower().endswith("s") and _AMOUNT.fullmatch(text):
        return value
    if name.lower() in ("cookie", "set-cookie"):
        return _hide_cookies(name.lower(), text)
    scheme = re.match(_SCHEME, text)
    prefix = scheme[0] if scheme else ""
    is_jwt = re.fullmatch(_JWT, text[len(prefix) :])
    return prefix + (REDACTED_JWT if is_jwt else REDACTED)


def _hide_literal(name: str, literal: str, after: str = ":") -> str:
    """Like _hide(), for a value as it is written in text: "abc", 'abc', abc or 5.

    `after` is the character in front of it, if this could be JSON.
    """
    mark = literal[0] if literal[0] in "\"'" else ""
    # A backslash at the end belongs to the quote after it: \"password=abc\"
    value = literal.strip(mark) if mark else literal.rstrip("\\")
    hidden = _hide(name, value)
    if hidden == value:
        return literal
    if not mark and after not in ("", "=") and re.fullmatch(_NUMBER, literal):
        mark = '"'  # A bare word would make JSON invalid.
    return f"{mark}{hidden}{mark or literal[len(value) :]}"


def _hide_object(text: str, start: int) -> tuple[int, str]:
    """Hide all values of the JSON object or array at `start`. Returns its end."""
    depth, end = 0, len(text)
    for token in _BRACKET.finditer(text, start):
        if token[0] in ("[", "{"):
            depth += 1
        elif token[0] in ("]", "}"):
            depth -= 1
            if depth == 0:
                end = token.end()
                break
    hidden = _KEY_OR_LEAF.sub(
        lambda m: m[0] if m["key"] else _hide_literal("", m[0]), text[start:end]
    )
    return end, hidden


def _is_form(text: str) -> bool:
    return text.startswith("--") and "form-data" in text


class RedactionEngine:
    """Replaces secrets with "[REDACTED]".

    `custom_patterns` are regular expressions for what else to hide. When one
    matches a name, such as a header or a JSON key, its value is hidden as well.
    """

    def __init__(self, custom_patterns: list[str] | None = None) -> None:
        self._custom: list[Pattern[str]] = [
            re.compile(pattern, re.IGNORECASE) for pattern in custom_patterns or []
        ]

    def redact(self, value: Any) -> Any:
        """Redact a tool result: any mix of dicts, lists, strings and numbers."""
        return self._redact_item("", value)

    def redact_string(self, text: str) -> str:
        """Redact text, such as a body or a URL."""
        return self._redact_text(text, 0)

    def redact_bytes(self, data: bytes) -> bytes:
        """Redact text of any charset, or the readable parts of binary data.

        Random bytes look like "pw=" every now and then, and one wrong byte breaks an
        image or an archive.
        """
        try:
            return self.redact_string(data.decode()).encode()
        except UnicodeDecodeError:
            pass
        # Latin-1 maps every byte to one character and back.
        text = data.decode("latin-1")
        if not _CONTROL_BYTE.search(data, 0, 100_000):
            return self.redact_string(text).encode("latin-1", "replace")
        if _is_form(text):
            data = self._hide_form_fields(text).encode("latin-1")
        return _READABLE.sub(
            lambda m: self.redact_string(m[0].decode("ascii")).encode(), data
        )

    def _secrecy(self, name: str, is_parameter: bool = False) -> int:
        if any(pattern.search(name) for pattern in self._custom):
            return _ALL_IS_SECRET
        return _secrecy(name, is_parameter)

    def _redact_item(
        self, name: str, value: Any, hide: bool = False, in_headers: bool = False
    ) -> Any:
        if isinstance(value, list):
            return [self._redact_item(name, item, hide, in_headers) for item in value]

        secrecy = self._secrecy(name, in_headers) if name else _NOT_SECRET
        if isinstance(value, dict):
            hide = hide or secrecy == _ALL_IS_SECRET
            if "name" in value and "value" in value:
                # A header, cookie or parameter in a HAR file.
                key = str(value["name"])
                secret = hide or self._secrecy(key, True) != _NOT_SECRET
                return {
                    k: _hide(key, v) if secret and k == "value" else self.redact(v)
                    for k, v in value.items()
                }
            return {
                k: self._redact_item(k, v, hide, name == "headers")
                for k, v in value.items()
            }

        if hide or secrecy != _NOT_SECRET:
            return _hide(name, value)
        return self.redact_string(value) if isinstance(value, str) else value

    def _redact_text(self, text: str, depth: int) -> str:
        if _is_form(text):
            text = self._hide_form_fields(text)
        text = _KNOWN_SECRET.sub(_hide_known_secret, text)

        if "\\" in text and depth < _MAX_DEPTH:
            text = _JSON_STRING.sub(lambda m: self._inside_string(m, depth), text)
        if ":" in text or "=" in text:
            text = self._hide_pairs(_QUOTED_NAME, _QUOTED_VALUE, text)
            text = _NAMED_VALUE.sub(lambda m: self._pair(m, ":"), text)
            text = _PARAMETER.sub(lambda m: self._parameter(m, depth), text)
            text = self._hide_pairs(_BARE_NAME, _BARE_VALUE, text)
            text = _LINE.sub(self._pair, text)
            text = _QUOTED_LINE.sub(self._pair, text)

        if "://" in text:
            text = _URL_PASSWORD.sub(
                lambda m: m[0][: m.start("value") - m.start()] + REDACTED, text
            )
        if "<" in text:
            text = _ELEMENT.sub(self._pair, text)
            text = _HTML_FIELD.sub(self._html_field, text)

        for pattern in self._custom:
            text = self._hide_custom(pattern, text)
        return text

    def _inside_string(self, match: "re.Match[str]", depth: int) -> str:
        """Lines or JSON within a JSON string: "{\\"password\\": \\"hunter2\\"}"."""
        literal = match[0]
        if not _ESCAPE.search(literal):
            return literal
        attempts = [literal]
        if match.end() >= len(match.string) - 1:
            # Its end can be missing, if a body didn't arrive completely.
            attempts += [literal + '"', _HALF_ESCAPE.sub('"', literal)]
        for whole in attempts:
            try:
                content = json.loads(whole, strict=False)
            except ValueError:
                continue
            redacted = self._redact_text(content, depth + 1)
            if redacted == content:
                break
            hidden = json.dumps(redacted, ensure_ascii=False)
            return hidden if whole == literal else hidden[:-1]
        return literal

    def _hide_pairs(self, names: Pattern[str], values: Pattern[str], text: str) -> str:
        parts, done = [], 0
        for match in names.finditer(text):
            name, start = match["name"], match.end()
            secrecy = _secrecy(name, False)
            if secrecy == _NOT_SECRET or match.start() < done:
                continue  # There can still be a secret in its value: "log": "pin=1".
            if _ALREADY_HIDDEN.match(text, start):
                continue
            value = values.match(text, start)
            if value and values is _BARE_VALUE and name.lower().endswith("cookie"):
                value = _COOKIES.match(text, start) or value
            if value is None:
                continue
            end = value.end()
            if value[0] not in ("[", "{"):
                after = ":" if values is _QUOTED_VALUE else ""
                hidden = _hide_literal(name, value[0], after)
            elif secrecy == _ALL_IS_SECRET:
                end, hidden = _hide_object(text, start)
            else:
                continue
            parts += [text[done:start], hidden]
            done = end
        return "".join(parts) + text[done:]

    def _parameter(self, match: "re.Match[str]", depth: int) -> str:
        name, value = unquote_plus(match["name"]), match["value"]
        if _secrecy(name, True) != _NOT_SECRET:
            value = _hide_literal(name, value, "=")
        else:
            value = self._encoded(value, depth)
        return f"{match['name']}={value}"

    def _encoded(self, value: str, depth: int) -> str:
        """Another URL, or JSON: ?next=%2Flogin%3Ftoken%3D..."""
        if depth == _MAX_DEPTH or not ("%" in value or _ENCODED.fullmatch(value)):
            return value
        depth += 1
        decoded = unquote_plus(value)
        twice = depth < _MAX_DEPTH and _ENCODED.fullmatch(decoded)
        redact = self._encoded if twice else self._redact_text
        redacted = redact(decoded, depth)
        return value if redacted == decoded else quote(redacted, safe="[]")

    def _pair(self, match: "re.Match[str]", after: str = "") -> str:
        if _secrecy(match["name"], False) == _NOT_SECRET:
            return match[0]
        before = match[0][: match.start("value") - match.start()]
        return before + _hide_literal(match["name"], match["value"], after)

    def _html_field(self, match: "re.Match[str]") -> str:
        tag = match[0]
        names = [m["name"] for m in _HTML_NAME.finditer(tag)]
        if all(_secrecy(name, True) == _NOT_SECRET for name in names):
            return tag
        return _HTML_VALUE.sub(
            lambda m: (
                m[0][: m.start("value") - m.start()] + _hide_literal("", m["value"])
            ),
            tag,
        )

    def _hide_form_fields(self, text: str) -> str:
        """multipart/form-data: every field has headers, a blank line and a value."""
        boundary = "\r\n" + text.partition("\r\n")[0]
        fields = text.split(boundary)
        for i, part in enumerate(fields):
            headers, blank_line, value = part.partition("\r\n\r\n")
            field = _FORM_FIELD.search(headers)
            if value and field and _secrecy(field["name"], True) != _NOT_SECRET:
                fields[i] = headers + blank_line + REDACTED
        return boundary.join(fields)

    def _hide_custom(self, pattern: Pattern[str], text: str) -> str:
        parts, done = [], 0
        for match in pattern.finditer(text):
            if match.start() < done or not match[0]:
                continue
            parts += [text[done : match.start()], REDACTED]
            done = match.end()

            separator = _AFTER_NAME.match(text, done)
            if separator is None or separator.end() == len(text):
                continue
            start = separator.end()
            if text[start] in "[{":
                end, hidden = _hide_object(text, start)
            elif value := _VALUE.match(text, start):
                end = value.end()
                hidden = _hide_literal("", value[0], separator[0][-1])
            else:
                continue
            parts += [text[done:start], hidden]
            done = end
        return "".join(parts) + text[done:]


# Global instance (will be initialized by addon)
_redaction_engine: RedactionEngine | None = None


def init_redaction_engine(custom_patterns: list[str] | None = None) -> None:
    """Turn redaction on for all tools."""
    global _redaction_engine
    _redaction_engine = RedactionEngine(custom_patterns)


def get_redaction_engine() -> RedactionEngine | None:
    """The engine to use, or None if redaction is off."""
    return _redaction_engine


def reset_redaction_engine() -> None:
    """Turn redaction off."""
    global _redaction_engine
    _redaction_engine = None
