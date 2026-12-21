# Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""Safe handling of untrusted data sent to a language model and of its answers.

Everything about a URL that is put into an LLM prompt comes from attackers
(the URL itself, honeypot sessions, downloaded content), and the answer of
the model is shown to analysts. This module is the single place where such
text is made safe:

* ``escape_url`` - a URL as a value in the prompt: invisible characters
  removed, IDNA host, percent-encoded outside a strict ASCII whitelist,
  defanged (also '@') and truncated,
* ``defang`` - free text (sessions, content excerpts, answers): URLs, IP
  addresses and shell execution patterns are made neither clickable nor
  runnable, control characters and ANSI escapes are removed,
* ``clean_text`` / ``text_excerpt`` - invisible characters removed, binary
  content detected, length limited,
* ``new_tag`` / ``wrap`` - data blocks with a random boundary that the data
  cannot close (prompt injection),
* ``strip_reasoning`` - <think> blocks of reasoning models removed from an answer,
* ``sanitize_output`` - the answer of the model cleaned and defanged again
  (the model may restore an indicator),
* ``preview`` - one-line excerpt for log messages.

Based on ``common/session_summary.py`` (defanging, data tag, truncation,
answer cleaning, log preview), which takes precedence where the two sources
differ, and on ``scripts/escape_url_for_llm.py`` (URL encoding). Neither of
them is imported or changed.
"""

from __future__ import annotations

import re
import secrets
import unicodedata
from urllib.parse import quote, urlsplit, urlunsplit

DEFAULT_MAX_URL_LEN = 2048
DEFAULT_MAX_OUTPUT_CHARS = 6000
DEFAULT_PREVIEW_CHARS = 300
TRUNCATED = " [... truncated]"
TAG_REMOVED = "[tag removed]"
# Share of unreadable characters above which decoded content is treated as binary.
MAX_UNREADABLE_SHARE = 0.1

# ---------------------------------------------------------------------------
# Defanging (from common/session_summary.py)
# ---------------------------------------------------------------------------

# also already defanged schemes (hxxp://evil.test from the model) so that their host is
# defanged too
_URL_RE = re.compile(
    r"\b(?P<scheme>https?|hxxps?|ftps?|fxps?|tftp|txftp|sftp|sfxp)://(?P<host>[^\s/:?#'\"<>|;`]+)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<![\d.\[])((?:\d{1,3}\.){3})(\d{1,3})(?![\d\]])")
_IPV6_RE = re.compile(
    r"(?<![\w:])(?=[0-9a-f:]*::|(?:[0-9a-f]{1,4}:){7})((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![\w:])",
    re.IGNORECASE,
)
_SCHEME_MAP = {
    "http": "hxxp",
    "https": "hxxps",
    "ftp": "fxp",
    "ftps": "fxps",
    "tftp": "txftp",
    "sftp": "sfxp",
}
_HOST_DOT_RE = re.compile(r"(?<!\[)\.(?!\])")
# ANSI escape sequences and control characters (except tab and newline)
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Shell execution patterns: piping into an interpreter, command substitution,
# backticks, process substitution and eval / exec.
_PIPE_SHELL_RE = re.compile(
    r"\|(\s*)(?=(?:sudo\s+)?(?:ba|da|z|k|c|tc)?sh\b|python\d?\b|perl\b|php\b|ruby\b|node\b)"
)
_SHELL_PATTERNS = (
    (re.compile(r"\$\("), "$[(]"),
    (re.compile(r"`"), "[`]"),
    (re.compile(r"<\("), "<[(]"),
    (re.compile(r"\beval\b"), "ev[a]l"),
    (re.compile(r"\bexec\b"), "ex[e]c"),
)


def _defang_host(host: str) -> str:
    # IP addresses inside the host are handled by the IP rules
    if _IPV4_RE.fullmatch(host):
        return host
    # only the dots that are not defanged yet ("evil[.]test" stays as it is)
    return _HOST_DOT_RE.sub("[.]", host)


def _defang_url(match: re.Match[str]) -> str:
    scheme = match.group("scheme")
    new_scheme = _SCHEME_MAP.get(scheme.lower(), scheme)
    if scheme.isupper():
        new_scheme = new_scheme.upper()
    return f"{new_scheme}://{_defang_host(match.group('host'))}"


def _defang_ipv6(match: re.Match[str]) -> str:
    value = match.group(1)
    return value.replace(":", "[:]") if len(value) > 2 else value  # noqa: PLR2004 ("::" alone)


def defang(text: object) -> str:
    """Return `text` with URLs, IP addresses and shell execution patterns defanged.

    ``http://evil.test/x`` -> ``hxxp://evil[.]test/x``, ``192.168.1.1`` ->
    ``192.168.1[.]1``, ``curl ... | sh`` -> ``curl ... [|] sh``, ``$(...)`` ->
    ``$[(]...)``. Control characters and ANSI escapes are removed. Applying it
    twice does not change the result again.
    """
    if not text:
        return ""
    result = _ANSI_RE.sub("", str(text))
    result = _CTRL_RE.sub("", result.replace("\r\n", "\n").replace("\r", "\n"))
    result = _URL_RE.sub(_defang_url, result)
    result = _IPV4_RE.sub(lambda m: f"{m.group(1)[:-1]}[.]{m.group(2)}", result)
    result = _IPV6_RE.sub(_defang_ipv6, result)
    result = _PIPE_SHELL_RE.sub(r"[|]\1", result)
    for pattern, replacement in _SHELL_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


# ---------------------------------------------------------------------------
# Plain text and content
# ---------------------------------------------------------------------------


def _is_invisible(ch: str) -> bool:
    """Control, format (zero-width, bidi overrides, BOM) and line/paragraph separators."""
    return unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp")


def truncate(text: str, max_chars: int | None) -> str:
    """Cut `text` to `max_chars` characters with a visible marker."""
    if max_chars is not None and len(text) > max_chars:
        return text[:max_chars].rstrip() + TRUNCATED
    return text


def clean_text(text: object, max_chars: int | None = None) -> str:
    """Remove ANSI escapes and invisible characters (newline and tab stay), then truncate."""
    if not text:
        return ""
    result = _ANSI_RE.sub("", str(text)).replace("\r\n", "\n").replace("\r", "\n")
    result = "".join(ch for ch in result if ch in "\n\t" or not _is_invisible(ch))
    return truncate(result.strip(), max_chars)


def text_excerpt(data: bytes | None, max_chars: int) -> str | None:
    """Return a cleaned, defanged excerpt of downloaded content, or None for binary content."""
    if not data:
        return None
    if b"\x00" in data:
        return None
    text = data.decode("utf-8", errors="replace")
    unreadable = sum(
        1 for ch in text if ch == "\ufffd" or (_is_invisible(ch) and ch not in "\n\t\r")
    )
    if unreadable > MAX_UNREADABLE_SHARE * len(text):
        return None
    # truncate before defanging so that the marker is not split by it
    return defang(clean_text(text, max_chars))


# ---------------------------------------------------------------------------
# URL as a value (encoding from scripts/escape_url_for_llm.py)
# ---------------------------------------------------------------------------

# RFC 3986 reserved characters that may stay unencoded (alphanumerics and
# "-._~" are always kept by quote()). '%' is handled separately.
_SAFE_URL_CHARS = ":/?#[]@!$&'()*+,;="
_STRAY_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_AT_RE = re.compile(r"(?<!\[)@(?!\])")  # not the already defanged "[@]"


def _encode_host(netloc: str) -> str:
    """Convert the hostname to punycode, keep userinfo / port, percent-encode the rest."""
    userinfo, sep, hostport = netloc.rpartition("@")
    host, port = hostport, ""
    if not hostport.startswith("["):  # skip IPv6 literals
        h, colon, p = hostport.rpartition(":")
        if colon and p.isdigit():
            host, port = h, ":" + p
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        host = quote(host, safe="[]:")
    userinfo = quote(userinfo, safe="%:") if sep else ""
    return f"{userinfo}{sep}{host}{port}"


def escape_url(url: object, max_len: int = DEFAULT_MAX_URL_LEN) -> str:
    """Return `url` safe to embed in a prompt: encoded to plain ASCII, defanged, truncated.

    Whitespace, newlines, quotes, '<', '>', backticks, braces and non-ASCII
    characters (homoglyphs) are percent-encoded, so the URL cannot break the
    prompt structure; words inside it stay readable, the prompt must still
    say that it is data.
    """
    text = "".join(ch for ch in str(url or "") if not _is_invisible(ch)).strip()
    try:
        parts = urlsplit(text)
        netloc = _encode_host(parts.netloc) if parts.netloc else ""
        text = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        pass  # malformed URL (e.g. bad IPv6) -> plain encoding below
    text = _STRAY_PERCENT.sub("%25", text)
    text = quote(text, safe=_SAFE_URL_CHARS + "%")
    # '@' defanged too: "google.com@evil.test" is a host after userinfo, not google.com
    text = _AT_RE.sub("[@]", defang(text))
    return truncate(text, max_len)


# ---------------------------------------------------------------------------
# Data blocks of the prompt
# ---------------------------------------------------------------------------


def new_tag(prefix: str = "untrusted_data") -> str:
    """Element name with a random boundary, e.g. ``untrusted_data_3f2a...``."""
    return f"{prefix}_{secrets.token_hex(8)}"


def wrap(text: str, tag: str) -> str:
    """Enclose `text` in ``<tag>`` ... ``</tag>``; the tag inside the data is removed."""
    return f"<{tag}>\n{text.replace(tag, TAG_REMOVED)}\n</{tag}>"


# ---------------------------------------------------------------------------
# Answer of the model (from session_summary.parse_response)
# ---------------------------------------------------------------------------

_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_FENCE_RE = re.compile(r"^```[\w-]*\s*$", re.MULTILINE)
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+", re.MULTILINE)
_BOLD_RE = re.compile(r"(\*\*|__)(.+?)\1")
_BULLET_RE = re.compile(r"^\s*[*•]\s+", re.MULTILINE)


def strip_reasoning(text: object) -> str:
    """Remove <think>...</think> blocks of reasoning models, also an unclosed one at the end."""
    result = _THINK_RE.sub("", str(text or ""))
    # a reasoning model cut off by max_tokens may leave an unclosed thinking block
    if "<think>" in result.lower():
        result = result[: result.lower().index("<think>")]
    return result


def sanitize_output(text: object, max_chars: int = DEFAULT_MAX_OUTPUT_CHARS) -> str:
    """Plain, defanged text from an answer of the model (for storing and the web UI)."""
    result = _FENCE_RE.sub("", strip_reasoning(text))
    result = _HEADING_RE.sub("", result)
    result = _BOLD_RE.sub(r"\2", result)
    result = _BULLET_RE.sub("- ", result)
    result = re.sub(r"\n{3,}", "\n\n", clean_text(result))
    # the model may restore an indicator despite the instructions
    return defang(truncate(result, max_chars))


def preview(text: object, limit: int = DEFAULT_PREVIEW_CHARS) -> str:
    """One-line excerpt of `text` for the log (newlines escaped)."""
    result = str(text or "").replace("\\", "\\\\").replace("\n", "\\n")
    return result if len(result) <= limit else f"{result[:limit]}... [{len(result)} chars]"
