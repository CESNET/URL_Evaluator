# Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""Client of an OpenAI-compatible chat completions API (e-INFRA CZ LLM service).

Used by bin/llm_classifier.py (beta) to ask a language model about URLs that
stay unclassified. ``chat(config, messages)`` sends one request and returns an
``LLMResponse``; every failure raises ``LLMError`` (``LLMRateLimitError`` when the
rate limit still applies after the retries).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

import requests

from common.config import Config

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 120  # seconds per request
DEFAULT_MAX_TOKENS = 2000
MAX_RETRIES = 3  # retries after HTTP 429
MAX_RETRY_WAIT = 30  # seconds, cap of Retry-After / back-off
HTTP_OK = 200
HTTP_TOO_MANY_REQUESTS = 429
RESPONSE_FORMATS = ("json_schema", "json_object", "none")


class LLMError(Exception):
    """The request failed or the answer is unusable. `response` holds the answer, if any."""

    def __init__(self, message: str, response: LLMResponse | None = None) -> None:
        """Keep the (unusable) answer in `response` for its token usage."""
        super().__init__(message)
        self.response = response


class LLMRateLimitError(LLMError):
    """HTTP 429 persisted after MAX_RETRIES retries; the caller should stop the batch."""


@dataclass
class LLMResponse:
    """Answer of the model and its usage."""

    text: str  # message content
    reasoning: str | None  # reasoning_content of reasoning models
    model: str | None  # exact model name returned by the API
    finish_reason: str | None
    tokens_in: int | None
    tokens_out: int | None
    reasoning_tokens: int | None
    latency_ms: int
    logprobs: list[Any] | None  # choices[0].logprobs.content when requested


def is_enabled(config: Config) -> bool:
    """True when llm_url and llm_key are set (the key is not the install placeholder)."""
    key = getattr(config, "llm_key", None)
    return bool(getattr(config, "llm_url", None)) and bool(key) and "CHANGE THIS" not in str(key)


def _response_format(config: Config, schema: dict[str, Any] | None) -> dict[str, Any] | None:
    fmt = getattr(config, "llm_response_format", "json_schema") or "none"
    if fmt not in RESPONSE_FORMATS:
        raise LLMError(f"Unknown llm_response_format {fmt!r}")
    if fmt == "json_schema" and schema is not None:
        return {
            "type": "json_schema",
            "json_schema": {"name": "answer", "strict": True, "schema": schema},
        }
    if fmt in ("json_schema", "json_object"):
        return {"type": "json_object"}  # json_schema without a schema falls back to JSON mode
    return None


def _build_request(
    config: Config,
    messages: list[dict[str, str]],
    schema: dict[str, Any] | None = None,
    logprobs: bool = False,
    reasoning_effort: str | None = None,
) -> dict[str, Any]:
    """Return the JSON body of the chat completions request.

    `reasoning_effort` (low / medium / high) overrides the one in llm_extra_body.
    """
    body: dict[str, Any] = {
        "model": config.llm_model,
        "messages": messages,
        "temperature": getattr(config, "llm_temperature", 0),
        "max_tokens": getattr(config, "llm_max_tokens", DEFAULT_MAX_TOKENS),
    }
    if (response_format := _response_format(config, schema)) is not None:
        body["response_format"] = response_format
    if logprobs:
        body.update(logprobs=True, top_logprobs=5)
    body.update(getattr(config, "llm_extra_body", None) or {})
    if reasoning_effort:
        body["reasoning_effort"] = reasoning_effort
    return body


def _retry_wait(response: requests.Response, attempt: int) -> int:
    """Seconds to wait before retry `attempt` (1-based): Retry-After or 2**attempt, capped."""
    try:
        wait = int(response.headers.get("Retry-After", ""))
    except ValueError:
        wait = 1 << attempt
    return max(1, min(wait, 1 << attempt, MAX_RETRY_WAIT))


def _parse_answer(data: Any, latency_ms: int) -> LLMResponse:  # noqa: ANN401 (JSON of the API)
    try:
        choice = data["choices"][0]
        message = choice["message"]
    except (KeyError, IndexError, TypeError):
        raise LLMError("Unexpected answer structure (no choices[0].message)") from None
    usage = data.get("usage") or {}
    return LLMResponse(
        text=(message.get("content") or "").strip(),
        reasoning=message.get("reasoning_content") or message.get("reasoning") or None,
        model=data.get("model"),
        finish_reason=choice.get("finish_reason"),
        tokens_in=usage.get("prompt_tokens"),
        tokens_out=usage.get("completion_tokens"),
        reasoning_tokens=(usage.get("completion_tokens_details") or {}).get("reasoning_tokens"),
        latency_ms=latency_ms,
        logprobs=(choice.get("logprobs") or {}).get("content"),
    )


def chat(
    config: Config,
    messages: list[dict[str, str]],
    schema: dict[str, Any] | None = None,
    logprobs: bool = False,
    reasoning_effort: str | None = None,
) -> LLMResponse:
    """Send `messages` (list of {"role", "content"}) to the configured model.

    `schema` is the JSON schema of the answer (used with llm_response_format: json_schema),
    `reasoning_effort` (low / medium / high) is sent when given, the server default otherwise.
    """
    if not is_enabled(config):
        raise LLMError("LLM is not configured (llm_url / llm_key)")
    url = config.llm_url.rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {config.llm_key}", "Content-Type": "application/json"}
    body = _build_request(
        config, messages, schema=schema, logprobs=logprobs, reasoning_effort=reasoning_effort
    )
    timeout = getattr(config, "llm_timeout", DEFAULT_TIMEOUT)

    for attempt in range(MAX_RETRIES + 1):
        started = time.monotonic()
        try:
            r = requests.post(url, headers=headers, json=body, timeout=timeout)
        except requests.exceptions.RequestException as e:
            raise LLMError(f"Request failed: {type(e).__name__}") from None
        latency_ms = int((time.monotonic() - started) * 1000)
        if r.status_code == HTTP_TOO_MANY_REQUESTS:
            if attempt == MAX_RETRIES:
                raise LLMRateLimitError(
                    f"Rate limit (HTTP 429) persisted after {MAX_RETRIES} retries"
                )
            wait = _retry_wait(r, attempt + 1)
            logger.info(f"LLM rate limit (HTTP 429), retry {attempt + 1}/{MAX_RETRIES} in {wait} s")
            time.sleep(wait)
            continue
        if r.status_code != HTTP_OK:
            # the body is not logged: it may identify the key
            raise LLMError(f"HTTP {r.status_code}")
        try:
            data = r.json()
        except ValueError:
            raise LLMError("Answer is not JSON") from None
        response = _parse_answer(data, latency_ms)
        logger.debug(
            f"LLM answer: model={response.model} finish={response.finish_reason} "
            f"tokens={response.tokens_in}/{response.tokens_out} latency={latency_ms} ms"
        )
        if not response.text:
            reason = "cut off by llm_max_tokens" if response.finish_reason == "length" else "empty"
            raise LLMError(f"No answer content ({reason})", response=response)
        return response
    raise AssertionError("unreachable")
