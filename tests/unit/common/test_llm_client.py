import json
import logging

import pytest
import requests

from common.llm import llm_client

URL = "https://llm.test/v1/chat/completions"
MESSAGES = [{"role": "user", "content": "classify hxxp://203[.]0[.]113[.]7/bins/mips"}]
SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}, "required": ["verdict"]}
# The real API puts a hash of the key into the 429 body: it must never reach logs / exceptions.
KEY_HASH = "9ed32365fd49bbb6"


def answer(
    content='{"verdict": "malicious"}', finish_reason="stop", reasoning="thinking...", logprobs=None
):
    choice = {
        "index": 0,
        "finish_reason": finish_reason,
        "message": {"role": "assistant", "content": content, "reasoning_content": reasoning},
    }
    if logprobs is not None:
        choice["logprobs"] = {"content": logprobs}
    return {
        "model": "gpt-oss-120b",
        "choices": [choice],
        "usage": {
            "prompt_tokens": 143,
            "completion_tokens": 198,
            "completion_tokens_details": {"reasoning_tokens": 111},
        },
    }


def rate_limited(http_mock, retry_after="18000"):
    http_mock.add(
        "POST",
        URL,
        status=429,
        headers={"Retry-After": retry_after},
        json={"error": {"message": f"Rate limit exceeded for api_key: {KEY_HASH}"}},
    )


def sent_body(call):
    return json.loads(call.request.body)


def test_chat_returns_the_answer_and_its_usage(http_mock, config):
    call = http_mock.add("POST", URL, json=answer())

    response = llm_client.chat(config, MESSAGES, schema=SCHEMA)

    assert response.text == '{"verdict": "malicious"}'
    assert response.reasoning == "thinking..."
    assert response.model == "gpt-oss-120b" and response.finish_reason == "stop"
    assert (response.tokens_in, response.tokens_out, response.reasoning_tokens) == (143, 198, 111)
    assert response.latency_ms >= 0 and response.logprobs is None
    request = call.calls[0].request
    assert request.headers["Authorization"] == "Bearer test-llm-key"
    body = sent_body(call.calls[0])
    assert body["model"] == "test-model" and body["messages"] == MESSAGES
    assert body["temperature"] == 0 and body["max_tokens"] == 2000
    assert body["response_format"] == {
        "type": "json_schema",
        "json_schema": {"name": "answer", "strict": True, "schema": SCHEMA},
    }
    assert "logprobs" not in body


@pytest.mark.parametrize(
    "fmt, schema, expected",
    [
        ("json_schema", None, {"type": "json_object"}),  # no schema given -> JSON mode
        ("json_object", SCHEMA, {"type": "json_object"}),
        ("none", SCHEMA, None),
    ],
)
def test_response_format_follows_the_config(make_config, fmt, schema, expected):
    body = llm_client._build_request(make_config(llm_response_format=fmt), MESSAGES, schema=schema)

    assert body.get("response_format") == expected


def test_unknown_response_format_is_an_error(make_config):
    with pytest.raises(llm_client.LLMError, match="llm_response_format"):
        llm_client._build_request(make_config(llm_response_format="xml"), MESSAGES)


def test_extra_body_and_logprobs_are_sent(make_config):
    config = make_config(llm_extra_body={"chat_template_kwargs": {"enable_thinking": False}})

    body = llm_client._build_request(config, MESSAGES, logprobs=True)

    assert body["chat_template_kwargs"] == {"enable_thinking": False}
    assert body["logprobs"] is True and body["top_logprobs"] == 5


def test_reasoning_effort_overrides_extra_body(make_config):
    config = make_config(llm_extra_body={"reasoning_effort": "low"})

    assert llm_client._build_request(config, MESSAGES)["reasoning_effort"] == "low"
    body = llm_client._build_request(config, MESSAGES, reasoning_effort="high")
    assert body["reasoning_effort"] == "high"


def test_reasoning_effort_is_not_sent_by_default(config):
    assert "reasoning_effort" not in llm_client._build_request(config, MESSAGES)


def test_logprobs_of_the_answer_are_returned(http_mock, config):
    tokens = [{"token": " malicious", "logprob": -0.1, "top_logprobs": []}]
    http_mock.add("POST", URL, json=answer(logprobs=tokens))

    assert llm_client.chat(config, MESSAGES, logprobs=True).logprobs == tokens


@pytest.mark.parametrize(
    "overrides",
    [
        {"llm_key": "!!! CHANGE THIS !!!"},
        {"llm_key": ""},
        {"llm_url": ""},
    ],
)
def test_not_configured_llm_is_disabled(http_mock, make_config, overrides):
    config = make_config(**overrides)

    assert llm_client.is_enabled(config) is False
    with pytest.raises(llm_client.LLMError, match="not configured"):
        llm_client.chat(config, MESSAGES)
    assert len(http_mock.calls) == 0


def test_rate_limit_is_retried_with_a_capped_wait(http_mock, config, no_sleep):
    rate_limited(http_mock)  # Retry-After: 18000 (5 h) is what the real API sends
    http_mock.add("POST", URL, json=answer())

    response = llm_client.chat(config, MESSAGES)

    assert response.text
    assert len(http_mock.calls) == 2
    assert no_sleep == [2]  # capped back-off, not 18000 s


def test_persistent_rate_limit_raises_rate_limited(http_mock, config, no_sleep):
    rate_limited(http_mock)  # `responses` repeats the last match

    with pytest.raises(llm_client.LLMRateLimitError) as exc:
        llm_client.chat(config, MESSAGES)

    assert len(http_mock.calls) == llm_client.MAX_RETRIES + 1
    assert no_sleep == [2, 4, 8] and all(wait <= llm_client.MAX_RETRY_WAIT for wait in no_sleep)
    assert KEY_HASH not in str(exc.value)


def test_short_retry_after_is_honoured(http_mock, config, no_sleep):
    rate_limited(http_mock, retry_after="1")
    http_mock.add("POST", URL, json=answer())

    llm_client.chat(config, MESSAGES)

    assert no_sleep == [1]


def test_http_error_hides_the_error_body(http_mock, config):
    http_mock.add("POST", URL, status=500, json={"error": {"message": f"internal, key {KEY_HASH}"}})

    with pytest.raises(llm_client.LLMError) as exc:
        llm_client.chat(config, MESSAGES)

    assert str(exc.value) == "HTTP 500"


@pytest.mark.parametrize(
    "error", [requests.exceptions.Timeout(), requests.exceptions.ConnectionError()]
)
def test_network_error_is_an_llm_error(http_mock, config, error):
    http_mock.add("POST", URL, body=error)

    with pytest.raises(llm_client.LLMError, match="Request failed"):
        llm_client.chat(config, MESSAGES)


@pytest.mark.parametrize("data", [{"choices": []}, {"error": "x"}, ["not", "a", "dict"]])
def test_unexpected_answer_structure_is_an_error(http_mock, config, data):
    http_mock.add("POST", URL, json=data)

    with pytest.raises(llm_client.LLMError, match="Unexpected answer structure"):
        llm_client.chat(config, MESSAGES)


def test_non_json_answer_is_an_error(http_mock, config):
    http_mock.add("POST", URL, body="<html>gateway</html>")

    with pytest.raises(llm_client.LLMError, match="not JSON"):
        llm_client.chat(config, MESSAGES)


def test_answer_cut_off_by_max_tokens_keeps_its_usage(http_mock, config):
    http_mock.add("POST", URL, json=answer(content="", finish_reason="length"))

    with pytest.raises(llm_client.LLMError, match="cut off by llm_max_tokens") as exc:
        llm_client.chat(config, MESSAGES)

    response = exc.value.response
    assert response is not None
    assert response.tokens_out == 198 and response.reasoning == "thinking..."


def test_api_key_never_reaches_the_log(http_mock, config, caplog, no_sleep):
    caplog.set_level(logging.DEBUG)
    rate_limited(http_mock)
    http_mock.add("POST", URL, status=500, json={})
    http_mock.add("POST", URL, json=answer())

    with pytest.raises(llm_client.LLMError):
        llm_client.chat(config, MESSAGES)
    llm_client.chat(config, MESSAGES)

    assert caplog.records
    assert "test-llm-key" not in caplog.text and KEY_HASH not in caplog.text
