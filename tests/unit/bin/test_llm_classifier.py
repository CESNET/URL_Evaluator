import json

import pytest

from bin import llm_classifier
from common.llm.llm_prompt_store import load_prompt
from tests.factories import insert_classification, insert_url

API = "https://llm.test/v1/chat/completions"
ANSWER = {
    "model": "test-model",
    "usage": {"prompt_tokens": 900, "completion_tokens": 60},
    "choices": [
        {
            "finish_reason": "stop",
            "message": {
                "content": json.dumps(
                    {"verdict": "malicious", "confidence": "high", "reasons": ["ELF in /bins/"]}
                )
            },
        }
    ],
}


def verdicts(db):
    return db.execute(
        "SELECT url, verdict, confidence_level, reasons, error, model, prompt_version "
        "FROM llm_verdicts ORDER BY id"
    ).fetchall()


def run(config):
    llm_classifier.main(["--config", config._test_path])


def test_processes_only_unclassified_urls(db, config, http_mock):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/bins/x86", classification="unclassified")
    insert_url(db, "http://bad.test/b", classification="malicious")

    run(config)

    assert verdicts(db) == [
        (
            "http://evil.test/bins/x86",
            "malicious",
            "high",
            '["ELF in /bins/"]',
            None,
            "test-model",
            "beta-2",
        )
    ]
    assert len(http_mock.calls) == 1


def test_every_run_adds_a_new_verdict(db, config, http_mock):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")

    run(config)
    run(config)

    assert [row[0] for row in verdicts(db)] == ["http://evil.test/a"] * 2


def test_never_changes_the_classification(db, config, http_mock):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")
    insert_classification(db, "http://evil.test/a", "unclassified")

    run(config)

    assert db.execute("SELECT classification FROM urls").fetchall() == [("unclassified",)]
    assert db.execute("SELECT COUNT(*) FROM classification_history").fetchone()[0] == 1


def test_api_error_is_stored(db, config, http_mock):
    http_mock.add("POST", API, status=500)
    insert_url(db, "http://evil.test/a", classification="unclassified")

    run(config)

    assert verdicts(db) == [("http://evil.test/a", None, None, None, "HTTP 500", None, "beta-2")]


def test_rate_limit_stops_and_leaves_the_url_for_the_next_run(db, config, http_mock):
    http_mock.add("POST", API, status=429)
    insert_url(db, "http://evil.test/a", classification="unclassified")

    run(config)
    assert verdicts(db) == []

    http_mock.replace("POST", API, json=ANSWER)
    run(config)
    assert [row[1] for row in verdicts(db)] == ["malicious"]


def test_exits_without_llm_key(make_config):
    with pytest.raises(SystemExit):
        llm_classifier.main(["--config", make_config(llm_key="!!! CHANGE THIS !!!")._test_path])


def test_levels_option_overrides_the_config(db, make_config, http_mock):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")
    config = make_config(llm_context_levels=["L0"])

    llm_classifier.main(["--config", config._test_path, "--levels", "l0,L2,L4"])

    levels = db.execute("SELECT context_levels FROM llm_verdicts").fetchone()[0]
    assert levels == "L0,L2,L4"


def test_unknown_level_is_rejected(config):
    with pytest.raises(SystemExit):
        llm_classifier.main(["--config", config._test_path, "--levels", "L0,L9"])


def test_effort_option_is_sent_to_the_api(db, config, http_mock):
    call = http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")

    llm_classifier.main(["--config", config._test_path, "--effort", "high"])

    assert json.loads(call.calls[0].request.body)["reasoning_effort"] == "high"
    effort = db.execute("SELECT reasoning_effort FROM llm_verdicts").fetchone()[0]
    assert effort == "high"


def test_unknown_effort_is_rejected(config):
    with pytest.raises(SystemExit):
        llm_classifier.main(["--config", config._test_path, "--effort", "max"])


def test_sent_temperature_is_stored(db, make_config, http_mock):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")
    config = make_config(llm_temperature=0.2, llm_extra_body={"temperature": 0.7})

    llm_classifier.main(["--config", config._test_path])

    assert db.execute("SELECT temperature FROM llm_verdicts").fetchone()[0] == 0.7


def test_exact_prompt_is_stored(db, config, http_mock):
    call = http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")

    run(config)

    template_id, input_id, tag = db.execute(
        "SELECT template_id, input_id, data_tag FROM llm_verdicts"
    ).fetchone()
    stored = load_prompt(db, config.llm_prompt_dir, template_id, input_id, tag)
    assert stored == json.loads(call.calls[0].request.body)["messages"]


def test_warns_when_prompts_are_not_stored(db, make_config, http_mock, caplog):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")

    llm_classifier.main(["--config", make_config(llm_prompt_dir=None)._test_path])

    assert "llm_prompt_dir is not set" in caplog.text
    assert db.execute("SELECT template_id FROM llm_verdicts").fetchone()[0] is None
