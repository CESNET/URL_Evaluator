import json

import pytest

from bin import llm_classifier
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
                    {"verdict": "malicious", "confidence": 0.9, "reasons": ["ELF in /bins/"]}
                )
            },
        }
    ],
}


def verdicts(db):
    return db.execute(
        "SELECT url, verdict, confidence, reasons, error, model, prompt_version "
        "FROM llm_verdicts ORDER BY id"
    ).fetchall()


def run(config):
    llm_classifier.main(["--config", config._test_path])


def test_processes_unclassified_urls_once(db, config, http_mock):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/bins/x86", classification="unclassified")
    insert_url(
        db,
        "http://vt.test/a",
        classification="unclassified",
        classification_reason="VT limit exceeded",
    )
    insert_url(db, "http://bad.test/b", classification="malicious")

    run(config)
    run(config)  # already processed -> nothing sent again

    assert verdicts(db) == [
        (
            "http://evil.test/bins/x86",
            "malicious",
            0.9,
            '["ELF in /bins/"]',
            None,
            "test-model",
            "beta-1",
        )
    ]
    assert len(http_mock.calls) == 1


def test_never_changes_the_classification(db, config, http_mock):
    http_mock.add("POST", API, json=ANSWER)
    insert_url(db, "http://evil.test/a", classification="unclassified")
    insert_classification(db, "http://evil.test/a", "unclassified")

    run(config)

    assert db.execute("SELECT classification FROM urls").fetchall() == [("unclassified",)]
    assert db.execute("SELECT COUNT(*) FROM classification_history").fetchone()[0] == 1


def test_api_error_is_stored_and_not_retried(db, config, http_mock):
    http_mock.add("POST", API, status=500)
    insert_url(db, "http://evil.test/a", classification="unclassified")

    run(config)
    run(config)

    assert verdicts(db) == [("http://evil.test/a", None, None, None, "HTTP 500", None, "beta-1")]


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
