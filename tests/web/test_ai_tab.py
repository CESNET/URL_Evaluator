"""AI tab of the URL detail and AI button of the URL list (LLM suggestions, beta)."""

import json

import pytest

from common.llm import llm_sanitize
from common.llm.llm_prompt import build_prompt_messages
from common.llm.llm_prompt_store import save_prompt
from tests.factories import _insert, insert_content, insert_url
from tests.web.test_list_all import filter_form

URL = "http://evil.test/lol.sh"


def insert_verdict(db, url=URL, **overrides):
    values = {
        "url": url,
        "verdict": "malicious",
        "confidence_level": "high",
        "context_levels": "L0,L2,L3",
        "model": "gpt-oss-120b",
        "prompt_version": "beta-1",
        "tokens_in": 3184,
        "tokens_out": 212,
        "reasoning_tokens": 655,
        "latency_ms": 8420,
        "created_at": "2026-12-09T07:12:44+00:00",
        "reasons": json.dumps(["Session pipes the script into bash", "Script edits sshd_config"]),
        "reasoning": "The URL serves a shell script.",
        "raw_response": '{"verdict": "malicious"}',
    }
    values.update(overrides)
    return _insert(db, "llm_verdicts", values).lastrowid


def detail(web_client, tab="ai", url=URL):
    return web_client.get("/detail", query_string={"url": url, "tab": tab}).get_data(as_text=True)


def test_ai_tab_shows_the_latest_suggestion(web_client, db):
    insert_url(db, URL, classification="unclassified")
    content_id = insert_content(db, b"#!/bin/sh\n", magika_description="Bash script")
    run_id = insert_verdict(db, content_id=content_id)

    page = detail(web_client)

    assert 'class="detail-tab ai-tab active"' in page and '<span class="tab-badge">1</span>' in page
    assert (
        "Latest LLM suggestion" in page
        and '<span class="llm-pill malicious">malicious</span>' in page
    )
    assert '<span class="conf-level high">high</span>' in page
    assert "<li>Session pipes the script into bash</li>" in page
    assert "3,184 in &middot; 212 out (655 reasoning)" in page and "8.4 s" in page
    assert f"content #{content_id} &middot; Bash script" in page
    assert f"llm_verdicts #{run_id}" in page and "2026-12-09 07:12:44 UTC" in page
    assert '<span class="lvl on" title="sent to the model"><b>L2</b> sessions</span>' in page
    assert '<span class="lvl " title="not sent"><b>L1</b> metadata</span>' in page
    assert "The URL serves a shell script." in page and "Raw response" in page
    assert "Older runs" not in page


@pytest.mark.parametrize(
    "effort, expected",
    [
        ("high", '<span class="mono">high</span>'),
        (None, '<span class="derived-none">server default</span>'),
    ],
)
def test_ai_tab_shows_the_reasoning_effort(web_client, db, effort, expected):
    insert_url(db, URL, classification="unclassified")
    insert_verdict(db, reasoning_effort=effort)

    assert f"<tr><td>Reasoning effort</td><td>{expected}</td></tr>" in detail(web_client)


@pytest.mark.parametrize(
    "temperature, expected",
    [
        (0.0, '<span class="mono">0.0</span>'),
        (None, '<span class="derived-none">&mdash;</span>'),
    ],
)
def test_ai_tab_shows_the_temperature(web_client, db, temperature, expected):
    insert_url(db, URL, classification="unclassified")
    insert_verdict(db, temperature=temperature)

    assert f"<tr><td>Temperature</td><td>{expected}</td></tr>" in detail(web_client)


def test_old_runs_show_the_numeric_confidence(web_client, db):
    insert_url(db, URL, classification="unclassified")
    insert_verdict(db, confidence_level=None, confidence=0.91)

    page = detail(web_client)

    assert 'style="width:91%"' in page and "91 %" in page


def test_older_runs_and_errors(web_client, db):
    insert_url(db, URL, classification="unclassified")
    insert_verdict(
        db,
        created_at="2026-12-08T16:40:02+00:00",
        verdict="unknown",
        confidence_level="low",
        context_levels="L0",
    )
    insert_verdict(
        db,
        created_at="2026-12-09T06:58:10+00:00",
        verdict=None,
        confidence_level=None,
        reasons=None,
        reasoning=None,
        raw_response=None,
        tokens_in=None,
        tokens_out=None,
        latency_ms=None,
        error="Request failed: Timeout",
    )

    page = detail(web_client)

    latest = page.split("Older runs")[0]
    assert '<span class="llm-pill error">error</span>' in latest
    assert "<strong>No verdict:</strong> Request failed: Timeout" in latest
    assert "Raw response" not in latest and "The model gave no reasons." not in latest
    older = page.split("Older runs")[1]
    assert (
        "2026-12-08 16:40:02" in older and '<span class="llm-pill unknown">unknown</span>' in older
    )


def test_older_run_has_its_full_details_behind_its_row(web_client, db):
    insert_url(db, URL, classification="unclassified")
    old_id = insert_verdict(
        db,
        created_at="2026-12-08T16:40:02+00:00",
        reasons=json.dumps(["Old reason"]),
        reasoning="Old reasoning",
    )
    insert_verdict(db)

    older = detail(web_client).split("Older runs")[1]

    row = f'aria-controls="llm-run-{old_id}"'
    assert 'class="llm-run-row"' in older and row in older and 'aria-expanded="false"' in older
    details = older.split(f'id="llm-run-{old_id}" hidden>')[1].split("</section>")[0]
    assert "<h3>LLM suggestion</h3>" in details and "<li>Old reason</li>" in details
    assert "Old reasoning" in details and f"llm_verdicts #{old_id}" in details


def test_answer_text_is_escaped(web_client, db):
    insert_url(db, URL, classification="unclassified")
    insert_verdict(db, reasons=json.dumps(["<script>alert(1)</script>"]), raw_response="<b>x</b>")

    page = detail(web_client)

    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page


def test_unclassified_url_without_runs_has_an_empty_tab(web_client, db):
    insert_url(db, URL, classification="unclassified")

    page = detail(web_client)

    assert "No LLM suggestion for this URL yet" in page and 'class="tab-badge">0' not in page


def test_classified_url_without_runs_has_no_ai_tab(web_client, db):
    insert_url(db, URL, classification="malicious")

    page = detail(web_client)

    assert (
        "ai-tab" not in page and "Latest LLM suggestion" not in page
    )  # falls back to the overview


def test_classified_url_keeps_its_runs(web_client, db):
    insert_url(db, URL, classification="malicious")
    insert_verdict(db)

    assert "Latest LLM suggestion" in detail(web_client)


def test_detail_works_without_the_llm_verdicts_table(web_client, db):
    insert_url(db, URL, classification="unclassified")
    db.execute("DROP TABLE llm_verdicts")

    assert "No LLM suggestion for this URL yet" in detail(web_client)


def test_list_has_the_ai_button_for_unclassified_urls_only(web_client, db):
    insert_url(db, URL, classification="unclassified")
    insert_url(db, "http://bad.test/x", classification="malicious")

    page = web_client.get("/").get_data(as_text=True)

    assert page.count("btn-beta") == 1
    assert "tab=ai" in page and "lol.sh" in page.split("btn-beta")[0].rsplit("<tr", 1)[1]


@pytest.mark.parametrize(
    "ai_verdict, expected",
    [
        ("malicious", {"http://a.test/new-malicious"}),  # its older harmless run does not count
        ("harmless", set()),
        ("unknown", {"http://b.test/unknown"}),
        ("error", {"http://c.test/error"}),
        ("none", {"http://d.test/no-run"}),
        (
            "bogus",
            {
                "http://a.test/new-malicious",
                "http://b.test/unknown",
                "http://c.test/error",
                "http://d.test/no-run",
            },
        ),  # unknown values never reach the SQL
    ],
)
def test_list_filter_by_newest_ai_suggestion(web_client, db, ai_verdict, expected):
    urls = [
        "http://a.test/new-malicious",
        "http://b.test/unknown",
        "http://c.test/error",
        "http://d.test/no-run",
    ]
    for url in urls:
        insert_url(db, url, classification="unclassified")
    insert_verdict(db, urls[0], verdict="harmless", created_at="2026-12-08T10:00:00+00:00")
    insert_verdict(db, urls[0], verdict="malicious", created_at="2026-12-09T10:00:00+00:00")
    insert_verdict(db, urls[1], verdict="unknown")
    insert_verdict(db, urls[2], verdict=None, error="HTTP 500")

    page = web_client.post("/", data=filter_form(ai_verdict=ai_verdict)).get_data(as_text=True)

    assert {url for url in urls if f'title="{url}"' in page} == expected


@pytest.mark.parametrize(
    "ai_confidence, expected",
    [
        ("high", {"http://a.test/new-high"}),  # its older low run does not count
        ("medium", {"http://b.test/medium"}),
        ("low", set()),
        ("bogus", {"http://a.test/new-high", "http://b.test/medium", "http://c.test/numeric"}),
    ],
)
def test_list_filter_by_newest_ai_confidence(web_client, db, ai_confidence, expected):
    urls = ["http://a.test/new-high", "http://b.test/medium", "http://c.test/numeric"]
    for url in urls:
        insert_url(db, url, classification="unclassified")
    insert_verdict(db, urls[0], confidence_level="low", created_at="2026-12-08T10:00:00+00:00")
    insert_verdict(db, urls[0], confidence_level="high", created_at="2026-12-09T10:00:00+00:00")
    insert_verdict(db, urls[1], confidence_level="medium")
    # older run with a numeric confidence only
    insert_verdict(db, urls[2], confidence_level=None, confidence=0.3)

    form = filter_form(ai_confidence=ai_confidence)
    page = web_client.post("/", data=form).get_data(as_text=True)

    assert {url for url in urls if f'title="{url}"' in page} == expected


def test_list_filter_is_marked_as_ai_beta(web_client, db):
    page = web_client.get("/").get_data(as_text=True)

    assert 'AI suggestion <span class="beta-tag">beta</span>' in page
    assert '<option  value="none">No suggestion yet</option>' in page


def test_ai_tab_shows_the_stored_prompt(web_client, db, config):
    insert_url(db, URL, classification="unclassified")
    tag = llm_sanitize.new_tag()
    messages = build_prompt_messages(
        {"levels": ["L0"], "content_id": None, "url": "hxxp://x[.]test/"}, tag
    )
    template_id, input_id = save_prompt(db, config.llm_prompt_dir, messages, tag)
    insert_verdict(db, template_id=template_id, input_id=input_id, data_tag=tag)

    page = detail(web_client)

    assert "Prompt sent to the model (6 messages)" in page
    assert '<div class="llm-role system">1. system</div>' in page
    assert "6. user &middot; context of this URL" in page
    assert f"&lt;{tag}&gt;" in page and "hxxp://x[.]test/" in page


def test_ai_tab_says_when_the_prompt_was_not_stored(web_client, db):
    insert_url(db, URL, classification="unclassified")
    insert_verdict(db)

    assert "The prompt of this run was not stored" in detail(web_client)
