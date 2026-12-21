from pathlib import Path

from common import content_store
from common.llm import llm_sanitize
from common.llm.llm_prompt import build_prompt_messages
from common.llm.llm_prompt_store import DATA_TAG_PLACEHOLDER, load_prompt, save_prompt


def messages_for(url, tag):
    return build_prompt_messages({"levels": ["L0"], "content_id": None, "url": url}, tag)


def test_prompt_is_put_together_again_1_to_1(db, config):
    tag = llm_sanitize.new_tag()
    messages = messages_for("hxxp://evil[.]test/a", tag)

    template_id, input_id = save_prompt(db, config.llm_prompt_dir, messages, tag)

    assert load_prompt(db, config.llm_prompt_dir, template_id, input_id, tag) == messages


def test_runs_share_the_template_and_identical_inputs(db, config):
    tag_a, tag_b = llm_sanitize.new_tag(), llm_sanitize.new_tag()

    first = save_prompt(db, config.llm_prompt_dir, messages_for("hxxp://a[.]test/", tag_a), tag_a)
    second = save_prompt(db, config.llm_prompt_dir, messages_for("hxxp://a[.]test/", tag_b), tag_b)
    other = save_prompt(db, config.llm_prompt_dir, messages_for("hxxp://b[.]test/", tag_b), tag_b)

    assert first == second
    assert other[0] == first[0] and other[1] != first[1]
    kinds = db.execute("SELECT kind FROM llm_prompts ORDER BY id").fetchall()
    assert kinds == [("template",), ("input",), ("input",)]


def test_stored_files_contain_the_placeholder_not_the_tag(db, config):
    tag = llm_sanitize.new_tag()
    save_prompt(db, config.llm_prompt_dir, messages_for("hxxp://evil[.]test/a", tag), tag)

    for (sha256,) in db.execute("SELECT sha256 FROM llm_prompts").fetchall():
        text = Path(content_store.content_file_path(config.llm_prompt_dir, sha256)).read_text()
        assert tag not in text and "\\u0000DATA_TAG\\u0000" in text


def test_missing_prompt_is_none(db, config):
    tag = llm_sanitize.new_tag()
    template_id, input_id = save_prompt(
        db, config.llm_prompt_dir, messages_for("hxxp://evil[.]test/a", tag), tag
    )
    sha256 = db.execute("SELECT sha256 FROM llm_prompts WHERE id = ?", (input_id,)).fetchone()[0]
    Path(content_store.content_file_path(config.llm_prompt_dir, sha256)).unlink()

    assert load_prompt(db, config.llm_prompt_dir, template_id, input_id, tag) is None
    assert load_prompt(db, config.llm_prompt_dir, None, None, None) is None


def test_placeholder_cannot_appear_in_the_data():
    tag = llm_sanitize.new_tag()
    messages = messages_for("http://evil.test/\x00DATA_TAG\x00", tag)

    assert all(DATA_TAG_PLACEHOLDER not in m["content"] for m in messages)
