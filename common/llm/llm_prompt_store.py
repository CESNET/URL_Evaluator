# Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""Exact prompts of LLM runs, stored deduplicated on disk (llm_prompt_dir, table llm_prompts).

- template: system prompt + few-shot examples, input: the user message with the URL context,
- the random data tag of a run is replaced by a placeholder, so identical parts share a file,
- files are JSON lists of {"role", "content"} under llm_prompt_dir/aa/bb/<sha256>.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from common import content_store
from common.db import SQLiteWrapper

# Stands for the data tag in the stored files. Message contents never contain a raw NUL
# (the context is JSON with escaped control characters), so it cannot clash with the data.
DATA_TAG_PLACEHOLDER = "\x00DATA_TAG\x00"

Messages = list[dict[str, str]]


def _replace_in_contents(messages: Messages, old: str, new: str) -> Messages:
    return [{**message, "content": message["content"].replace(old, new)} for message in messages]


def _save_prompt_file(db: SQLiteWrapper, prompt_dir: str, kind: str, messages: Messages) -> int:
    """Write `messages` as a deduplicated file and return the id of its llm_prompts row."""
    data = json.dumps(messages, ensure_ascii=False, indent=1).encode("utf-8")
    sha256 = hashlib.sha256(data).hexdigest()
    content_store.write_content_file(prompt_dir, sha256, data)
    db.execute(
        "INSERT OR IGNORE INTO llm_prompts (sha256, kind, size, first_seen) VALUES (?, ?, ?, ?)",
        (sha256, kind, len(data), datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    return int(db.execute("SELECT id FROM llm_prompts WHERE sha256 = ?", (sha256,)).fetchone()[0])


def save_prompt(
    db: SQLiteWrapper, prompt_dir: str, messages: Messages, tag: str
) -> tuple[int, int]:
    """Store the prompt of a run and return (template_id, input_id).

    Raises OSError when a file cannot be written.
    """
    stored = _replace_in_contents(messages, tag, DATA_TAG_PLACEHOLDER)
    template_id = _save_prompt_file(db, prompt_dir, "template", stored[:-1])
    input_id = _save_prompt_file(db, prompt_dir, "input", stored[-1:])
    return template_id, input_id


def _read_prompt_file(db: SQLiteWrapper, prompt_dir: str, prompt_id: int) -> Messages | None:
    row = db.execute("SELECT sha256 FROM llm_prompts WHERE id = ?", (prompt_id,)).fetchone()
    if row is None:
        return None
    # the path is derived from the hash, never taken from the database
    path = Path(content_store.content_file_path(prompt_dir, row[0]))
    try:
        messages = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return messages if isinstance(messages, list) else None


def load_prompt(
    db: SQLiteWrapper,
    prompt_dir: str,
    template_id: int | None,
    input_id: int | None,
    tag: str | None,
) -> Messages | None:
    """Put the prompt of a run together again 1:1 (None when it was not stored or is missing)."""
    if template_id is None or input_id is None or not tag:
        return None
    template = _read_prompt_file(db, prompt_dir, template_id)
    user_input = _read_prompt_file(db, prompt_dir, input_id)
    if template is None or user_input is None:
        return None
    return _replace_in_contents(template + user_input, DATA_TAG_PLACEHOLDER, tag)
