-- Migration: exact prompt of every LLM run (bin/llm_classifier.py, beta).
-- The prompt is stored in two deduplicated files under llm_prompt_dir (aa/bb/<sha256>, like
-- content): 'template' = system prompt and few-shot examples (shared by the runs with the same
-- prompt version), 'input' = the user message with the context of the URL. The random data tag
-- of a run is replaced by a placeholder in the files and kept in llm_verdicts.data_tag, so the
-- prompt can be put together again 1:1. NULL references = prompt not stored (older runs).
-- Additive: adds a new table and new columns.

CREATE TABLE IF NOT EXISTS llm_prompts
(
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256      TEXT NOT NULL UNIQUE,          -- of the stored file (also its name)
    kind        TEXT NOT NULL CHECK (kind IN ('template', 'input')),
    size        INTEGER,                       -- bytes
    first_seen  TEXT NOT NULL                  -- ISO timestamp (UTC) of the first run using it
);

ALTER TABLE llm_verdicts ADD COLUMN template_id INTEGER REFERENCES llm_prompts(id) ON DELETE SET NULL;
ALTER TABLE llm_verdicts ADD COLUMN input_id    INTEGER REFERENCES llm_prompts(id) ON DELETE SET NULL;
ALTER TABLE llm_verdicts ADD COLUMN data_tag    TEXT;   -- random data tag of the run

CREATE INDEX IF NOT EXISTS idx_llm_verdicts_template ON llm_verdicts(template_id);
CREATE INDEX IF NOT EXISTS idx_llm_verdicts_input    ON llm_verdicts(input_id);
