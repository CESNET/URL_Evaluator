-- Migration: settings of an LLM run (bin/llm_classifier.py, beta).
-- reasoning_effort: --effort; NULL = not sent, the server default was used.
-- temperature: sampling temperature sent to the model.
-- Both are NULL for runs before this migration.
-- Additive: adds new columns.

ALTER TABLE llm_verdicts ADD COLUMN reasoning_effort TEXT;  -- low / medium / high
ALTER TABLE llm_verdicts ADD COLUMN temperature      REAL;
