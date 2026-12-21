-- Migration: settings of an LLM run (bin/llm_classifier.py, beta).
-- reasoning_effort: --effort; NULL = not sent, the server default was used.
-- temperature: sampling temperature sent to the model.
-- confidence_level: confidence of the model in its verdict (replaces the numeric confidence,
-- which stays only in older runs).
-- All are NULL for runs before this migration.
-- Additive: adds new columns.

ALTER TABLE llm_verdicts ADD COLUMN reasoning_effort TEXT;  -- low / medium / high
ALTER TABLE llm_verdicts ADD COLUMN temperature      REAL;
ALTER TABLE llm_verdicts ADD COLUMN confidence_level TEXT CHECK (confidence_level IN ('low', 'medium', 'high'));
