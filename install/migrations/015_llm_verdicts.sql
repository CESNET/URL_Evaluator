-- Migration: LLM suggestions for URLs that stay unclassified (bin/llm_classifier.py, beta).
-- One row per LLM run for a URL (history is kept, a re-run adds a new row). The verdict is
-- only a suggestion shown in the web UI: urls.classification and classification_history are
-- never changed by it. verdict 'unknown' = the model was not sure or its answer could not be
-- parsed; verdict NULL + error = the request failed.
-- Additive: adds a new table.

CREATE TABLE IF NOT EXISTS llm_verdicts
(
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    url              TEXT NOT NULL REFERENCES urls(url) ON DELETE CASCADE,
    content_id       INTEGER REFERENCES content(id) ON DELETE SET NULL,  -- content version sent to the model
    verdict          TEXT CHECK (verdict IN ('malicious', 'harmless', 'unknown')),
    confidence       REAL,                             -- 0..1
    reasons          TEXT,                             -- JSON list of short reasons
    raw_response     TEXT,                             -- answer of the model (message content)
    reasoning        TEXT,                             -- reasoning of the model (reasoning_content), if any
    error            TEXT,                             -- why no verdict was stored (request / parse failure)
    context_levels   TEXT,                             -- context sent to the model, e.g. 'L0,L1,L2,L3,L4'
    model            TEXT,                             -- exact model name returned by the API
    prompt_version   TEXT,
    tokens_in        INTEGER,
    tokens_out       INTEGER,
    reasoning_tokens INTEGER,
    latency_ms       INTEGER,
    created_at       TEXT NOT NULL                     -- ISO timestamp (UTC)
);

CREATE INDEX IF NOT EXISTS idx_llm_verdicts_url        ON llm_verdicts(url);
CREATE INDEX IF NOT EXISTS idx_llm_verdicts_created_at ON llm_verdicts(created_at);
