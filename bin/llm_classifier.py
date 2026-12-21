#!/usr/bin/env python3
# Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""LLM suggestions for unclassified URLs (beta, one-off run).

Every unclassified URL (except those postponed by the VirusTotal limit) without
a row in llm_verdicts is sent to the LLM once; the answer is stored in
llm_verdicts only, the classification is never changed. An interrupted run
continues with the URLs not processed yet.
"""

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common.config import Config
from common.db import SQLiteWrapper
from common.llm import llm_client, llm_context, llm_prompt

logger = logging.getLogger("llm_classifier.py")

PENDING_URLS = """
    SELECT url FROM urls
    WHERE classification = 'unclassified'
      AND IFNULL(classification_reason, '') != 'VT limit exceeded'
"""


def classify(
    db: SQLiteWrapper, config: Config, url: str, levels: list[str] | None = None
) -> dict[str, object]:
    """Ask the LLM about `url` and return the llm_verdicts row (raises LLMRateLimitError).

    `levels` overrides llm_context_levels of the config.
    """
    context = llm_context.build_context(db, config, url, levels)
    row: dict[str, object] = {
        "url": url,
        "content_id": context["content_id"],
        "verdict": None,
        "confidence": None,
        "reasons": None,
        "raw_response": None,
        "reasoning": None,
        "error": None,
        "context_levels": ",".join(context["levels"]),
        "model": None,
        "prompt_version": llm_prompt.PROMPT_VERSION,
        "tokens_in": None,
        "tokens_out": None,
        "reasoning_tokens": None,
        "latency_ms": None,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    response: llm_client.LLMResponse | None
    try:
        response = llm_client.chat(
            config, llm_prompt.build_messages(context), schema=llm_prompt.VERDICT_SCHEMA
        )
    except llm_client.LLMRateLimitError:
        raise
    except llm_client.LLMError as e:
        row["error"] = str(e)
        response = e.response
    if response is not None:
        row.update(
            raw_response=response.text,
            reasoning=response.reasoning,
            model=response.model,
            tokens_in=response.tokens_in,
            tokens_out=response.tokens_out,
            reasoning_tokens=response.reasoning_tokens,
            latency_ms=response.latency_ms,
        )
    if row["error"] is None and response is not None:
        answer = llm_prompt.parse_response(response.text)
        row.update(
            verdict=answer["verdict"],
            confidence=answer["confidence"],
            reasons=json.dumps(answer["reasons"]),
            error=answer["parse_error"],
        )
    return row


def _parse_levels(value: str) -> list[str]:
    """Comma-separated context levels from the command line ("L0,L2" -> ["L0", "L2"])."""
    levels = [level.strip().upper() for level in value.split(",") if level.strip()]
    unknown = [level for level in levels if level not in llm_context.LEVELS]
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown level(s): {', '.join(unknown)}")
    return levels


def main(argv: list[str] | None = None) -> None:
    """Process all pending URLs once."""
    parser = argparse.ArgumentParser(description="LLM suggestions for unclassified URLs (beta).")
    parser.add_argument(
        "--config",
        "-c",
        default="/etc/url_evaluator/config.yaml",
        help="Path to evaluator config file",
    )
    parser.add_argument(
        "--levels",
        type=_parse_levels,
        help="Context levels to send, e.g. L0,L1,L2,L3,L4 (overrides llm_context_levels)",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose mode")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)-15s %(name)s [%(levelname)s] %(message)s",
    )

    config = Config(args.config)
    if not llm_client.is_enabled(config):
        logger.fatal("LLM is not configured (llm_url / llm_key)")
        sys.exit(1)
    delay = getattr(config, "llm_request_delay", 1)

    with SQLiteWrapper(config.db_path) as db:
        urls = [r[0] for r in db.execute(PENDING_URLS).fetchall()]
        logger.info(f"{len(urls)} URL(s) to process")
        for number, url in enumerate(urls, 1):
            try:
                row = classify(db, config, url, args.levels)
            except llm_client.LLMRateLimitError as e:
                logger.warning(f"Stopped: {e}; the rest is processed by the next run")
                break
            db.execute(
                f"INSERT INTO llm_verdicts ({', '.join(row)}) "
                f"VALUES ({', '.join(':' + column for column in row)})",
                row,
            )
            logger.info(
                f"{number}/{len(urls)} {row['verdict'] or 'error'}"
                f"{' (' + str(row['error']) + ')' if row['error'] else ''}"
            )
            time.sleep(delay)


if __name__ == "__main__":
    main()
