#!/usr/bin/env python3
# Author: Lukáš Šimoník, xsimonl00@stud.fit.vutbr.cz

"""LLM suggestions for unclassified URLs (beta, one-off run).

- every run sends all unclassified URLs to the LLM, one request per URL,
- context levels: --levels, otherwise llm_context_levels of the config,
- reasoning effort: --effort low / medium / high, otherwise the server default,
- the exact prompt is stored deduplicated under llm_prompt_dir (shown in the AI tab),
- each answer (or API error) is a new row in llm_verdicts; the classification is never changed,
- the run stops at a persistent rate limit (HTTP 429).
"""

from __future__ import annotations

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
from common.llm import llm_client, llm_context, llm_prompt, llm_prompt_store, llm_sanitize

logger = logging.getLogger("llm_classifier.py")

LEVELS_HELP = """context levels (L0 is always sent):
  L0  the URL itself (escaped and defanged)
  L1  metadata: first / last seen, occurrences, status, sources, honeynets,
      URLs it was found in and URLs found in its content
  L2  honeypot sessions (attacker shell commands) mentioning the URL
  L3  downloaded content: versions, HTTP status, Magika type, headers and
      an excerpt of text content
  L4  external services: VirusTotal stats, threat label, Hybrid Analysis verdict

examples:
  %(prog)s                                  levels from llm_context_levels of the config
  %(prog)s --levels L0,L1,L2,L3,L4 -v       full context, verbose log
  %(prog)s -c /path/to/config.yaml --levels L0,L2
  %(prog)s --levels L0,L1,L2,L3,L4 --effort high
"""

PENDING_URLS = """
    SELECT url FROM urls
    WHERE classification = 'unclassified'
"""


def _sent_temperature(config: Config) -> float:
    """Temperature in the request: llm_temperature, unless llm_extra_body overrides it."""
    extra_body = getattr(config, "llm_extra_body", None) or {}
    return float(extra_body.get("temperature", getattr(config, "llm_temperature", 0)))


def classify(
    db: SQLiteWrapper,
    config: Config,
    url: str,
    levels: list[str] | None = None,
    effort: str | None = None,
) -> dict[str, object]:
    """Ask the LLM about `url` and return the llm_verdicts row (raises LLMRateLimitError).

    `levels` overrides llm_context_levels of the config, `effort` is the reasoning effort.
    """
    context = llm_context.build_context(db, config, url, levels)
    row: dict[str, object] = {
        "url": url,
        "content_id": context["content_id"],
        "verdict": None,
        "confidence_level": None,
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
        "reasoning_effort": effort,
        "temperature": _sent_temperature(config),
        "template_id": None,
        "input_id": None,
        "data_tag": None,
    }
    tag = llm_sanitize.new_tag()
    messages = llm_prompt.build_prompt_messages(context, tag)
    prompt_dir = getattr(config, "llm_prompt_dir", None)
    if prompt_dir:
        try:
            row["template_id"], row["input_id"] = llm_prompt_store.save_prompt(
                db, prompt_dir, messages, tag
            )
            row["data_tag"] = tag
        except OSError as e:
            logger.warning(f"Prompt of {url} not stored: {e}")
    response: llm_client.LLMResponse | None
    try:
        response = llm_client.chat(
            config,
            messages,
            schema=llm_prompt.VERDICT_SCHEMA,
            reasoning_effort=effort,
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
        answer = llm_prompt.parse_verdict_response(response.text)
        row.update(
            verdict=answer["verdict"],
            confidence_level=answer["confidence"],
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
    parser = argparse.ArgumentParser(
        description="LLM suggestions for unclassified URLs (beta). The answers are stored in "
        "llm_verdicts only, the classification is never changed.",
        epilog=LEVELS_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        "-c",
        default="/etc/url_evaluator/config.yaml",
        help="path to evaluator config file (default: %(default)s)",
    )
    parser.add_argument(
        "--levels",
        type=_parse_levels,
        metavar="L0,L1,...",
        help="comma-separated context levels to send (overrides llm_context_levels of the "
        "config; see below)",
    )
    parser.add_argument(
        "--effort",
        choices=("low", "medium", "high"),
        help="reasoning effort of the model (default: not sent, the server default is used)",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="verbose (debug) log")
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
    if not getattr(config, "llm_prompt_dir", None):
        logger.warning("llm_prompt_dir is not set, the prompts of the runs are not stored")

    with SQLiteWrapper(config.db_path) as db:
        urls = [r[0] for r in db.execute(PENDING_URLS).fetchall()]
        logger.info(f"{len(urls)} URL(s) to process")
        for number, url in enumerate(urls, 1):
            try:
                row = classify(db, config, url, args.levels, args.effort)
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
