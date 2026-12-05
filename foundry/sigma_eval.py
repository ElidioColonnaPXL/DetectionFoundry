"""Run a Sigma rule against JSON test events.

The rule is converted with the pySigma SQLite backend and executed against an
in-memory SQLite table built from the events, the same idea Zircolite uses. Text
columns use NOCASE collation because Sigma string matching is case-insensitive.

Test event files are JSON lists of flat objects whose keys are the Sigma field names
the rule uses (for example Sysmon ``Image`` / ``CommandLine``). Correlation rules need a
``timestamp`` field in ISO 8601 format.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from sigma.collection import SigmaCollection

from .convert import _backend
from sigma.processing.pipeline import ProcessingPipeline


class SigmaTestError(Exception):
    pass


def load_events(path: Path) -> list[dict[str, Any]]:
    events = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(events, list) or not all(isinstance(e, dict) for e in events):
        raise SigmaTestError(f"{path} must contain a JSON list of objects")
    return events


def _regexp(pattern: str, value: Any) -> bool:
    if value is None:
        return False
    return re.search(pattern, str(value)) is not None


def _connection(columns: list[str], events: list[dict[str, Any]]) -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.create_function("REGEXP", 2, _regexp, deterministic=True)
    cols = ", ".join(f'"{c}" COLLATE NOCASE' for c in columns)
    con.execute(f"CREATE TABLE logs ({cols})")
    placeholders = ", ".join("?" for _ in columns)
    for event in events:
        con.execute(f"INSERT INTO logs VALUES ({placeholders})", [event.get(c) for c in columns])
    return con


def sql_query(sigma_text: str) -> str:
    collection = SigmaCollection.from_yaml(sigma_text)
    queries = _backend("sqlite", ProcessingPipeline()).convert(collection)
    return queries[-1]


def count_matches(sigma_text: str, events: list[dict[str, Any]], columns: list[str]) -> int:
    query = sql_query(sigma_text)
    con = _connection(columns, events)
    try:
        return len(con.execute(query).fetchall())
    except sqlite3.OperationalError as exc:
        raise SigmaTestError(f"{exc}. Does every field the rule uses appear in the test events?") from exc
    finally:
        con.close()


def evaluate(sigma_text: str, positive: list[dict], negative: list[dict]) -> tuple[int, int]:
    """Return (matches on positive events, matches on negative events)."""
    columns = sorted({k for e in positive + negative for k in e})
    return count_matches(sigma_text, positive, columns), count_matches(sigma_text, negative, columns)
