import json
from datetime import datetime
from pathlib import Path

import pytest

from src.parser import PSMSession, parse_psm_sessions
from src.vault_parser import VaultEvent, parse_vault_events

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load_json(name: str):
    with open(DATA_DIR / name, "r", encoding="utf-8") as fh:
        return json.load(fh)


def test_parse_psm_sessions_ok():
    raw = _load_json("mock_sessions.json")
    sessions = parse_psm_sessions(raw)

    assert isinstance(sessions, list)
    assert len(sessions) > 0
    assert all(isinstance(s, PSMSession) for s in sessions)

    first = sessions[0]
    assert first.session_id
    assert first.session_id.strip() != ""
    assert first.protocol == first.protocol.upper()
    assert isinstance(first.start_time, datetime)


def test_parse_psm_sessions_missing_field():
    raw = {
        "sessions": [
            {"SessionID": "s-ok", "Protocol": "rdp", "StartTime": "2024-01-01T10:00:00Z"},
            {"Protocol": "ssh"},
            {"SessionID": "s-no-time", "Protocol": "ssh"},
        ]
    }

    sessions = parse_psm_sessions(raw)

    assert isinstance(sessions, list)
    ids = [s.session_id for s in sessions]
    assert "s-ok" in ids
    assert all(s.session_id != "" for s in sessions)


def test_parse_vault_events_ok():
    raw = _load_json("mock_vault_events.json")
    events = parse_vault_events(raw)

    assert isinstance(events, list)
    assert len(events) > 0
    assert all(isinstance(e, VaultEvent) for e in events)

    first = events[0]
    assert first.event_id
    assert isinstance(first.timestamp, datetime)


def test_parse_vault_events_action_format():
    raw = _load_json("mock_vault_events.json")
    events = parse_vault_events(raw)

    assert len(events) > 0
    for event in events:
        assert isinstance(event.action, str)
        assert event.action.strip() != ""
