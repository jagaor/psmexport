import json
from pathlib import Path

import pytest

from src.output.file_sink import clear_file, write_ndjson


@pytest.fixture
def sample_docs():
    return [
        {"event": {"category": "authentication"}, "user": {"name": "alice"}},
        {"event": {"category": "session"}, "user": {"name": "bob"}},
        {"event": {"category": "vault"}, "user": {"name": "carol"}},
    ]


def test_write_ndjson_creates_file(tmp_path: Path, sample_docs):
    out_file = tmp_path / "output.ndjson"
    write_ndjson(sample_docs, out_file)
    assert out_file.exists()
    lines = out_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3


def test_write_ndjson_valid_json(tmp_path: Path, sample_docs):
    out_file = tmp_path / "output.ndjson"
    write_ndjson(sample_docs, out_file)
    for line in out_file.read_text(encoding="utf-8").splitlines():
        parsed = json.loads(line)
        assert isinstance(parsed, dict)


def test_write_ndjson_returns_count(tmp_path: Path, sample_docs):
    out_file = tmp_path / "output.ndjson"
    written = write_ndjson(sample_docs, out_file)
    assert written == 3


def test_clear_file(tmp_path: Path, sample_docs):
    out_file = tmp_path / "output.ndjson"
    write_ndjson(sample_docs, out_file)
    assert out_file.stat().st_size > 0
    clear_file(out_file)
    assert out_file.exists()
    assert out_file.read_text(encoding="utf-8") == ""
