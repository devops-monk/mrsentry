import pytest
import typer

from mrsentry.cli import _with_instructions
from mrsentry.config import Settings


def test_appends_to_existing_instructions(tmp_path):
    f = tmp_path / "i.md"
    f.write_text("Focus on error handling.\n")
    s = Settings()
    s.review.extra_instructions = "Be concise."
    assert _with_instructions(s, str(f)).review.extra_instructions == "Be concise.\n\nFocus on error handling."


def test_no_path_is_noop():
    s = Settings()
    assert _with_instructions(s, None).review.extra_instructions == ""


def test_missing_file_errors(tmp_path):
    with pytest.raises(typer.BadParameter):
        _with_instructions(Settings(), str(tmp_path / "nope.md"))
