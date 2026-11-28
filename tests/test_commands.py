import pytest

from orion.commands import normalize
from orion.core.application import Application


@pytest.fixture
def app(tmp_path):
    a = Application(data_dir=tmp_path)
    yield a
    a.shutdown()


def test_normalize_strips_wake_word_and_punctuation():
    assert normalize("Hey Orion, report system status!") == "report system status"
    assert normalize("Orion please mute") == "mute"


@pytest.mark.parametrize("text,name", [
    ("help", "help"),
    ("Orion, report system status.", "status"),
    ("what time is it", "time"),
    ("start listening", "start listening"),
    ("Orion stop listening", "stop listening"),
    ("stop", "stop talking"),
    ("repeat that", "repeat that"),
    ("switch to minimal mode", "minimal mode"),
    ("unmute", "unmute"),
    ("mute", "mute"),
    ("show the latest findings", "findings"),
    ("generate the assessment report", "report"),
    ("check available security tools", "tools"),
    ("stop the current task", "stop task"),
    ("emergency stop", "emergency stop"),
    ("explain this finding", "explain finding"),
])
def test_phrases_match(app, text, name):
    assert app.commands.match(text)[0].name == name


def test_args_keep_case_and_path_characters(app):
    cmd, args = app.commands.match(r"scope add C:\Users\Me\My Project")
    assert cmd.name == "scope add" and args == r"C:\Users\Me\My Project"


def test_unmute_is_not_mute(app):
    assert app.commands.match("unmute speech")[0].name == "unmute"


def test_unknown_command_is_reported_honestly(app):
    result = app.commands.execute("launch the missiles")
    assert not result.ok and "not recognised" in result.message


def test_handler_exception_is_contained(app):
    from orion.commands import CommandProcessor
    proc = CommandProcessor()
    proc.register("boom", ("boom",), "fails", lambda a, s: 1 / 0)
    result = proc.execute("boom")
    assert not result.ok and "failed" in result.message


def test_typed_and_voice_share_pipeline(app):
    app.submit_command("time", "typed")
    app.submit_command("what time is it", "voice")
    events = [e for e in app.bus.drain() if e.kind == "console" and e.data["level"] == "user"]
    assert [e.data["source"] for e in events] == ["typed", "voice"]


def test_typed_reply_is_sent_to_speaker(app):
    spoken = []
    app.speaker.say = spoken.append
    app.submit_command("time", "typed")
    assert spoken and "It is" in spoken[0]
    app.config.speak_typed_replies = False
    spoken.clear()
    app.submit_command("time", "typed")
    assert not spoken
    app.submit_command("time", "voice")   # voice is always answered aloud
    assert spoken


def test_mute_persists(app, tmp_path):
    app.submit_command("mute")
    assert app.speaker.muted
    assert Application(data_dir=tmp_path).config.speech_muted


def test_start_listening_without_voice_fails_cleanly(app):
    result = app.submit_command("start listening")
    assert not result.ok and "unavailable" in result.message.lower()


def test_exit_emits_quit(app):
    app.submit_command("exit")
    assert any(e.kind == "quit" for e in app.bus.drain())
