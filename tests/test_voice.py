import json
import queue
import sys
import types

from orion.wordlist_voice import VoiceListener, find_model


def test_find_model_requires_model_structure(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'models' / 'invalid').mkdir(parents=True)
    model = tmp_path / 'models' / 'valid'
    (model / 'am').mkdir(parents=True)
    (model / 'conf').mkdir()
    assert find_model() == str(model.relative_to(tmp_path))


def test_voice_emits_transcript_without_executing_it(tmp_path, monkeypatch):
    events = queue.Queue()
    listener = VoiceListener(events)
    class Recognizer:
        def __init__(self, model, rate):
            assert rate == 16000
        def AcceptWaveform(self, data):
            listener.stop()
            return True
        def Result(self):
            return json.dumps({'text': 'sample phrase'})
        def FinalResult(self):
            return json.dumps({'text': 'last phrase'})
    class Stream:
        def __init__(self, **kwargs):
            self.callback = kwargs['callback']
        def __enter__(self):
            self.callback(b'abc', 3, None, None)
            return self
        def __exit__(self, *args):
            pass
    monkeypatch.setitem(sys.modules, 'vosk', types.SimpleNamespace(Model=lambda path: object(), KaldiRecognizer=Recognizer))
    monkeypatch.setitem(sys.modules, 'sounddevice', types.SimpleNamespace(RawInputStream=Stream))
    listener._run(str(tmp_path))
    emitted = list(events.queue)
    assert ('transcript', 'sample phrase') in emitted
    assert ('transcript', 'last phrase') in emitted
    assert emitted[-1][0] == 'voice_stopped'


def test_voice_failure_reports_error(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, 'vosk', types.SimpleNamespace(Model=lambda path: None, KaldiRecognizer=None))
    monkeypatch.setitem(sys.modules, 'sounddevice', types.SimpleNamespace())
    events = queue.Queue()
    VoiceListener(events)._run(str(tmp_path / 'missing'))
    assert [event[0] for event in events.queue] == ['voice_error', 'voice_stopped']
