"""Optional offline Vosk microphone transcription, never command execution."""
import json
import queue
import threading
from pathlib import Path


def find_model():
    root = Path('models')
    if root.is_dir():
        for path in sorted(root.iterdir()):
            if path.is_dir() and (path / 'am').is_dir() and (path / 'conf').is_dir():
                return str(path)
    return ''


def voice_status(model_path=''):
    import importlib.util
    missing = [name for name in ('vosk', 'sounddevice') if importlib.util.find_spec(name) is None]
    model = model_path or find_model()
    if missing:
        return 'Missing Python packages: ' + ', '.join(missing) + '. Install with pip install vosk sounddevice.'
    if not model or not Path(model).is_dir():
        return 'No Vosk model selected. Unzip a model into models/ or choose its folder in the app.'
    return 'Voice dependencies and model folder found. Microphone availability is checked when listening starts.'


class VoiceListener:
    """Runs microphone and recognition on a worker; all UI updates go through events."""
    def __init__(self, events):
        self.events = events
        self.stop_event = threading.Event()
        self.thread = None

    @property
    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def start(self, model_path):
        if self.running:
            return False
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, args=(model_path,), daemon=True)
        self.thread.start()
        return True

    def stop(self):
        self.stop_event.set()

    def _run(self, model_path):
        try:
            import sounddevice as sd
            from vosk import KaldiRecognizer, Model
            if not model_path or not Path(model_path).is_dir():
                raise ValueError('Choose an unzipped Vosk model folder first.')
            self.events.put(('voice_status', 'Loading voice model…'))
            model = Model(model_path)
            if self.stop_event.is_set():
                return
            audio = queue.Queue(maxsize=100)
            def callback(indata, frames, time, status):
                try:
                    audio.put_nowait(bytes(indata))
                except queue.Full:
                    pass
            recognizer = KaldiRecognizer(model, 16000)
            with sd.RawInputStream(samplerate=16000, blocksize=8000, dtype='int16',
                                   channels=1, callback=callback):
                self.events.put(('voice_status', 'Listening… speak seed words, then stop.'))
                while not self.stop_event.is_set():
                    try:
                        data = audio.get(timeout=0.2)
                    except queue.Empty:
                        continue
                    if recognizer.AcceptWaveform(data):
                        text = json.loads(recognizer.Result()).get('text', '').strip()
                        if text:
                            self.events.put(('transcript', text))
                text = json.loads(recognizer.FinalResult()).get('text', '').strip()
                if text:
                    self.events.put(('transcript', text))
        except Exception as exc:
            self.events.put(('voice_error', str(exc)))
        finally:
            self.events.put(('voice_stopped', 'Microphone off'))
