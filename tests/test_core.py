from orion.core import health as H
from orion.core.application import Application
from orion.core.config import Config
from orion.core.events import EventBus
from orion.core.health import HealthRegistry
from orion.voice.stt import find_model


def test_config_roundtrip_and_bad_file(tmp_path):
    path = tmp_path / "c.json"
    cfg = Config.load(path)
    cfg.minimal_mode = True
    cfg.save()
    assert Config.load(path).minimal_mode is True
    path.write_text("{not json")
    assert Config.load(path).minimal_mode is False  # falls back to defaults


def test_health_registry_emits_event():
    bus = EventBus()
    reg = HealthRegistry(bus)
    reg.set("x", H.OK, "fine")
    assert reg.snapshot()[0].name == "x"
    assert bus.drain()[0].kind == "health"


def test_find_model_rejects_bad_dir(tmp_path):
    cfg = Config()
    cfg.stt_model_dir = str(tmp_path)
    assert find_model(cfg) is None
    (tmp_path / "am").mkdir()
    assert find_model(cfg) == tmp_path


def test_app_starts_without_optional_components(tmp_path):
    app = Application(data_dir=tmp_path)
    app.start()  # must not raise whether or not voice/TTS are installed
    states = {c.name: c.state for c in app.health.snapshot()}
    assert states["core"] == H.OK
    assert states["voice"] in (H.OK, H.UNAVAILABLE)
    assert "Components:" in app.status_report()
    app.shutdown()
