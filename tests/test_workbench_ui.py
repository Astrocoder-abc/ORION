"""Exercise workbench callbacks without a display or Tk installation."""
import importlib.util
import sys
import types
from pathlib import Path


def test_workbench_callbacks_keep_input_and_clear_stale_results(monkeypatch):
    tk = types.ModuleType('tkinter')
    tk.Tk = object
    tk.font = types.SimpleNamespace()
    tk.filedialog = types.SimpleNamespace()
    tk.messagebox = types.SimpleNamespace()
    tk.simpledialog = types.SimpleNamespace()
    tk.ttk = types.SimpleNamespace()
    monkeypatch.setitem(sys.modules, 'tkinter', tk)
    module_path = Path(__file__).resolve().parents[1] / 'orion' / 'ui' / 'app.py'
    spec = importlib.util.spec_from_file_location('orion.ui._workbench_test', module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    class Var:
        def __init__(self, value=''):
            self.value = value
        def get(self):
            return self.value
        def set(self, value):
            self.value = value

    class Input:
        value = 'http://user:secret@example.test/?token=secret'
        def get(self, *args):
            return self.value

    result = Var('old result')
    window = types.SimpleNamespace(workbench_tool=Var('URL structure'), workbench_hint=Var(),
                                   workbench_status=Var(), workbench_input=Input(), workbench_result=result,
                                   _set=lambda widget, text: widget.set(text))
    module.OrionWindow._workbench_select(window)
    assert window.workbench_input.value and result.value == ''
    assert 'No network' in window.workbench_hint.value
    assert module.OrionWindow._workbench_analyze(window) == 'break'
    assert 'HTTP does not encrypt' in result.value and 'secret' not in result.value
    assert 'input remains visible' in window.workbench_status.value
    window.workbench_input.value = 'x' * 9000
    module.OrionWindow._workbench_analyze(window)
    assert 'exceeds' in result.value and 'try again' in window.workbench_status.value
