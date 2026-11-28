from types import SimpleNamespace

from orion.assessment.improvement import improvement_plan
from orion.core.application import Application


def test_improvement_plan_empty_and_advisory():
    plan = improvement_plan(None, [], [])
    assert 'create an assessment' in plan
    assert 'no actions were run' in plan and 'does not modify itself' in plan


def test_improvement_plan_adapts_without_showing_evidence():
    a = SimpleNamespace(scope=SimpleNamespace(authorized=['target']), authorized=True)
    findings = [SimpleNamespace(status='potential', severity='high', title='super-secret'),
                SimpleNamespace(status='remediated', severity='medium', title='private')]
    plan = improvement_plan(a, findings, [{'status': 'completed'}])
    assert '1 potential' in plan and '1 unresolved high/critical' in plan and '1 remediated' in plan
    assert 'super-secret' not in plan and 'private' not in plan
    assert 'No completed checks' not in plan


def test_plan_available_by_typed_and_voice_without_side_effects(tmp_path):
    app = Application(data_dir=tmp_path)
    try:
        for source in ('typed', 'voice'):
            result = app.submit_command('improvement plan', source)
            assert result.ok and 'create an assessment' in result.message
        assert not app.tasks.list()
        assert app.assessments.current is None
    finally:
        app.shutdown()
