"""Read-only, deterministic improvement guidance from existing assessment state."""
from collections import Counter


def improvement_plan(assessment, findings, checks):
    """Suggest human-reviewed next steps. Never learns from, writes to, or changes targets."""
    if assessment is None:
        return ('Improvement plan: create an assessment and define its authorized scope first.\n'
                'Practice: use a local test repository, review the plan, and record authorization before auditing.\n'
                'Advice only; no actions were run and Orion does not modify itself.')
    findings, checks = list(findings), list(checks)
    status = Counter(f.status for f in findings)
    severity = Counter(f.severity for f in findings if f.status not in ('retested_verified', 'tested_no_issue', 'not_reproduced'))
    lines = ['Improvement plan (advisory, based on recorded assessment data):']
    if not assessment.scope.authorized:
        lines.append('- Define a narrow scope and exclusions for an authorized practice target.')
    elif not assessment.authorized:
        lines.append('- Review scope and confirm authorization manually before any assessment action.')
    completed = sum(c.get('status') == 'completed' for c in checks)
    if not completed:
        lines.append('- No completed checks are recorded. Review the assessment plan; absence of findings is not evidence of safety.')
    unvalidated = status['potential'] + status['inconclusive'] + status['not_tested']
    if unvalidated:
        lines.append(f'- Review {unvalidated} potential, inconclusive, or untested findings; validate only within scope and document evidence.')
    urgent = severity['critical'] + severity['high']
    if urgent:
        lines.append(f'- Triage {urgent} unresolved high/critical findings first; review impact and remediation with the owner.')
    if status['remediated']:
        lines.append(f'- Plan authorized retests for {status["remediated"]} remediated findings; keep verification separate from remediation.')
    lines.append('- Practice: document one finding, its evidence, remediation and an authorized retest in a local lab.')
    lines.append('- After each engagement, review coverage and false positives; adjust your checklist manually.')
    lines.append('Advice only; no actions were run and Orion does not modify itself or learn automatically.')
    return '\n'.join(lines)
