"""Reports are generated only from stored observations, findings and checks.
Sections with no data say so; nothing is filled in to look complete."""
from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .. import __version__
from ..evidence.models import SEVERITY_ORDER
from ..evidence.store import EvidenceStore
from ..tools.registry import ToolRegistry


def _collect(store: EvidenceStore, aid: str, registry: ToolRegistry) -> Dict[str, Any]:
    a = store.load_assessment(aid)
    if a is None:
        raise KeyError(aid)
    findings = sorted(store.findings(aid), key=lambda f: (SEVERITY_ORDER.index(f.severity), f.id))
    obs = {o.id: o for o in store.observations(aid)}
    checks = store.checks(aid)
    return {"assessment": a, "findings": findings, "observations": obs, "checks": checks,
            "timeline": store.timeline(aid), "tools": registry.snapshot()}


def _limitations(checks: List[Dict[str, Any]], assessment) -> List[str]:
    out = []
    for c in checks:
        if c["status"] in ("not_tested", "failed", "cancelled"):
            out.append(f"{c['status'].replace('_', ' ').upper()}: {c['name']}"
                       + (f" ({c['detail']})" if c["detail"] else ""))
    if assessment.status == "partial":
        out.insert(0, "This assessment is PARTIAL: at least one check failed or was cancelled.")
    if not any(c["status"] == "completed" for c in checks):
        out.insert(0, "No check has completed; there are no results to report.")
    return out


def to_json(store: EvidenceStore, aid: str, registry: ToolRegistry) -> Dict[str, Any]:
    d = _collect(store, aid, registry)
    a = d["assessment"]
    return {
        "orion_version": __version__, "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "assessment": a.to_dict(), "limitations": _limitations(d["checks"], a), "checks": d["checks"],
        "tools": [{"name": t.spec.name, "installed": t.installed, "version": t.version, "verified": t.verified}
                  for t in d["tools"] if t.spec.name in {c["tool"] for c in d["checks"]}],
        "findings": [dict(f.to_dict(), evidence=[d["observations"][e].to_dict() for e in f.evidence_ids
                                                  if e in d["observations"]]) for f in d["findings"]],
        "timeline": d["timeline"],
    }


def to_markdown(store: EvidenceStore, aid: str, registry: ToolRegistry) -> str:
    d = _collect(store, aid, registry)
    a, findings, obs, checks = d["assessment"], d["findings"], d["observations"], d["checks"]
    by_sev = Counter(f.severity for f in findings)
    by_status = Counter(f.status for f in findings)
    L: List[str] = [f"# Security Assessment Report: {a.objective}", "",
                    f"Assessment `{a.id}` · status **{a.status}** · generated {time.strftime('%Y-%m-%d %H:%M')} · Orion {__version__}", ""]
    L += ["## 1. Executive summary", ""]
    if not findings:
        L.append("No findings are recorded." + (" No check has completed, so this is not evidence that the targets are secure."
                                                  if not any(c["status"] == "completed" for c in checks) else ""))
    else:
        sev = ", ".join(f"{by_sev[s]} {s}" for s in SEVERITY_ORDER if by_sev[s])
        st = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in sorted(by_status.items()))
        L.append(f"{len(findings)} findings: {sev}. Validation status: {st}.")
        L.append("")
        L.append("Findings marked *potential* are indicators that have not been validated; they are not proof of vulnerability.")
    lim = _limitations(checks, a)
    if a.status == "partial":
        L += ["", "**This assessment is partial; see section 12.**"]
    L += ["", "## 2. Assessment objective", "", a.objective, "", "## 3. Authorization and scope", ""]
    L.append(f"- Authorization confirmed: {a.authorized_at + ' via ' + str(a.authorized_via) if a.authorized_at else 'NOT confirmed'}")
    L.append(f"- Authorized targets: {', '.join(a.scope.authorized) or 'none'}")
    L.append(f"- Excluded targets: {', '.join(a.scope.excluded) or 'none'}")
    L.append(f"- Permitted test categories: {', '.join(a.scope.categories) or 'none'}")
    L.append(f"- Prohibited actions: {', '.join(a.scope.prohibited) or 'none'}")
    L.append(f"- Testing window: {a.scope.window_start or 'unrestricted'} to {a.scope.window_end or 'unrestricted'}")
    L += ["", "## 4. Methodology", ""]
    done = [c for c in checks if c["status"] == "completed"]
    L += [f"- {c['name']} on `{c['target']}`: {c['detail']}" for c in done] or ["No completed checks recorded."]
    L += ["", "## 5. Tools and versions", ""]
    used = {c["tool"]: c["version"] for c in checks if c["tool"]}
    L += [f"- {t}: {v or 'version not recorded'}" for t, v in sorted(used.items())] or ["No tools recorded."]
    L += ["", "## 6. Assets assessed", ""]
    assets = sorted({o.asset for o in obs.values()} | {f.asset for f in findings})
    L += [f"- `{x}`" for x in assets[:200]] or ["No assets recorded."]
    if len(assets) > 200:
        L.append(f"- … and {len(assets) - 200} more")
    L += ["", "## 7. Key findings", ""]
    if findings:
        L += ["| ID | Severity | Confidence | Status | Asset | Title |", "|---|---|---|---|---|---|"]
        L += [f"| {f.id} | {f.severity} | {f.confidence} | {f.status.replace('_', ' ')} | `{f.asset}` | {f.title} |" for f in findings]
    else:
        L.append("None recorded.")
    L += ["", "## 8. Detailed technical evidence", ""]
    for f in findings:
        L += [f"### {f.id} {f.title}", "", f.description, "",
              f"- Discovery method: {f.discovery_method}", f"- First seen: {f.first_seen} · last seen: {f.last_seen}"]
        for eid in f.evidence_ids[:5]:
            o = obs.get(eid)
            if o:
                snippet = o.data.get("preview") or o.summary
                L.append(f"- Evidence `{o.id}` ({o.source}): {snippet}")
        if len(f.evidence_ids) > 5:
            L.append(f"- … {len(f.evidence_ids) - 5} further evidence items")
        L.append("")
    L += ["## 9. Severity and confidence", "",
          "Severity is the rule's default impact rating; confidence reflects how directly the evidence shows the issue. "
          "Neither is a CVSS score.", "", "## 10. Potential impact", ""]
    L += [f"- **{f.id}**: {f.impact}" for f in findings] or ["None recorded."]
    L += ["", "## 11. Remediation recommendations", ""]
    seen_fix = set()
    for f in findings:
        if (f.rule_id, f.remediation) not in seen_fix:
            seen_fix.add((f.rule_id, f.remediation))
            L.append(f"- **{f.title}**: {f.remediation}")
    if not findings:
        L.append("None recorded.")
    L += ["", "## 12. Limitations and untested areas", ""]
    L += [f"- {x}" for x in lim] or ["No limitations recorded (this does not mean everything was tested)."]
    L += ["", "## 13. Retest results", ""]
    rt = [(f, r) for f in findings for r in f.retests]
    L += [f"- {f.id}: {r['result'].replace('_', ' ')} on {r['at']}" for f, r in rt] or ["No retests recorded."]
    L += ["", "## 14. Assessment timeline", ""]
    L += [f"- {t['ts']} {t['text']}" for t in d["timeline"]] or ["No events recorded."]
    return "\n".join(L) + "\n"


def write_reports(store: EvidenceStore, aid: str, registry: ToolRegistry, out_dir: Path) -> Tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    md = out_dir / f"{aid}-{stamp}.md"
    js = out_dir / f"{aid}-{stamp}.json"
    md.write_text(to_markdown(store, aid, registry), encoding="utf-8")
    js.write_text(json.dumps(to_json(store, aid, registry), indent=2, ensure_ascii=False), encoding="utf-8")
    return md, js
