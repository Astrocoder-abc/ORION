"""AI is optional and advisory. Providers can explain and summarise; they
cannot authorize, approve or execute anything, and their text is labelled as
a hypothesis. A deterministic rules provider is always available."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import List, Optional

from ..evidence.models import Finding, Observation

SYSTEM = ("You are a careful security analyst assisting with an authorized assessment. Explain the finding "
          "using only the evidence given. Say what is unknown. Do not claim the issue is exploitable unless "
          "the evidence shows it. Do not suggest testing anything outside the stated asset. Be concise.")


class Provider:
    name = "base"

    def available(self) -> bool:
        return False

    def explain(self, finding: Finding, evidence: List[Observation]) -> str:
        raise NotImplementedError


class RulesProvider(Provider):
    name = "rules"

    def available(self) -> bool:
        return True

    def explain(self, f: Finding, evidence: List[Observation]) -> str:
        status = f.status.replace("_", " ")
        lines = [f"{f.id} {f.title}  [{f.severity} severity, {f.confidence} confidence, {status}]",
                 f"Asset: {f.asset}", f"What was observed: {f.description}"]
        for o in evidence[:3]:
            lines.append(f"Evidence {o.id}: {o.data.get('preview') or o.summary}")
        lines += [f"Why it matters: {f.impact}", f"How to fix it: {f.remediation}"]
        if f.status == "potential":
            lines.append("Not yet validated: this is an indicator, not proof. Review the evidence before acting.")
        return "\n".join(lines)


class OpenAICompatProvider(Provider):
    """Any local or hosted server exposing /v1/chat/completions (Ollama, llama.cpp, LM Studio, ...)."""

    def __init__(self, base_url: str, model: str, api_key: str = "", timeout: float = 60.0) -> None:
        self.base_url, self.model, self.api_key, self.timeout = base_url.rstrip("/"), model, api_key, timeout
        self.name = f"local:{model}"

    def _request(self, path: str, payload: Optional[dict], timeout: float):
        req = urllib.request.Request(self.base_url + path, data=json.dumps(payload).encode() if payload else None,
                                     headers={"Content-Type": "application/json"})
        if self.api_key:
            req.add_header("Authorization", f"Bearer {self.api_key}")
        return urllib.request.urlopen(req, timeout=timeout)

    def available(self) -> bool:
        try:
            with self._request("/models", None, 1.5):
                return True
        except Exception:
            return False

    def explain(self, f: Finding, evidence: List[Observation]) -> str:
        ev = "\n".join(f"- {o.source}: {o.data.get('preview') or o.summary}" for o in evidence[:5]) or "- (none)"
        prompt = (f"Finding: {f.title}\nAsset: {f.asset}\nStatus: {f.status}\nSeverity: {f.severity}\n"
                  f"Description: {f.description}\nEvidence:\n{ev}\n\nExplain the risk and the safest way to validate and fix it.")
        body = {"model": self.model, "temperature": 0.2,
                "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]}
        try:
            with self._request("/chat/completions", body, self.timeout) as resp:
                text = json.loads(resp.read().decode())["choices"][0]["message"]["content"].strip()
        except (urllib.error.URLError, OSError, KeyError, ValueError, IndexError) as exc:
            raise RuntimeError(f"AI provider failed: {exc}")
        return "AI analysis (a hypothesis, not evidence):\n" + text
