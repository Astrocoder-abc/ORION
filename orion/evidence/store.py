"""SQLite-backed evidence store (standard library only)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..assessment.state import Assessment
from ..security.redaction import redact_text
from .models import Finding, Observation, now

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY, created TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS observations(id TEXT PRIMARY KEY, assessment_id TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS findings(id TEXT, assessment_id TEXT, fingerprint TEXT, data TEXT,
                                    PRIMARY KEY(assessment_id, id));
CREATE TABLE IF NOT EXISTS checks(seq INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS timeline(seq INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT, ts TEXT, text TEXT);
"""


class EvidenceStore:
    def __init__(self, data_dir: Path) -> None:
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.artifact_dir = self.dir / "evidence"
        self.artifact_dir.mkdir(exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.dir / "orion.db"), check_same_thread=False)
        self._db.executescript(SCHEMA)
        try:
            os.chmod(self.dir / "orion.db", 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # -- assessments -----------------------------------------------------
    def save_assessment(self, a: Assessment) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO assessments VALUES(?,?,?)",
                             (a.id, a.created, json.dumps(a.to_dict())))

    def load_assessment(self, aid: str) -> Optional[Assessment]:
        with self._lock:
            row = self._db.execute("SELECT data FROM assessments WHERE id=?", (aid,)).fetchone()
        return Assessment.from_dict(json.loads(row[0])) if row else None

    def list_assessments(self) -> List[Assessment]:
        with self._lock:
            rows = self._db.execute("SELECT data FROM assessments ORDER BY created DESC, id DESC").fetchall()
        return [Assessment.from_dict(json.loads(r[0])) for r in rows]

    # -- observations ----------------------------------------------------
    def add_observation(self, obs: Observation) -> Observation:
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO observations VALUES(?,?,?)",
                             (obs.id, obs.assessment_id, json.dumps(obs.to_dict())))
        return obs

    def observations(self, aid: str) -> List[Observation]:
        with self._lock:
            rows = self._db.execute("SELECT data FROM observations WHERE assessment_id=? ORDER BY rowid",
                                    (aid,)).fetchall()
        return [Observation.from_dict(json.loads(r[0])) for r in rows]

    def get_observations(self, aid: str, ids: List[str]) -> List[Observation]:
        wanted = set(ids)
        return [o for o in self.observations(aid) if o.id in wanted]

    # -- findings --------------------------------------------------------
    def _next_finding_id(self, aid: str) -> str:
        row = self._db.execute("SELECT COUNT(*) FROM findings WHERE assessment_id=?", (aid,)).fetchone()
        return f"F-{row[0] + 1:04d}"

    def upsert_finding(self, f: Finding) -> Finding:
        """Insert, or merge into the existing finding with the same fingerprint."""
        with self._lock, self._db:
            row = self._db.execute("SELECT data FROM findings WHERE assessment_id=? AND fingerprint=?",
                                   (f.assessment_id, f.fingerprint)).fetchone()
            if row:
                old = Finding.from_dict(json.loads(row[0]))
                old.last_seen = now()
                for ev in f.evidence_ids:
                    if ev not in old.evidence_ids:
                        old.evidence_ids.append(ev)
                self._write_finding(old)
                return old
            f.id = self._next_finding_id(f.assessment_id)
            self._write_finding(f)
            return f

    def _write_finding(self, f: Finding) -> None:
        self._db.execute("INSERT OR REPLACE INTO findings VALUES(?,?,?,?)",
                         (f.id, f.assessment_id, f.fingerprint, json.dumps(f.to_dict())))

    def update_finding(self, f: Finding) -> None:
        with self._lock, self._db:
            self._write_finding(f)

    def findings(self, aid: str) -> List[Finding]:
        with self._lock:
            rows = self._db.execute("SELECT data FROM findings WHERE assessment_id=? ORDER BY id", (aid,)).fetchall()
        return [Finding.from_dict(json.loads(r[0])) for r in rows]

    def get_finding(self, aid: str, fid: str) -> Optional[Finding]:
        with self._lock:
            row = self._db.execute("SELECT data FROM findings WHERE assessment_id=? AND id=?", (aid, fid)).fetchone()
        return Finding.from_dict(json.loads(row[0])) if row else None

    # -- checks (what was run / not run) -----------------------------------
    def add_check(self, aid: str, name: str, status: str, detail: str = "", tool: str = "",
                  version: str = "", target: str = "") -> None:
        """status: completed | failed | cancelled | not_tested"""
        data = {"name": name, "status": status, "detail": detail, "tool": tool,
                "version": version, "target": target, "timestamp": now()}
        with self._lock, self._db:
            self._db.execute("INSERT INTO checks(assessment_id, data) VALUES(?,?)", (aid, json.dumps(data)))

    def checks(self, aid: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._db.execute("SELECT data FROM checks WHERE assessment_id=? ORDER BY seq", (aid,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    # -- timeline --------------------------------------------------------
    def add_timeline(self, aid: str, text: str) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO timeline(assessment_id, ts, text) VALUES(?,?,?)", (aid, now(), text))

    def timeline(self, aid: str) -> List[Dict[str, str]]:
        with self._lock:
            rows = self._db.execute("SELECT ts, text FROM timeline WHERE assessment_id=? ORDER BY seq", (aid,)).fetchall()
        return [{"ts": r[0], "text": r[1]} for r in rows]

    # -- raw artifacts -----------------------------------------------------
    def save_artifact(self, aid: str, name: str, content: str) -> str:
        d = self.artifact_dir / aid
        d.mkdir(parents=True, exist_ok=True)
        path = d / name
        path.write_text(redact_text(content), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return str(path)
