"""Analyze Suricata ``eve.json`` for IDS alerts.

Each ``event_type: alert`` record becomes an observation. The signature firing is
itself the detection, so these observations carry no exportable IOC (re-exporting
an IDS hit as a new rule adds nothing); they anchor the alert in the timeline.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from responseloop.analyzers.base import AnalyzeContext, Observation, read_json_lines


def _parse_iso(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


class SuricataEveAnalyzer:
    name = "suricata_eve"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for record in read_json_lines(artifact):
            if record.get("event_type") != "alert":
                continue
            alert = record.get("alert")
            if not isinstance(alert, dict):
                continue
            signature = alert.get("signature")
            if not isinstance(signature, str):
                continue
            category = alert.get("category")
            fields = {"signature": signature}
            if isinstance(category, str):
                fields["category"] = category
            for key in ("src_ip", "dest_ip"):
                value = record.get(key)
                if isinstance(value, str):
                    fields[key] = value
            observations.append(
                Observation(
                    timestamp=_parse_iso(record.get("timestamp")),
                    kind="ids_alert",
                    summary=f"IDS alert: {signature}",
                    source=evidence_name,
                    fields=fields,
                )
            )
        return observations
