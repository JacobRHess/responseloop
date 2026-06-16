"""Parse an SSH ``authorized_keys`` file.

An attacker-added key grants durable access; each key line becomes an
observation carrying its algorithm and trailing comment.
"""

from __future__ import annotations

from pathlib import Path

from responseloop.analyzers.base import AnalyzeContext, Observation, read_lines

_KEY_ALGOS = ("ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-")


class SshAuthorizedKeysAnalyzer:
    name = "ssh_authorized_keys"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_lines(artifact):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            tokens = line.split()
            # An options-prefixed line still has the algorithm token before the key.
            algo_index = next((i for i, t in enumerate(tokens) if t.startswith(_KEY_ALGOS)), None)
            if algo_index is None or algo_index + 1 >= len(tokens):
                continue
            algo = tokens[algo_index]
            comment = " ".join(tokens[algo_index + 2 :])
            observations.append(
                Observation(
                    timestamp=None,
                    kind="ssh_key",
                    summary=f"authorized key: {algo} {comment}".rstrip(),
                    source=evidence_name,
                    fields={"algorithm": algo, "comment": comment},
                )
            )
        return observations
