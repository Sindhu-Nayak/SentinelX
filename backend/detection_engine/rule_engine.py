"""Transparent hybrid-ready rule engine for normalized telemetry."""
from __future__ import annotations

SUSPICIOUS_CMD_TOKENS = (
    "powershell",
    "-enc",
    "encodedcommand",
    "mimikatz",
    "rundll32",
    "certutil",
    "invoke-expression",
    "iex(",
    "cmd.exe /c",
    "bash -i",
    "nc -e",
    "whoami /priv",
)


class RuleDetectionEngine:
    def detect(self, event: dict) -> list[dict]:
        found: list[dict] = []
        event_id = str(event.get("event_id", "") or "").strip()
        failed_logins = int(event.get("failed_login_count", 0) or 0)
        bytes_out = float(event.get("bytes_out", 0) or 0)
        priv_esc = bool(event.get("privilege_escalation"))
        cmd = str(event.get("command_line", "") or "").lower()
        proc = str(event.get("process_name", "") or "").lower()
        source = str(event.get("source", "") or "").lower()

        if event_id == "4625" or failed_logins >= 5:
            found.append(
                {
                    "name": "Repeated authentication failures",
                    "technique": "T1110",
                    "tactic": "Credential Access",
                    "score": 0.95,
                }
            )
        if priv_esc or event_id == "4672":
            found.append(
                {
                    "name": "Privileged logon",
                    "technique": "T1078",
                    "tactic": "Privilege Escalation",
                    "score": 0.82,
                }
            )
        if event_id == "5140" or event.get("lateral_movement"):
            found.append(
                {
                    "name": "Lateral SMB/share traversal",
                    "technique": "T1021",
                    "tactic": "Lateral Movement",
                    "score": 0.86,
                }
            )
        if event_id == "4688" and (
            any(tok in cmd for tok in SUSPICIOUS_CMD_TOKENS)
            or any(p in proc for p in ("powershell", "wscript", "mshta", "cscript"))
        ):
            found.append(
                {
                    "name": "Suspicious script or command execution",
                    "technique": "T1059",
                    "tactic": "Execution",
                    "score": 0.84,
                }
            )
        elif any(tok in cmd for tok in ("-enc", "encodedcommand", "mimikatz", "iex(", "bash -i")):
            found.append(
                {
                    "name": "Suspicious script or command execution",
                    "technique": "T1059",
                    "tactic": "Execution",
                    "score": 0.84,
                }
            )
        if bytes_out > 1_000_000:
            found.append(
                {
                    "name": "Large outbound transfer",
                    "technique": "T1048",
                    "tactic": "Exfiltration",
                    "score": 0.80,
                }
            )
        if event.get("ipv6_malformed") and ("network" in source or bytes_out > 250_000 or failed_logins >= 2 or event.get("ipv6_malformed")):
            if not any(f["technique"] == "T1048" for f in found):
                found.append(
                    {
                        "name": "Malformed IPv6 anomaly burst",
                        "technique": "T1048",
                        "tactic": "Exfiltration",
                        "score": 0.72,
                    }
                )
        return found
