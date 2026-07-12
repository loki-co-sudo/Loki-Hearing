"""LLMに渡す前の決定論的な一次選別。

改善点#2: 署名済みMicrosoft製バイナリなどは機械的にlow-riskと確定できるため、
LLMに詳細を送らない。これによりトークン消費とハルシネーションのリスクを減らし、
無料枠モデルでも安定して動くようにする。

LLMは「ここでフィルタされずに残った所見(digest)」だけを見て判断する。
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import httpx

from schemas import PersistenceEntry, ProcessInfo, Snapshot

EXPECTED_PARENTS = {
    "svchost.exe": {"services.exe"},
    "lsass.exe": {"wininit.exe"},
    "csrss.exe": {"smss.exe"},
    "services.exe": {"wininit.exe"},
    "winlogon.exe": {"smss.exe"},
}


@dataclass
class ProcessFinding:
    process: ProcessInfo
    reasons: list[str] = field(default_factory=list)
    vt_malicious_count: int | None = None


@dataclass
class PersistenceFinding:
    entry: PersistenceEntry
    reasons: list[str] = field(default_factory=list)


@dataclass
class TriageDigest:
    """LLMに渡す最終的な材料。low_riskに分類されたものは件数だけ持つ。"""

    suspicious_processes: list[ProcessFinding]
    suspicious_persistence: list[PersistenceFinding]
    low_risk_process_count: int
    network: list
    events: list


def _is_trusted_system_binary(p: ProcessInfo) -> bool:
    lower_path = p.image_path.lower()
    return (
        p.signature_status.value == "TrustedMicrosoft"
        and ("\\windows\\system32\\" in lower_path or "\\windows\\syswow64\\" in lower_path)
    )


def _check_parent_child_anomaly(p: ProcessInfo, by_pid: dict[int, ProcessInfo]) -> list[str]:
    reasons = []
    expected = EXPECTED_PARENTS.get(p.name.lower())
    if expected:
        parent = by_pid.get(p.ppid)
        parent_name = parent.name.lower() if parent else "<unknown>"
        if parent_name not in expected:
            reasons.append(
                f"parent process mismatch: '{p.name}' (pid {p.pid}) expected parent in {sorted(expected)}, "
                f"actual parent is '{parent_name}' (ppid {p.ppid})"
            )
    return reasons


def _check_signature(p: ProcessInfo) -> list[str]:
    reasons = []
    if p.signature_status.value in ("Unsigned", "Invalid", "CheckFailed"):
        reasons.append(f"signature_status={p.signature_status.value}")
    return reasons


def _vt_lookup(sha256: str, api_key: str) -> int | None:
    """VirusTotal Public API (無料枠) でハッシュ評価を取得する。
    未設定/レート制限/エラー時は None を返し、判断はLLMと他のシグナルに委ねる。
    """
    try:
        resp = httpx.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": api_key},
            timeout=10.0,
        )
        if resp.status_code != 200:
            return None
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
    except Exception:
        return None


def build_digest(snapshot: Snapshot, config: dict) -> TriageDigest:
    triage_cfg = config.get("triage", {})
    trust_signed = triage_cfg.get("trust_signed_microsoft_system_binaries", True)
    patterns = triage_cfg.get("suspicious_command_line_patterns", [])
    vt_enabled = triage_cfg.get("enable_virustotal_lookup", True)
    vt_api_key = os.environ.get("VIRUSTOTAL_API_KEY", "") if vt_enabled else ""

    by_pid = {p.pid: p for p in snapshot.processes}

    suspicious_processes: list[ProcessFinding] = []
    low_risk_count = 0

    for p in snapshot.processes:
        if trust_signed and _is_trusted_system_binary(p):
            low_risk_count += 1
            continue

        reasons = _check_signature(p) + _check_parent_child_anomaly(p, by_pid)
        vt_count = None
        if vt_api_key and p.sha256:
            vt_count = _vt_lookup(p.sha256, vt_api_key)
            if vt_count:
                reasons.append(f"virustotal: {vt_count} engines flagged this hash as malicious/suspicious")

        if reasons:
            suspicious_processes.append(ProcessFinding(process=p, reasons=reasons, vt_malicious_count=vt_count))
        else:
            # 署名なしでも異常なしなら「保留」としてLLMに軽く見せる(除外しすぎない)
            suspicious_processes.append(ProcessFinding(process=p, reasons=["no deterministic signal; needs LLM review"]))

    suspicious_persistence: list[PersistenceFinding] = []
    for entry in snapshot.persistence:
        reasons = [pat for pat in patterns if pat.lower() in entry.command.lower()]
        suspicious_persistence.append(PersistenceFinding(entry=entry, reasons=reasons))

    return TriageDigest(
        suspicious_processes=suspicious_processes,
        suspicious_persistence=suspicious_persistence,
        low_risk_process_count=low_risk_count,
        network=snapshot.network,
        events=snapshot.events,
    )
