"""Layer1 (Rust, sensor_actuator/src/contract.rs) と1:1対応するPydanticモデル。
フィールドを変更する場合は必ず両方を同時に直すこと。
"""
from __future__ import annotations

from enum import Enum
from typing import Literal, Optional, Union

from pydantic import BaseModel, Field


class SignatureStatus(str, Enum):
    TRUSTED_MICROSOFT = "TrustedMicrosoft"
    TRUSTED_OTHER = "TrustedOther"
    UNSIGNED = "Unsigned"
    INVALID = "Invalid"
    CHECK_FAILED = "CheckFailed"
    # 実行ファイルを持たないプロセス(Linuxのカーネルスレッド等)。署名検証の対象外。
    NOT_APPLICABLE = "NotApplicable"


class ProcessInfo(BaseModel):
    pid: int
    ppid: int
    name: str
    image_path: str
    command_line: str = ""
    signature_status: SignatureStatus
    signer: Optional[str] = None
    sha256: Optional[str] = None


class PersistenceEntry(BaseModel):
    source: str
    name: str
    command: str


class NetworkConnection(BaseModel):
    pid: int
    local_addr: str
    local_port: int
    remote_addr: str
    remote_port: int
    protocol: str
    state: str


class EventLogEntry(BaseModel):
    event_id: int
    time_created: str
    channel: str
    summary: str


class Snapshot(BaseModel):
    snapshot_id: str
    taken_at: str
    processes: list[ProcessInfo] = Field(default_factory=list)
    persistence: list[PersistenceEntry] = Field(default_factory=list)
    network: list[NetworkConnection] = Field(default_factory=list)
    events: list[EventLogEntry] = Field(default_factory=list)


# --- ActuatorAction: Rustの #[serde(tag = "action", rename_all = "snake_case")] に対応。
# JSON上は {"action": "suspend_process", "pid": 123, "image_path": "..."} のようにフラット化される。

class SuspendProcessAction(BaseModel):
    action: Literal["suspend_process"] = "suspend_process"
    pid: int
    image_path: str


class ResumeProcessAction(BaseModel):
    action: Literal["resume_process"] = "resume_process"
    pid: int


class KillTreeAction(BaseModel):
    action: Literal["kill_tree"] = "kill_tree"
    pid: int
    image_path: str


class QuarantineFileAction(BaseModel):
    action: Literal["quarantine_file"] = "quarantine_file"
    path: str


class RemovePersistenceAction(BaseModel):
    action: Literal["remove_persistence"] = "remove_persistence"
    source: str
    name: str


ActuatorAction = Union[
    SuspendProcessAction,
    ResumeProcessAction,
    KillTreeAction,
    QuarantineFileAction,
    RemovePersistenceAction,
]

DESTRUCTIVE_ACTIONS = {"kill_tree", "quarantine_file", "remove_persistence"}
REVERSIBLE_ACTIONS = {"suspend_process", "resume_process"}


class ExecuteRequest(BaseModel):
    action: dict  # ActuatorActionのUnionを discriminated に解決済みのdictをそのまま載せる
    evidence_snapshot_id: str
    reason: str


class ExecuteResult(BaseModel):
    ok: bool
    message: str
    backup_path: Optional[str] = None
