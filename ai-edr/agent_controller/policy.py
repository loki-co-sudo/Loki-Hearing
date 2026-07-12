"""改善点#1: 段階的自律レベル。

LLMが「危険度が高い」と判断しても、レベルに応じて自動実行して良いアクションと
人間の承認を必須にするアクションを区別する。既定は AUTO_SAFE。
"""
from __future__ import annotations

from enum import Enum


class AutonomyLevel(str, Enum):
    OBSERVE = "observe"
    SUGGEST = "suggest"
    AUTO_SAFE = "auto_safe"
    FULL_AUTO = "full_auto"


# suspend_process / resume_process は可逆(いつでもresumeで戻せる)なのでSUGGEST以上で自動実行可。
# quarantine_file も「削除ではなく移動」なので可逆だが、ファイルI/Oを伴うためAUTO_SAFEから自動実行可とする。
# kill_tree(プロセス終了は不可逆) と remove_persistence(レジストリ変更)はFULL_AUTOのみ自動実行可。
AUTO_EXECUTABLE_ACTIONS = {
    AutonomyLevel.OBSERVE: set(),
    AutonomyLevel.SUGGEST: set(),
    AutonomyLevel.AUTO_SAFE: {"suspend_process", "resume_process", "quarantine_file"},
    AutonomyLevel.FULL_AUTO: {"suspend_process", "resume_process", "quarantine_file", "kill_tree", "remove_persistence"},
}


class PolicyDecision(str, Enum):
    AUTO_EXECUTE = "auto_execute"
    REQUIRE_APPROVAL = "require_approval"
    BLOCKED_OBSERVE_ONLY = "blocked_observe_only"


def decide(action_name: str, level: AutonomyLevel) -> PolicyDecision:
    if level == AutonomyLevel.OBSERVE:
        return PolicyDecision.BLOCKED_OBSERVE_ONLY
    if action_name in AUTO_EXECUTABLE_ACTIONS[level]:
        return PolicyDecision.AUTO_EXECUTE
    return PolicyDecision.REQUIRE_APPROVAL


class CycleCircuitBreaker:
    """Layer1側のRustサーキットブレーカーとは独立に、Layer2側でも同趣旨のガードを掛ける
    (多層防御。片方にバグがあってももう片方が止める)。
    """

    def __init__(self, max_destructive_actions_per_cycle: int):
        self.max_destructive_actions_per_cycle = max_destructive_actions_per_cycle
        self.count = 0

    def record(self, action_name: str) -> None:
        from schemas import DESTRUCTIVE_ACTIONS

        if action_name in DESTRUCTIVE_ACTIONS:
            self.count += 1

    def tripped(self) -> bool:
        return self.count > self.max_destructive_actions_per_cycle
