"""LLMに渡す前の決定論的な一次選別。

改善点#2: 署名済みMicrosoft製バイナリなどは機械的にlow-riskと確定できるため、
LLMに詳細を送らない。これによりトークン消費とハルシネーションのリスクを減らし、
無料枠モデルでも安定して動くようにする。

LLMは「ここでフィルタされずに残った所見(digest)」だけを見て判断する。
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from typing import Callable

import httpx

from eventlog_summary import summarize_events
from schemas import PersistenceEntry, ProcessInfo, Snapshot

# 決定論的シグナルが何も無いプロセスに付ける汎用理由。build_digestとmain.pyの両方で
# 同じ文字列を参照する必要があるため、ここを唯一の定義箇所にする(以前は文字列が
# 両ファイルに別々にハードコードされており、片方だけ変更するとズレる恐れがあった)。
GENERIC_PROCESS_REASON = "no deterministic signal; needs LLM review"

# VirusTotal Public API の既定レート制限(4 req/分)を踏まえた、1サイクルあたりの
# 既定照会上限。config.yaml の triage.max_virustotal_lookups_per_cycle で上書きできる。
DEFAULT_MAX_VT_LOOKUPS_PER_CYCLE = 4
# ハッシュ評価結果のキャッシュ有効期間(秒)。同一バイナリを毎サイクル問い合わせないための猶予。
DEFAULT_VT_CACHE_TTL_SECONDS = 3600

_CACHE_MISS = object()
# プロセス単位のハッシュ→評価結果キャッシュ。ポーリングサイクルをまたいで保持する
# (build_digest はモジュールレベルのシングルトン的な使い方を想定しているため、
# キャッシュもモジュールレベルに置く。呼び出しはメインのポーリングスレッドのみなので
# ロックは不要)。
_VT_CACHE: dict[str, tuple[float, int | None]] = {}


def _vt_cache_get(sha256: str, ttl_seconds: float):
    entry = _VT_CACHE.get(sha256)
    if entry is None:
        return _CACHE_MISS
    ts, value = entry
    if time.time() - ts > ttl_seconds:
        return _CACHE_MISS
    return value


def _vt_cache_set(sha256: str, value: int | None) -> None:
    _VT_CACHE[sha256] = (time.time(), value)


EXPECTED_PARENTS = {
    "svchost.exe": {"services.exe"},
    "lsass.exe": {"wininit.exe"},
    "csrss.exe": {"smss.exe"},
    "services.exe": {"wininit.exe"},
    "winlogon.exe": {"smss.exe"},
}

# OS非依存の「システムディレクトリ」判定。image_pathの形状(先頭が`/`か`X:\`/`X:/`か)で
# WindowsパスかLinuxパスかを判別し、対応するプレフィックス群と比較する。
_WINDOWS_SYSTEM_DIR_PREFIXES = ("\\windows\\system32\\", "\\windows\\syswow64\\")
_LINUX_SYSTEM_DIR_PREFIXES = (
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/libexec/", "/usr/share/", "/opt/",
)
_DELETED_SUFFIX = " (deleted)"

# Linuxで正規のシェルやインタプリタを悪用する典型的なコマンドライン。パッケージの正規バイナリや
# 信頼済みパスでも、これに一致するプロセスは除外しない。
_LINUX_ABUSE_PATTERNS = tuple(re.compile(pattern, re.DOTALL) for pattern in (
    r"/dev/(tcp|udp)/\S",
    r"stratum\+(tcp|ssl)://",
    r"\bn(c|cat)\b[^|;]*\s-e\b",
    r"\b(curl|wget)\b[^;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b",
    r"socket\.socket\(.*(dup2|subprocess|pty)",
))

# triageの除外条件が受け入れる署名ステータス。Windowsは発行元がMicrosoftと判定できたもの、
# Linuxはdpkg所有(TrustedOther)であることをシステムディレクトリ配下という条件と併用する。
_TRUSTED_SIGNATURE_STATUSES = {"TrustedMicrosoft", "TrustedOther"}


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
    # GENERIC_PROCESS_REASON以外の実質的な根拠が一切無いプロセスのpid/image_path。
    # 「未署名で目立った異常も無いだけ」のプロセスに対してquarantine_file等の破壊的操作を
    # autonomy_level任せで自動実行させないための判定材料としてmain.py側から参照する
    # (P0-1: claude/pet等、実害の兆候が無い大きい未署名バイナリが手当たり次第
    # 誤検疫されていた根本原因への対処)。
    weak_evidence_pids: set[int] = field(default_factory=set)
    weak_evidence_image_paths: set[str] = field(default_factory=set)


def _is_kernel_thread(p: ProcessInfo) -> bool:
    """実行ファイルを持たないプロセス(Linuxのカーネルスレッド等、signature_status=NotApplicable)。
    署名検証の対象外であり、CheckFailedと違って検証に失敗したわけではないため、
    trust_signed_microsoft_system_binariesの設定に関わらず常にlow-riskとして除外する。
    (これを除外しないと、Linuxで常時大量に存在するカーネルスレッドが
    "no deterministic signal; needs LLM review" として毎回LLMに提示され続け、
    誤ってsuspend_process等のアクションを提案されるリスクが残る)
    """
    return p.signature_status.value == "NotApplicable"


def _is_trusted_system_binary(p: ProcessInfo) -> bool:
    """署名済み(TrustedMicrosoft/TrustedOther)かつ既知のシステムディレクトリ配下なら
    low-riskとして除外してよいと判定する。OS判定はimage_pathの形状で行う
    (先頭が`\\`か`X:\\`ならWindows、`/`ならLinuxのパスとみなす)。
    """
    if p.signature_status.value not in _TRUSTED_SIGNATURE_STATUSES:
        return False
    lower_path = p.image_path.lower()
    if lower_path.startswith("/"):
        return lower_path.startswith(_LINUX_SYSTEM_DIR_PREFIXES)
    return any(prefix in lower_path for prefix in _WINDOWS_SYSTEM_DIR_PREFIXES)


def _is_updated_system_binary(p: ProcessInfo, stat_fn=os.stat) -> bool:
    """パッケージの更新で実行中のファイルが置き換わったプロセスか(Linux)。

    更新後も古い実体で動き続けるプロセスのパスは`<パス> (deleted)`になり、センサーは所有パッケージを
    照合できずUnsignedと報告する。同じパスに、rootだけが書き換えられるrootのファイルがある場合に限り、
    更新によるものとみなす。
    """
    if not p.image_path.endswith(_DELETED_SUFFIX):
        return False
    path = p.image_path[: -len(_DELETED_SUFFIX)]
    if not path.startswith(_LINUX_SYSTEM_DIR_PREFIXES) or ".." in path:
        return False
    try:
        st = stat_fn(path)
    except OSError:
        return False
    return st.st_uid == 0 and not st.st_mode & 0o022


def _is_trusted_path(p: ProcessInfo, substrings: list[str]) -> bool:
    """ユーザーが明示的に許可したパス断片(config.yamlのtriage.trusted_path_substrings)に
    image_pathが一致するプロセスをlow-riskとして除外する。

    npmでグローバルインストールした開発ツール(例: claude-code)のネイティブバイナリは
    dpkg等のパッケージ管理下になくOS署名も無いため、_is_trusted_system_binaryでは
    救えず毎回LLM審査に回ってしまい、誤ってquarantine_fileされる恐れがある
    (実際にClaude Codeのバイナリが誤検疫され起動不能になった事例より追加)。
    署名の有無を問わず、パスそのものをユーザーが信頼した場合の抜け道として使う。
    """
    if not substrings:
        return False
    lower_path = p.image_path.lower()
    return any(s.lower() in lower_path for s in substrings)


def _check_parent_child_anomaly(p: ProcessInfo, by_pid: dict[int, ProcessInfo]) -> list[str]:
    # EXPECTED_PARENTS のキーはすべてWindowsプロセス名(*.exe)。Linuxのプロセス名
    # (/proc/[pid]/comm由来、拡張子なし)はここに一致しないため、この関数はLinuxでは
    # 自然にno-opになる(=明示的なOS分岐は不要)。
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


def _check_command_line(p: ProcessInfo, patterns: list[str]) -> list[str]:
    """難読化・エンコード・不可視ウィンドウ化等の兆候をプロセスのcommand_lineからも検知する。
    永続化エントリのcommandには既に同じpatternsを適用しているが(P2-1指摘)、
    プロセス側のcommand_line(Linuxは/proc/[pid]/cmdlineから取得済み)には
    一切マッチさせていなかったため、こちらにも同じ判定を通す。
    """
    if not p.command_line:
        return []
    lower_cmd = p.command_line.lower()
    matched = [pat for pat in patterns if pat.lower() in lower_cmd]
    if not matched:
        return []
    return [f"suspicious command_line pattern matched: {pat}" for pat in matched]


def _check_linux_abuse(p: ProcessInfo) -> list[str]:
    if not p.image_path.startswith("/"):
        return []
    return [
        f"suspicious command_line pattern matched: {pattern.pattern}"
        for pattern in _LINUX_ABUSE_PATTERNS
        if pattern.search(p.command_line)
    ]


def _vt_lookup(sha256: str, api_key: str) -> tuple[int | None, bool]:
    """VirusTotal Public API (無料枠) でハッシュ評価を取得する。
    戻り値は (malicious_count, rate_limited)。未設定/エラー時は (None, False)、
    429(レート制限)時は (None, True) を返し、呼び出し側はそのサイクル内の残り照会を
    即座に打ち切る材料にする。
    """
    try:
        resp = httpx.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": api_key},
            timeout=10.0,
        )
        if resp.status_code == 429:
            return None, True
        if resp.status_code != 200:
            return None, False
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0)), False
    except Exception:
        return None, False


def build_digest(
    snapshot: Snapshot,
    config: dict,
    vt_lookup_fn: Callable[[str, str], tuple[int | None, bool]] = _vt_lookup,
) -> TriageDigest:
    triage_cfg = config.get("triage", {})
    trust_signed = triage_cfg.get("trust_signed_microsoft_system_binaries", True)
    trusted_path_substrings = triage_cfg.get("trusted_path_substrings", [])
    patterns = triage_cfg.get("suspicious_command_line_patterns", [])
    vt_enabled = triage_cfg.get("enable_virustotal_lookup", True)
    vt_api_key = os.environ.get("VIRUSTOTAL_API_KEY", "") if vt_enabled else ""
    max_vt_lookups = triage_cfg.get("max_virustotal_lookups_per_cycle", DEFAULT_MAX_VT_LOOKUPS_PER_CYCLE)
    vt_cache_ttl = triage_cfg.get("virustotal_cache_ttl_seconds", DEFAULT_VT_CACHE_TTL_SECONDS)

    by_pid = {p.pid: p for p in snapshot.processes}

    suspicious_processes: list[ProcessFinding] = []
    low_risk_count = 0
    vt_lookups_used = 0
    vt_rate_limited = False
    weak_evidence_pids: set[int] = set()
    weak_evidence_image_paths: set[str] = set()

    for p in snapshot.processes:
        if _is_kernel_thread(p):
            low_risk_count += 1
            continue

        trusted = (
            (trust_signed and (_is_trusted_system_binary(p) or _is_updated_system_binary(p)))
            or _is_trusted_path(p, trusted_path_substrings)
        )
        abuse = _check_linux_abuse(p)
        if trusted and not abuse:
            low_risk_count += 1
            continue

        reasons = (
            _check_signature(p) + _check_parent_child_anomaly(p, by_pid) + _check_command_line(p, patterns) + abuse
        )
        vt_count = None
        # VT照会は「決定論シグナルで既に疑わしいと分かっているもの」だけに限定し、
        # 1サイクルあたりの照会数にも上限を設ける(VT Public APIの4req/分制限対策)。
        # まずキャッシュを見て、ヒットすればネットワークを叩かない。
        if reasons and vt_api_key and p.sha256:
            cached = _vt_cache_get(p.sha256, vt_cache_ttl)
            if cached is not _CACHE_MISS:
                vt_count = cached
            elif not vt_rate_limited and vt_lookups_used < max_vt_lookups:
                vt_lookups_used += 1
                vt_count, rate_limited = vt_lookup_fn(p.sha256, vt_api_key)
                _vt_cache_set(p.sha256, vt_count)
                if rate_limited:
                    vt_rate_limited = True
            if vt_count:
                reasons.append(f"virustotal: {vt_count} engines flagged this hash as malicious/suspicious")

        if not reasons:
            # 署名なしでも異常なしなら「保留」としてLLMに軽く見せる(除外しすぎない)
            reasons = [GENERIC_PROCESS_REASON]
        suspicious_processes.append(ProcessFinding(process=p, reasons=reasons, vt_malicious_count=vt_count))

        # 「実質的な根拠」の有無を判定する。signature_status=Unsigned/Invalid/CheckFailed
        # だけ(+GENERIC_PROCESS_REASON)は、devマシンでは大半の未パッケージ実行ファイルが
        # 該当してしまう極めて弱いシグナルであり、実際にclaude-codeの248MBバイナリや
        # 無関係な35MBバイナリ(pet)がこれだけを根拠に自動でquarantine_fileされる事故が
        # 起きた(P0-1)。parent-child異常・command_lineパターン一致・VT検知のような
        # 「行動based」の根拠が1つも無い場合だけをweak_evidenceとして記録し、
        # main.py側でquarantine_file等の自動実行を止める材料にする。
        # 正規のバイナリがコマンドラインだけで一致した場合も、文字列を含むだけの無害な実行があり得るため
        # 自動実行はさせない。
        if trusted or all(r == GENERIC_PROCESS_REASON or r.startswith("signature_status=") for r in reasons):
            weak_evidence_pids.add(p.pid)
            weak_evidence_image_paths.add(p.image_path.lower())

    suspicious_persistence: list[PersistenceFinding] = []
    for entry in snapshot.persistence:
        reasons = [pat for pat in patterns if pat.lower() in entry.command.lower()]
        suspicious_persistence.append(PersistenceFinding(entry=entry, reasons=reasons))

    return TriageDigest(
        suspicious_processes=suspicious_processes,
        suspicious_persistence=suspicious_persistence,
        low_risk_process_count=low_risk_count,
        network=snapshot.network,
        events=summarize_events(snapshot.events),
        weak_evidence_pids=weak_evidence_pids,
        weak_evidence_image_paths=weak_evidence_image_paths,
    )
