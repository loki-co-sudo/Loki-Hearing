"""Windowsイベントログの生XMLをLLMに渡す前に構造化・要約する(P3-3)。

sensor_actuator/src/sensors/eventlog.rs のWindows実装は、EvtRenderで得たXML全文を
そのまま `EventLogEntry.summary` に詰めて返す(event_id=0, time_created=""の
プレースホルダ付き)。厳密なXMLパースをRust側で行うと実装コストが高いため、
「構造化抽出はLayer2側でxml.etreeを使って行う」という設計上の拡張ポイントに
沿ってここで実装する。EventID/TimeCreated/Providerと主要なEventDataだけを
抜き出すことで、LLMに渡すトークン量を大きく削減できる。

Linux実装(auditd/journalctl)は元々プレーンテキストの1行ログを返しており、
ここでのXML構造化の対象外(そのまま素通しする)。
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from schemas import EventLogEntry

_EVENT_XML_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
# 1イベントあたり要約に含めるEventData要素の上限(冗長なフィールドで肥大化させないため)。
_MAX_DATA_ITEMS = 8
# パースに失敗した場合のフォールバックとして残す生XMLの最大文字数。
_RAW_FALLBACK_MAX_CHARS = 2000


def _parse_event_xml(raw_xml: str) -> tuple[int | None, str | None, str]:
    """Windows Event Log XMLから (event_id, time_created, summary) を抽出する。
    パース失敗時は (None, None, 生XMLを切り詰めたもの) を返す(呼び出し側で
    フェイルセーフに使えるように、例外は投げない)。
    """
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return None, None, raw_xml[:_RAW_FALLBACK_MAX_CHARS]

    def find(path: str) -> ET.Element | None:
        return root.find(f"{_EVENT_XML_NS}System/{_EVENT_XML_NS}{path}")

    event_id = None
    eid_el = find("EventID")
    if eid_el is not None and eid_el.text and eid_el.text.strip().isdigit():
        event_id = int(eid_el.text.strip())

    time_created = None
    tc_el = find("TimeCreated")
    if tc_el is not None:
        time_created = tc_el.get("SystemTime")

    provider_el = find("Provider")
    provider_name = provider_el.get("Name") if provider_el is not None else None

    data_parts = []
    for data_el in root.findall(f"{_EVENT_XML_NS}EventData/{_EVENT_XML_NS}Data")[:_MAX_DATA_ITEMS]:
        name = data_el.get("Name", "")
        value = (data_el.text or "").strip()
        if name and value:
            data_parts.append(f"{name}={value}")

    summary_bits = [f"provider={provider_name}"] if provider_name else []
    summary_bits.extend(data_parts)
    summary = "; ".join(summary_bits) if summary_bits else raw_xml[:_RAW_FALLBACK_MAX_CHARS]

    return event_id, time_created, summary


def summarize_events(events: list[EventLogEntry]) -> list[EventLogEntry]:
    """RustのWindows実装が送ってくる「event_id=0, time_created=''でXML全文がsummary」な
    エントリだけを構造化要約に置き換える。既に構造化済み(将来Rust側が対応した場合)や
    Linux由来のプレーンテキスト行はそのまま通す。
    """
    summarized = []
    for e in events:
        looks_like_unparsed_xml = e.event_id == 0 and not e.time_created and e.summary.lstrip().startswith("<")
        if not looks_like_unparsed_xml:
            summarized.append(e)
            continue
        parsed_id, parsed_time, summary = _parse_event_xml(e.summary)
        summarized.append(
            EventLogEntry(
                event_id=parsed_id if parsed_id is not None else e.event_id,
                time_created=parsed_time or e.time_created,
                channel=e.channel,
                summary=summary,
            )
        )
    return summarized
