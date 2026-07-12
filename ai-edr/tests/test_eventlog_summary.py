"""eventlog_summary.summarize_events の単体テスト(P3-3)。

Windows Event Log XMLの構造化抽出(EventID/TimeCreated/Provider/EventDataの主要フィールド)
が正しく行われ、LLMに渡すトークン量が実際に削減されることを検証する。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

from eventlog_summary import summarize_events  # noqa: E402
from schemas import EventLogEntry  # noqa: E402

SAMPLE_EVENT_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" />
    <EventID>4688</EventID>
    <Version>2</Version>
    <Level>0</Level>
    <Task>13312</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2026-07-12T10:15:30.1234567Z" />
    <EventRecordID>123456</EventRecordID>
    <Correlation />
    <Execution ProcessID="4" ThreadID="8" />
    <Channel>Security</Channel>
    <Computer>WORKSTATION1</Computer>
    <Security />
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="SubjectUserName">SYSTEM</Data>
    <Data Name="NewProcessName">C:\\Users\\Public\\svchost.exe</Data>
    <Data Name="CommandLine">C:\\Users\\Public\\svchost.exe -k netsvcs</Data>
  </EventData>
</Event>"""


def _raw_entry(summary: str, channel: str = "Security") -> EventLogEntry:
    return EventLogEntry(event_id=0, time_created="", channel=channel, summary=summary)


class SummarizeEventsTest(unittest.TestCase):
    def test_valid_xml_is_structured_and_shrunk(self):
        entries = [_raw_entry(SAMPLE_EVENT_XML)]
        summarized = summarize_events(entries)
        self.assertEqual(len(summarized), 1)
        result = summarized[0]
        self.assertEqual(result.event_id, 4688)
        self.assertEqual(result.time_created, "2026-07-12T10:15:30.1234567Z")
        self.assertIn("Microsoft-Windows-Security-Auditing", result.summary)
        self.assertIn("NewProcessName=C:\\Users\\Public\\svchost.exe", result.summary)
        self.assertLess(len(result.summary), len(SAMPLE_EVENT_XML))

    def test_malformed_xml_falls_back_to_truncated_raw(self):
        entries = [_raw_entry("<Event><Broken")]
        summarized = summarize_events(entries)
        self.assertEqual(summarized[0].event_id, 0)
        self.assertEqual(summarized[0].summary, "<Event><Broken")

    def test_already_structured_entry_passes_through_unchanged(self):
        entry = EventLogEntry(event_id=4663, time_created="2026-07-12T00:00:00Z", channel="Security", summary="already parsed")
        summarized = summarize_events([entry])
        self.assertIs(summarized[0], entry)

    def test_plain_text_linux_log_line_passes_through_unchanged(self):
        entry = _raw_entry("type=SERVICE_START msg=audit(...): pid=1 uid=0 exe=/usr/sbin/sshd", channel="auditd")
        summarized = summarize_events([entry])
        self.assertIs(summarized[0], entry)


if __name__ == "__main__":
    unittest.main()
