"""互換性不明の検査値の印がある Finding は確証にならない。印が無ければ今と同じ。"""
import pytest

from wscan.checkpoint import CheckpointState
from wscan.report import ReportGenerator
from wscan.sarif import SarifExporter
from wscan.scanners.base import Finding, finding_dedup_key_for, finding_dict_confirmed

MARK = {"compatibility": "unknown", "entry_id": "one", "version": 1, "set_id": "symbols", "revision": 3}


def finding(marked, **changes):
    values = {"check_type": "xss", "severity": "high", "url": "http://127.0.0.1/", "field_name": "q",
              "payload": "symbol-one", "evidence": "symbol", "timestamp": 1.0, **changes}
    if marked:
        values["evidence_details"] = {**values.get("evidence_details", {}), "payload_catalog": dict(MARK)}
    return Finding(**values)


@pytest.mark.parametrize("decisive", [{"dialog_confirmed": True, "dialog_message": "seen"},
                                      {"confidence": "confirmed"}])
def test_marked_finding_is_never_confirmed(decisive):
    found = finding(True, **decisive)
    for item in (found, Finding.from_dict(found.to_dict()),
                 Finding.from_dict({**found.to_dict(), "verification_state": "reproduced",
                                    "confidence": "confirmed", "dialog_confirmed": True})):
        assert (item.verified, item.verification_state) == (False, "assumed")
        assert item.confidence != "confirmed" and not item.dialog_confirmed
        assert item.evidence_details["payload_catalog"] == MARK
        assert not finding_dict_confirmed(item.to_dict())
    found.apply_verification("reproduced")
    assert not found.verified and "未確証" in found.verification_note
    assert found.dialog_message == decisive.get("dialog_message", "")


def test_marked_finding_keeps_negative_verification_results():
    found = finding(True)
    found.apply_verification("unreproduced", "not seen")
    assert (found.verification_state, found.verification_note) == ("unreproduced", "not seen")


def test_unmarked_finding_and_dedup_key_are_unchanged():
    found = finding(False, dialog_confirmed=True, confidence="confirmed")
    assert found.verified and found.dialog_confirmed and found.confidence == "confirmed"
    found.apply_verification("reproduced")
    assert found.verified and found.verification_note == ""
    assert found.to_dict()["evidence_details"] == {}
    assert finding_dedup_key_for(found) == finding_dedup_key_for(finding(True))


def test_mark_survives_a_checkpoint_round_trip():
    state = CheckpointState(target_url="http://127.0.0.1/", checks=["xss"],
                            findings=[finding(True).to_dict()])
    restored = Finding.from_dict(CheckpointState.from_dict(state.to_dict()).findings[0])
    assert restored.evidence_details["payload_catalog"] == MARK and not restored.verified


def test_reports_show_the_mark_only_when_present():
    report = ReportGenerator.__new__(ReportGenerator)
    marked = report._format_structured_evidence(finding(True))
    assert "Value Compatibility" in marked and "Payload Catalog" not in marked
    assert "Value Compatibility" not in report._format_structured_evidence(finding(False))
    report._t = lambda key, **_: key
    assert "not re-verified" not in marked
    assert "badge-assumed" not in report._verification_badges_html(finding(True))
    assert "badge-assumed" in report._verification_badges_html(finding(False))
    result = SarifExporter._finding_to_result(finding(True, confidence="confirmed").to_dict())
    assert result["level"] == "note" and result["properties"]["payload_catalog"] == MARK
    plain = SarifExporter._finding_to_result(finding(False).to_dict())
    assert "payload_catalog" not in plain["properties"]
