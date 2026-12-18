import unittest

from api import RecordTriageResult, _build_timeline
from schemas import ArtifactRecord, IOCBundle, TriageVerdict


def _result(record_id, metadata, verdict="GREEN"):
    record = ArtifactRecord(
        record_id=record_id,
        source_path="synthetic_apk_scam_messy.log",
        artifact_type="text",
        sha256="0" * 64,
        ingested_at_utc="2026-01-01T00:00:00.000000Z",
        ingested_at_ist="2026-01-01T05:30:00.000000+05:30",
        size_bytes=1,
        metadata=metadata,
    )
    return RecordTriageResult(
        record=record,
        iocs=IOCBundle(),
        verdict=TriageVerdict(
            record_id=record_id,
            verdict=verdict,
            confidence=0.5,
            reason="synthetic timeline test",
        ),
    )


class TimelineProjectionTests(unittest.TestCase):
    def test_orders_observed_events_and_flags_unplaced_rows(self):
        results = [
            _result("rec_missing", {"timestamp_utc": None, "raw_timestamp": None}),
            _result(
                "rec_late",
                {
                    "timestamp_utc": "2024-01-15T10:02:00.000000Z",
                    "timestamp_ist": "2024-01-15T15:32:00.000000+05:30",
                },
                verdict="RED",
            ),
            _result(
                "rec_anomaly",
                {
                    "timestamp_utc": "1970-01-01T00:00:00.000000Z",
                    "timestamp_ist": "1970-01-01T05:30:00.000000+05:30",
                    "time_anomaly": True,
                    "flags": ["TIME_ANOMALY"],
                },
            ),
            _result(
                "rec_early",
                {
                    "timestamp_utc": "2024-01-15T10:00:00.000000Z",
                    "timestamp_ist": "2024-01-15T15:30:00.000000+05:30",
                },
                verdict="YELLOW",
            ),
        ]

        timeline = _build_timeline(results)
        self.assertEqual(
            [event.record_id for event in timeline],
            ["rec_early", "rec_late", "rec_missing", "rec_anomaly"],
        )
        self.assertEqual(timeline[0].sort_status, "ORDERED")
        self.assertEqual(timeline[1].sort_status, "ORDERED")
        self.assertTrue(timeline[2].missing_timestamp)
        self.assertEqual(timeline[2].sort_status, "UNORDERED / NO_TS")
        self.assertTrue(timeline[3].time_anomaly)
        self.assertEqual(timeline[3].sort_status, "UNORDERED / TIME_ANOMALY")
        self.assertTrue(all(event.timestamp_source == "device_log" for event in timeline))


if __name__ == "__main__":
    unittest.main()
