from __future__ import annotations

import time
import unittest
from unittest.mock import patch

from opencmail.config import DetectionConfig, PrefilterConfig
from opencmail.detector import DetectionResult
from opencmail.imap_client import MailItem
from opencmail.prefilter import Prefilter, analyze_mails


class SlowDetector:
    def __init__(self) -> None:
        self.detection_config = DetectionConfig(concurrent_workers=1, request_timeout=0)

    def detect_one(self, mail: MailItem) -> DetectionResult:
        time.sleep(0.3)
        return DetectionResult(
            uid=mail.uid,
            subject=mail.subject,
            sender=mail.sender,
            is_spam=True,
            confidence=1.0,
            reason="too late",
        )


class PrefilterDetectionTimeoutTest(unittest.TestCase):
    def test_analyze_mails_returns_timeout_result_when_detection_wave_stalls(self) -> None:
        mail = MailItem(
            uid="123",
            subject="stalled message",
            sender="sender@example.com",
            date="",
            body="needs llm",
        )
        prefilter = Prefilter(PrefilterConfig(trusted_senders=[], empty_body_as_spam=False))

        with patch("opencmail.prefilter.DETECTION_TIMEOUT_GRACE_SECONDS", 0):
            started = time.monotonic()
            results, newly_learned = analyze_mails([mail], prefilter, SlowDetector())  # type: ignore[arg-type]
            elapsed = time.monotonic() - started

        self.assertLess(elapsed, 0.2)
        self.assertEqual(newly_learned, [])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].uid, "123")
        self.assertFalse(results[0].is_spam)
        self.assertIn("未完成", results[0].reason)


if __name__ == "__main__":
    unittest.main()
