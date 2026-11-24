import unittest
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from log_parser import load_records


class TestLogParser(unittest.TestCase):
    """Tests for reading and validating authentication logs."""

    def test_valid_record_is_loaded(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            log_file = Path(temporary_directory) / "test.log"

            log_file.write_text(
                "2026-11-23T09:00:00|alex|203.0.113.50|FAIL",
                encoding="utf-8",
            )

            records = load_records(log_file)

            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["username"], "alex")
            self.assertEqual(records[0]["ip_address"], "203.0.113.50")
            self.assertEqual(records[0]["result"], "FAIL")
            self.assertEqual(
                records[0]["timestamp"],
                datetime(2026, 11, 23, 9, 0),
            )

    def test_invalid_ip_address_is_skipped(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            log_file = Path(temporary_directory) / "test.log"

            log_file.write_text(
                "2026-11-23T09:00:00|alex|999.999.999.999|FAIL",
                encoding="utf-8",
            )

            records = load_records(log_file)

            self.assertEqual(records, [])

    def test_spaces_and_lowercase_result_are_normalized(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            log_file = Path(temporary_directory) / "test.log"

            log_file.write_text(
                "2026-11-23T09:00:00 | alex | 203.0.113.50 | fail",
                encoding="utf-8",
            )

            records = load_records(log_file)

            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["username"], "alex")
            self.assertEqual(records[0]["result"], "FAIL")


if __name__ == "__main__":
    unittest.main()