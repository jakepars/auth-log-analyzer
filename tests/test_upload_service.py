import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from werkzeug.datastructures import FileStorage

import upload_service
from upload_service import (
    UploadAnalysisError,
    analyze_uploaded_log,
)


class TestUploadService(unittest.TestCase):
    """Test secure uploaded-log analysis."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary_directory = TemporaryDirectory()
        cls.original_upload_folder = upload_service.UPLOAD_FOLDER

        upload_service.UPLOAD_FOLDER = (
                Path(cls.temporary_directory.name) / "uploads"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        upload_service.UPLOAD_FOLDER = cls.original_upload_folder
        cls.temporary_directory.cleanup()

    def test_valid_log_is_analyzed_and_deleted(self) -> None:
        log_text = "\n".join(
            [
                "2026-11-23T09:00:00|alex|203.0.113.50|FAIL",
                "2026-11-23T09:01:00|alex|203.0.113.50|FAIL",
                "2026-11-23T09:02:00|alex|203.0.113.50|FAIL",
                "2026-11-23T09:03:00|alex|203.0.113.50|FAIL",
                "2026-11-23T09:04:00|alex|203.0.113.50|FAIL",
            ]
        )

        uploaded_file = FileStorage(
            stream=BytesIO(log_text.encode("utf-8")),
            filename="authentication.log",
            content_type="text/plain",
        )

        analysis = analyze_uploaded_log(uploaded_file)

        self.assertEqual(analysis["record_count"], 5)
        self.assertEqual(analysis["alert_count"], 1)
        self.assertEqual(analysis["brute_force_count"], 1)
        self.assertEqual(analysis["password_spray_count"], 0)

        remaining_files = list(
            upload_service.UPLOAD_FOLDER.iterdir()
        )

        self.assertEqual(remaining_files, [])

    def test_unsupported_file_type_is_rejected(self) -> None:
        uploaded_file = FileStorage(
            stream=BytesIO(b"test data"),
            filename="authentication.csv",
            content_type="text/csv",
        )

        with self.assertRaises(UploadAnalysisError):
            analyze_uploaded_log(uploaded_file)


if __name__ == "__main__":
    unittest.main()