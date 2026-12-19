from pathlib import Path
from uuid import uuid4

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from detectors import detect_brute_force, detect_password_spraying
from log_parser import load_records


PROJECT_FOLDER = Path(__file__).parent
UPLOAD_FOLDER = PROJECT_FOLDER / "uploads"
ALLOWED_EXTENSIONS = {".log", ".txt"}


class UploadAnalysisError(Exception):
    """Raised when an uploaded log cannot be safely analyzed."""


def analyze_uploaded_log(uploaded_file: FileStorage) -> dict:
    """Temporarily save, analyze, and delete an uploaded log."""

    if not uploaded_file or not uploaded_file.filename:
        raise UploadAnalysisError("Select a log file to analyze.")

    original_filename = uploaded_file.filename
    safe_filename = secure_filename(original_filename)

    if not safe_filename:
        raise UploadAnalysisError("The uploaded filename was invalid.")

    extension = Path(safe_filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise UploadAnalysisError(
            "Only .log and .txt files can be analyzed."
        )

    UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

    temporary_name = f"{uuid4().hex}_{safe_filename}"
    temporary_path = UPLOAD_FOLDER / temporary_name

    try:
        uploaded_file.save(temporary_path)
        records = load_records(temporary_path)
    except UnicodeDecodeError as error:
        raise UploadAnalysisError(
            "The file must contain UTF-8 text."
        ) from error
    except OSError as error:
        raise UploadAnalysisError(
            "The uploaded file could not be read."
        ) from error
    finally:
        temporary_path.unlink(missing_ok=True)

    brute_force_alerts = detect_brute_force(records)
    password_spray_alerts = detect_password_spraying(records)

    alerts = brute_force_alerts + password_spray_alerts

    return {
        "filename": original_filename,
        "record_count": len(records),
        "alert_count": len(alerts),
        "brute_force_count": len(brute_force_alerts),
        "password_spray_count": len(password_spray_alerts),
        "alerts": alerts,
        "records_preview": records[:100],
    }