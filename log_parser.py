from datetime import datetime
from ipaddress import ip_address as parse_ip_address
from pathlib import Path


def load_records(log_file: Path) -> list[dict]:
    """Read an authentication log and return its valid records."""

    log_text = log_file.read_text(encoding="utf-8")
    records = []

    for line_number, line in enumerate(log_text.splitlines(), start=1):
        fields = [field.strip() for field in line.split("|")]

        if len(fields) != 4:
            print(f"Skipping line {line_number}: expected 4 fields.")
            continue

        timestamp_text, username, ip_address, result = fields
        result = result.upper()

        try:
            timestamp = datetime.fromisoformat(timestamp_text)
            parse_ip_address(ip_address)
        except ValueError:
            print(
                f"Skipping line {line_number}: "
                f"invalid timestamp or IP address."
            )
            continue

        if not username:
            print(f"Skipping line {line_number}: username is empty.")
            continue

        if result not in {"SUCCESS", "FAIL"}:
            print(
                f"Skipping line {line_number}: "
                f"result must be SUCCESS or FAIL."
            )
            continue

        record = {
            "timestamp": timestamp,
            "username": username,
            "ip_address": ip_address,
            "result": result,
        }
        records.append(record)

    return records