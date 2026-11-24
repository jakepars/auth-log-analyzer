import json
from datetime import datetime
from pathlib import Path
from typing import Any


def display_records(records: list[dict]) -> None:
    """Display every valid authentication record."""

    print("Authentication records:")

    for record in records:
        print(
            f"{record['timestamp']} "
            f"user={record['username']} "
            f"ip={record['ip_address']} "
            f"result={record['result']}"
        )


def display_alerts(alerts: list[dict]) -> None:
    """Display security alerts in a readable format."""

    print("\nSecurity alerts:")

    if not alerts:
        print("No suspicious authentication activity detected.")
        return

    for alert in alerts:
        if alert["alert_type"] == "BRUTE_FORCE":
            print(
                f"Possible brute-force activity: "
                f"{alert['ip_address']} failed to log in as "
                f"{alert['username']} "
                f"{alert['failed_attempts']} times "
                f"between {alert['window_start']} "
                f"and {alert['window_end']}."
            )

        elif alert["alert_type"] == "PASSWORD_SPRAY":
            usernames = ", ".join(alert["targeted_usernames"])

            print(
                f"Possible password spraying: "
                f"{alert['ip_address']} targeted "
                f"{len(alert['targeted_usernames'])} accounts "
                f"between {alert['window_start']} "
                f"and {alert['window_end']}. "
                f"Accounts: {usernames}."
            )


def save_json_report(
        source_log: Path,
        records: list[dict],
        alerts: list[dict],
        report_file: Path,
) -> Path:
    """Save the analysis results as a JSON report."""

    report = {
        "generated_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "source_log": str(source_log),
        "records_analyzed": len(records),
        "alert_count": len(alerts),
        "alerts": alerts,
    }

    report_file.parent.mkdir(parents=True, exist_ok=True)

    report_file.write_text(
        json.dumps(
            report,
            indent=4,
            default=convert_for_json,
        ),
        encoding="utf-8",
    )

    return report_file


def convert_for_json(value: Any) -> str:
    """Convert values such as datetime objects into JSON-safe text."""

    if isinstance(value, datetime):
        return value.isoformat()

    raise TypeError(
        f"Cannot convert {type(value).__name__} to JSON."
    )