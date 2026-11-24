import argparse
from pathlib import Path

from detectors import detect_brute_force, detect_password_spraying
from log_parser import load_records
from reporter import display_alerts, display_records, save_json_report


def positive_integer(value: str) -> int:
    """Convert command-line input into an integer greater than zero."""

    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"{value} is not a whole number."
        ) from error

    if number < 1:
        raise argparse.ArgumentTypeError(
            "The value must be at least 1."
        )

    return number


def parse_arguments() -> argparse.Namespace:
    """Read the options supplied when the program is started."""

    project_folder = Path(__file__).parent

    parser = argparse.ArgumentParser(
        description=(
            "Analyze authentication logs for brute-force "
            "and password-spraying activity."
        )
    )

    parser.add_argument(
        "--log-file",
        type=Path,
        default=project_folder / "data" / "auth.log",
        help="Authentication log file to analyze.",
    )

    parser.add_argument(
        "--report-file",
        type=Path,
        default=project_folder / "reports" / "analysis_report.json",
        help="Location where the JSON report will be saved.",
    )

    parser.add_argument(
        "--brute-threshold",
        type=positive_integer,
        default=5,
        help="Failures required for a brute-force alert.",
    )

    parser.add_argument(
        "--spray-threshold",
        type=positive_integer,
        default=5,
        help="Different accounts required for a password-spray alert.",
    )

    parser.add_argument(
        "--window-minutes",
        type=positive_integer,
        default=5,
        help="Detection time window in minutes.",
    )

    return parser.parse_args()


def main() -> int:
    """Run the authentication log analyzer."""

    args = parse_arguments()

    try:
        records = load_records(args.log_file)
    except FileNotFoundError:
        print(f"Error: log file was not found: {args.log_file}")
        return 1
    except PermissionError:
        print(f"Error: permission denied: {args.log_file}")
        return 1

    brute_force_alerts = detect_brute_force(
        records,
        threshold=args.brute_threshold,
        window_minutes=args.window_minutes,
    )

    password_spray_alerts = detect_password_spraying(
        records,
        username_threshold=args.spray_threshold,
        window_minutes=args.window_minutes,
    )

    alerts = brute_force_alerts + password_spray_alerts

    display_records(records)
    display_alerts(alerts)

    try:
        report_file = save_json_report(
            source_log=args.log_file,
            records=records,
            alerts=alerts,
            report_file=args.report_file,
        )
    except OSError as error:
        print(f"\nError: could not save the report: {error}")
        return 1

    print(f"\nJSON report saved to: {report_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())