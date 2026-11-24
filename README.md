# Authentication Log Analyzer

A defensive cybersecurity tool written in Python that analyzes authentication
logs for suspicious login activity.

The analyzer currently detects:

- Brute-force attempts against a single user account
- Password-spraying attempts against multiple user accounts
- Invalid or malformed authentication log entries

## Why I Built This Project

I built this project to practice Python software development while exploring
how defensive security tools identify suspicious authentication patterns.

The project demonstrates:

- Authentication log parsing
- Input validation
- Time-window-based detection rules
- Command-line configuration
- JSON report generation
- Modular Python design
- Automated unit testing

## Project Structure

```text
auth-log-analyzer/
├── data/
│   └── auth.log
├── tests/
│   ├── test_detectors.py
│   └── test_log_parser.py
├── detectors.py
├── log_parser.py
├── main.py
├── reporter.py
├── README.md
└── .gitignore
```

## Authentication Log Format

Each log entry contains four fields separated by `|` characters:

```text
timestamp|username|source_ip|result
```

Example:

```text
2026-11-23T09:00:00|alex|203.0.113.50|FAIL
```

Valid results are `SUCCESS` and `FAIL`.

The included data uses IP address ranges reserved for documentation and
testing.

## Detection Rules

### Brute Force

A brute-force alert is generated when the same source IP address produces
five or more failed login attempts against the same username within five
minutes.

### Password Spraying

A password-spraying alert is generated when one source IP address produces
failed login attempts against five or more distinct usernames within five
minutes.

The thresholds and time window can be changed through command-line options.

## Running the Analyzer

Run the program from the project directory:

```powershell
.\.venv\Scripts\python.exe main.py
```

The program displays the parsed records and detected alerts. It also creates:

```text
reports/analysis_report.json
```

## Command-Line Options

View the available options:

```powershell
.\.venv\Scripts\python.exe main.py --help
```

Example with custom thresholds:

```powershell
.\.venv\Scripts\python.exe main.py --brute-threshold 4 --spray-threshold 4 --window-minutes 10
```

Analyze a different log:

```powershell
.\.venv\Scripts\python.exe main.py --log-file path\to\authentication.log
```

Choose a different report location:

```powershell
.\.venv\Scripts\python.exe main.py --report-file path\to\report.json
```

## Running the Tests

Run all automated tests from the project directory:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests cover:

- Valid log parsing
- Invalid IP-address handling
- Input normalization
- Brute-force detection
- Activity below the brute-force threshold
- Password-spraying detection
- Repeated attempts against one username

## Input Validation

Before a record is analyzed, the parser checks:

- The record contains exactly four fields
- The timestamp uses a valid ISO format
- The source IP address is valid
- The username is not empty
- The result is either `SUCCESS` or `FAIL`

Malformed records are skipped instead of causing the analyzer to crash.

## Limitations

This project uses simple detection heuristics and an in-memory dataset. A
production security system would need to consider:

- Distributed attacks from multiple IP addresses
- Shared IP addresses and proxy services
- Account lockout policies
- Time zones and clock differences
- Larger datasets and continuous log ingestion
- Alert deduplication and severity scoring

## Future Improvements

Possible additions include:

- Detection of successful logins following repeated failures
- Credential-stuffing detection
- Alert severity levels
- CSV and standard system-log support
- A web dashboard
- Integration with a SIEM platform