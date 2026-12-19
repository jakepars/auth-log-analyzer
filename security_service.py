from datetime import datetime, timedelta, timezone

from database import open_database, utc_now
from detectors import detect_brute_force, detect_password_spraying


DETECTION_WINDOW_MINUTES = 5
BRUTE_FORCE_THRESHOLD = 5
PASSWORD_SPRAY_THRESHOLD = 5

BRUTE_FORCE_BLOCK_MINUTES = 15
PASSWORD_SPRAY_BLOCK_MINUTES = 30


def get_active_block(source_ip: str) -> dict | None:
    """Return an active block for an IP, if one exists."""

    current_time = utc_now()

    with open_database() as connection:
        connection.execute(
            """
            UPDATE blocks
            SET active = 0
            WHERE active = 1
              AND expires_at <= ?
            """,
            (current_time,),
        )

        row = connection.execute(
            """
            SELECT
                id,
                source_ip,
                reason,
                blocked_at,
                expires_at,
                active
            FROM blocks
            WHERE source_ip = ?
              AND active = 1
              AND expires_at > ?
            """,
            (source_ip, current_time),
        ).fetchone()

    if row is None:
        return None

    return dict(row)


def load_recent_failures(source_ip: str) -> list[dict]:
    """Load recent failed attempts in the detector's record format."""

    current_time = datetime.now(timezone.utc)
    cutoff_time = current_time - timedelta(
        minutes=DETECTION_WINDOW_MINUTES
    )

    with open_database() as connection:
        rows = connection.execute(
            """
            SELECT
                attempted_at,
                username,
                source_ip,
                result
            FROM login_attempts
            WHERE source_ip = ?
              AND result = 'FAIL'
              AND attempted_at >= ?
            ORDER BY attempted_at ASC, id ASC
            """,
            (
                source_ip,
                cutoff_time.isoformat(timespec="seconds"),
            ),
        ).fetchall()

    return [
        {
            "timestamp": datetime.fromisoformat(row["attempted_at"]),
            "username": row["username"],
            "ip_address": row["source_ip"],
            "result": row["result"],
        }
        for row in rows
    ]


def evaluate_source(source_ip: str) -> dict | None:
    """Run detection rules against an IP's recent failures."""

    records = load_recent_failures(source_ip)

    password_spray_alerts = detect_password_spraying(
        records,
        username_threshold=PASSWORD_SPRAY_THRESHOLD,
        window_minutes=DETECTION_WINDOW_MINUTES,
    )

    if password_spray_alerts:
        alert = password_spray_alerts[0]
        usernames = ", ".join(alert["targeted_usernames"])

        description = (
            f"Source {source_ip} failed against "
            f"{len(alert['targeted_usernames'])} distinct accounts: "
            f"{usernames}."
        )

        return create_security_response(
            alert_type="PASSWORD_SPRAY",
            severity="CRITICAL",
            source_ip=source_ip,
            username=None,
            description=description,
            block_minutes=PASSWORD_SPRAY_BLOCK_MINUTES,
        )

    brute_force_alerts = detect_brute_force(
        records,
        threshold=BRUTE_FORCE_THRESHOLD,
        window_minutes=DETECTION_WINDOW_MINUTES,
    )

    if brute_force_alerts:
        alert = brute_force_alerts[0]

        description = (
            f"Source {source_ip} failed to authenticate as "
            f"{alert['username']} "
            f"{alert['failed_attempts']} times."
        )

        return create_security_response(
            alert_type="BRUTE_FORCE",
            severity="HIGH",
            source_ip=source_ip,
            username=alert["username"],
            description=description,
            block_minutes=BRUTE_FORCE_BLOCK_MINUTES,
        )

    return None


def create_security_response(
        alert_type: str,
        severity: str,
        source_ip: str,
        username: str | None,
        description: str,
        block_minutes: int,
) -> dict:
    """Create an alert and temporarily block its source IP."""

    blocked_at = datetime.now(timezone.utc)
    expires_at = blocked_at + timedelta(minutes=block_minutes)

    blocked_at_text = blocked_at.isoformat(timespec="seconds")
    expires_at_text = expires_at.isoformat(timespec="seconds")

    if alert_type == "PASSWORD_SPRAY":
        reason = "Password-spraying activity detected"
    else:
        reason = "Brute-force activity detected"

    with open_database() as connection:
        connection.execute(
            """
            INSERT INTO alerts (
                created_at,
                alert_type,
                severity,
                source_ip,
                username,
                description,
                status,
                block_expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?)
            """,
            (
                blocked_at_text,
                alert_type,
                severity,
                source_ip,
                username,
                description,
                expires_at_text,
            ),
        )

        connection.execute(
            """
            INSERT INTO blocks (
                source_ip,
                reason,
                blocked_at,
                expires_at,
                active
            )
            VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(source_ip) DO UPDATE SET
                reason = excluded.reason,
                                              blocked_at = excluded.blocked_at,
                                              expires_at = excluded.expires_at,
                                              active = 1
            """,
            (
                source_ip,
                reason,
                blocked_at_text,
                expires_at_text,
            ),
        )

    return {
        "source_ip": source_ip,
        "reason": reason,
        "blocked_at": blocked_at_text,
        "expires_at": expires_at_text,
        "alert_type": alert_type,
    }


def format_block_expiration(expires_at: str) -> str:
    """Format a stored UTC expiration time for display."""

    expiration = datetime.fromisoformat(expires_at)

    return expiration.strftime("%Y-%m-%d %H:%M:%S UTC")