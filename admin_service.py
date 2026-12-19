from werkzeug.security import check_password_hash

from database import find_user, open_database, utc_now


def authenticate_admin(username: str, password: str) -> bool:
    """Check whether the supplied credentials belong to an administrator."""

    user = find_user(username.strip())

    if user is None:
        return False

    if user["role"] != "admin":
        return False

    return check_password_hash(user["password_hash"], password)


def get_dashboard_data() -> dict:
    """Load summary metrics, attempts, alerts, and active blocks."""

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

        summary_row = connection.execute(
            """
            SELECT
                COUNT(*) AS total_attempts,

                COALESCE(
                        SUM(
                                CASE
                                    WHEN result = 'SUCCESS' THEN 1
                                    ELSE 0
                                    END
                        ),
                        0
                ) AS successful_attempts,

                COALESCE(
                        SUM(
                                CASE
                                    WHEN result = 'FAIL' THEN 1
                                    ELSE 0
                                    END
                        ),
                        0
                ) AS failed_attempts,

                COALESCE(
                        SUM(
                                CASE
                                    WHEN result = 'BLOCKED' THEN 1
                                    ELSE 0
                                    END
                        ),
                        0
                ) AS blocked_attempts
            FROM login_attempts
            """
        ).fetchone()

        open_alerts = connection.execute(
            """
            SELECT COUNT(*)
            FROM alerts
            WHERE status = 'OPEN'
            """
        ).fetchone()[0]

        active_blocks = connection.execute(
            """
            SELECT COUNT(*)
            FROM blocks
            WHERE active = 1
              AND expires_at > ?
            """,
            (current_time,),
        ).fetchone()[0]

        attempt_rows = connection.execute(
            """
            SELECT
                id,
                attempted_at,
                username,
                source_ip,
                result,
                reason
            FROM login_attempts
            ORDER BY attempted_at DESC, id DESC
                LIMIT 50
            """
        ).fetchall()

        alert_rows = connection.execute(
            """
            SELECT
                id,
                created_at,
                alert_type,
                severity,
                source_ip,
                username,
                description,
                status,
                block_expires_at
            FROM alerts
            ORDER BY created_at DESC, id DESC
                LIMIT 30
            """
        ).fetchall()

        block_rows = connection.execute(
            """
            SELECT
                id,
                source_ip,
                reason,
                blocked_at,
                expires_at,
                active
            FROM blocks
            WHERE active = 1
              AND expires_at > ?
            ORDER BY expires_at DESC
            """,
            (current_time,),
        ).fetchall()

    summary = dict(summary_row)
    summary["open_alerts"] = int(open_alerts)
    summary["active_blocks"] = int(active_blocks)

    return {
        "summary": summary,
        "attempts": [dict(row) for row in attempt_rows],
        "alerts": [dict(row) for row in alert_rows],
        "blocks": [dict(row) for row in block_rows],
    }


def unblock_source(block_id: int) -> bool:
    """Deactivate a temporary source-IP block."""

    with open_database() as connection:
        cursor = connection.execute(
            """
            UPDATE blocks
            SET active = 0
            WHERE id = ?
              AND active = 1
            """,
            (block_id,),
        )

        return cursor.rowcount > 0


def resolve_alert(alert_id: int) -> bool:
    """Mark an open alert as resolved."""

    with open_database() as connection:
        cursor = connection.execute(
            """
            UPDATE alerts
            SET status = 'RESOLVED'
            WHERE id = ?
              AND status = 'OPEN'
            """,
            (alert_id,),
        )

        return cursor.rowcount > 0