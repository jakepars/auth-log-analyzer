from ipaddress import ip_address as parse_ip_address

from werkzeug.security import check_password_hash

from database import find_user, open_database, utc_now
from security_service import (
    evaluate_source,
    format_block_expiration,
    get_active_block,
)


def validate_source_ip(source_ip: str) -> str:
    """Validate and normalize a simulated IPv4 or IPv6 address."""

    try:
        return str(parse_ip_address(source_ip.strip()))
    except ValueError as error:
        raise ValueError(
            "Enter a valid IPv4 or IPv6 address."
        ) from error


def record_login_attempt(
        username: str,
        source_ip: str,
        result: str,
        reason: str,
) -> int:
    """Save an authentication attempt in the database."""

    with open_database() as connection:
        cursor = connection.execute(
            """
            INSERT INTO login_attempts (
                attempted_at,
                username,
                source_ip,
                result,
                reason
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                utc_now(),
                username,
                source_ip,
                result,
                reason,
            ),
        )

        return int(cursor.lastrowid)


def build_blocked_result(block: dict) -> dict:
    """Create the user-facing response for a blocked source."""

    expiration = format_block_expiration(block["expires_at"])

    return {
        "status": "error",
        "title": "Source temporarily blocked",
        "message": (
            f"This simulated source IP is blocked until "
            f"{expiration}. Reason: {block['reason']}."
        ),
    }


def process_failed_login(
        username: str,
        source_ip: str,
        reason: str,
) -> dict:
    """Record a failure and check whether it triggers a block."""

    record_login_attempt(
        username=username,
        source_ip=source_ip,
        result="FAIL",
        reason=reason,
    )

    new_block = evaluate_source(source_ip)

    if new_block is not None:
        return build_blocked_result(new_block)

    return {
        "status": "error",
        "title": "Login unsuccessful",
        "message": (
            "The username or password was incorrect. "
            "The failed attempt was recorded."
        ),
    }


def attempt_login(
        username: str,
        password: str,
        source_ip: str,
) -> dict:
    """Check fake credentials and enforce temporary source blocks."""

    username = username.strip()
    source_ip = validate_source_ip(source_ip)

    active_block = get_active_block(source_ip)

    if active_block is not None:
        record_login_attempt(
            username=username,
            source_ip=source_ip,
            result="BLOCKED",
            reason=active_block["reason"],
        )

        return build_blocked_result(active_block)

    user = find_user(username)

    if user is None or user["role"] != "user":
        return process_failed_login(
            username=username,
            source_ip=source_ip,
            reason="Unknown or unavailable user account",
        )

    if check_password_hash(user["password_hash"], password):
        record_login_attempt(
            username=user["username"],
            source_ip=source_ip,
            result="SUCCESS",
            reason="Credentials accepted",
        )

        return {
            "status": "success",
            "title": "Login successful",
            "message": (
                f"Welcome, {user['username']}. "
                "The successful attempt was recorded."
            ),
        }

    return process_failed_login(
        username=user["username"],
        source_ip=source_ip,
        reason="Incorrect password",
    )