from datetime import timedelta


def detect_brute_force(
        records: list[dict],
        threshold: int = 5,
        window_minutes: int = 5,
) -> list[dict]:
    """Find repeated failures against one account from one IP address."""

    failed_times_by_account = {}

    for record in records:
        if record["result"] == "FAIL":
            key = (record["ip_address"], record["username"])

            failed_times_by_account.setdefault(key, []).append(
                record["timestamp"]
            )

    alerts = []
    window = timedelta(minutes=window_minutes)

    for (ip_address, username), times in failed_times_by_account.items():
        times.sort()

        for start_index, start_time in enumerate(times):
            end_time = start_time + window
            attempts_in_window = 0

            for attempt_time in times[start_index:]:
                if attempt_time <= end_time:
                    attempts_in_window += 1
                else:
                    break

            if attempts_in_window >= threshold:
                alerts.append(
                    {
                        "alert_type": "BRUTE_FORCE",
                        "ip_address": ip_address,
                        "username": username,
                        "failed_attempts": attempts_in_window,
                        "window_start": start_time,
                        "window_end": end_time,
                    }
                )
                break

    return alerts


def detect_password_spraying(
        records: list[dict],
        username_threshold: int = 5,
        window_minutes: int = 5,
) -> list[dict]:
    """Find one IP address failing against several different accounts."""

    failed_attempts_by_ip = {}

    for record in records:
        if record["result"] == "FAIL":
            ip_address = record["ip_address"]

            failed_attempts_by_ip.setdefault(ip_address, []).append(
                (record["timestamp"], record["username"])
            )

    alerts = []
    window = timedelta(minutes=window_minutes)

    for ip_address, attempts in failed_attempts_by_ip.items():
        attempts.sort(key=lambda attempt: attempt[0])

        for start_index, (start_time, _) in enumerate(attempts):
            end_time = start_time + window
            targeted_usernames = set()

            for attempt_time, username in attempts[start_index:]:
                if attempt_time <= end_time:
                    targeted_usernames.add(username)
                else:
                    break

            if len(targeted_usernames) >= username_threshold:
                alerts.append(
                    {
                        "alert_type": "PASSWORD_SPRAY",
                        "ip_address": ip_address,
                        "targeted_usernames": sorted(targeted_usernames),
                        "window_start": start_time,
                        "window_end": end_time,
                    }
                )
                break

    return alerts