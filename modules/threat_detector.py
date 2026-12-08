
"""
SecureCampus Advanced Threat Detection Engine

Detects suspicious activities recorded in activity_logs.
"""

from database.db_connection import get_connection


# Initial detection thresholds.
FAILED_LOGIN_LIMIT = 5
UNAUTHORIZED_ACCESS_LIMIT = 3
UNUSUAL_DATA_ACCESS_LIMIT = 20
SUSPICIOUS_MODIFICATION_LIMIT = 5

FAILED_LOGIN_WINDOW = 5
UNAUTHORIZED_ACCESS_WINDOW = 10
DATA_ACCESS_WINDOW = 5
MODIFICATION_WINDOW = 10
SQL_INJECTION_WINDOW = 10


def count_recent_events(
    user_id,
    activity_type,
    statuses,
    window_minutes
):
    """
    Count matching activity events for a user
    within a specified time window.
    """

    if not statuses:
        return 0

    connection = get_connection()

    if connection is None:
        print("Threat detection failed: database unavailable.")
        return 0

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        placeholders = ", ".join(["%s"] * len(statuses))

        query = f"""
            SELECT COUNT(*) AS event_count
            FROM activity_logs
            WHERE user_id = %s
              AND activity_type = %s
              AND status IN ({placeholders})
              AND created_at >=
                  DATE_SUB(NOW(), INTERVAL %s MINUTE)
        """

        values = (
            user_id,
            activity_type,
            *statuses,
            window_minutes
        )

        cursor.execute(query, values)

        result = cursor.fetchone()

        return result["event_count"]

    except Exception as error:
        print("Threat detection error:", error)
        return 0

    finally:
        if cursor:
            cursor.close()

        connection.close()


def detect_repeated_failed_logins(user_id):
    """Detect five or more failed login attempts in five minutes."""

    failed_count = count_recent_events(
        user_id,
        "LOGIN",
        ("failed",),
        FAILED_LOGIN_WINDOW
    )

    print("Failed login attempts:", failed_count)

    if failed_count >= FAILED_LOGIN_LIMIT:
        print("WARNING: Brute-force attack detected!")
        return True

    return False


def detect_unauthorized_access(user_id):
    """Detect repeated denied access attempts."""

    event_count = count_recent_events(
        user_id,
        "UNAUTHORIZED_ACCESS",
        ("failed", "blocked"),
        UNAUTHORIZED_ACCESS_WINDOW
    )

    print("Unauthorized access attempts:", event_count)

    if event_count >= UNAUTHORIZED_ACCESS_LIMIT:
        print("WARNING: Repeated unauthorized access detected!")
        return True

    return False


def detect_unusual_data_access(user_id):
    """Detect unusually high successful data-access activity."""

    event_count = count_recent_events(
        user_id,
        "DATA_ACCESS",
        ("success",),
        DATA_ACCESS_WINDOW
    )

    print("Recent data-access events:", event_count)

    if event_count >= UNUSUAL_DATA_ACCESS_LIMIT:
        print("WARNING: Unusual data access detected!")
        return True

    return False


def detect_suspicious_modifications(user_id):
    """Detect repeated successful data modifications."""

    event_count = count_recent_events(
        user_id,
        "DATA_MODIFICATION",
        ("success",),
        MODIFICATION_WINDOW
    )

    print("Recent data modifications:", event_count)

    if event_count >= SUSPICIOUS_MODIFICATION_LIMIT:
        print("WARNING: Suspicious data modifications detected!")
        return True

    return False


def detect_sql_injection_attempt(user_id):
    """
    Detect suspected SQL injection events already
    identified and recorded by the application.
    """

    event_count = count_recent_events(
        user_id,
        "SQL_INJECTION_ATTEMPT",
        ("failed", "blocked"),
        SQL_INJECTION_WINDOW
    )

    print("Suspected SQL injection events:", event_count)

    if event_count >= 1:
        print("WARNING: Suspected SQL injection attempt detected!")
        return True

    return False


def evaluate_all_threats(user_id):
    """
    Run all detection rules for a particular user.
    Return a dictionary containing detection results.
    """

    results = {
        "brute_force": detect_repeated_failed_logins(user_id),
        "unauthorized_access": detect_unauthorized_access(user_id),
        "unusual_data_access": detect_unusual_data_access(user_id),
        "suspicious_modification": detect_suspicious_modifications(user_id),
        "sql_injection": detect_sql_injection_attempt(user_id)
    }

    detected_threats = [
        threat
        for threat, detected in results.items()
        if detected
    ]

    results["detected_threats"] = detected_threats
    results["threat_detected"] = bool(detected_threats)

    return results
