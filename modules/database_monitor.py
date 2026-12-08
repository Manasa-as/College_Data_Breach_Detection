
"""
SecureCampus Database Activity Monitor

Records application activities, retrieves activity history,
generates activity summaries, evaluates user activity,
creates security alerts and administrator notifications.
"""

from database.db_connection import get_connection

from modules.threat_detector import evaluate_all_threats
from modules.risk_scorer import calculate_risk_score
from modules.notification_manager import create_notification


ALLOWED_ACTIVITY_TYPES = {
    "LOGIN",
    "LOGOUT",
    "DATA_ACCESS",
    "DATA_MODIFICATION",
    "UNAUTHORIZED_ACCESS",
    "SQL_INJECTION_ATTEMPT",
    "SECURITY_SCAN",
    "ACCOUNT_BLOCKED"
}

ALLOWED_STATUSES = {
    "success",
    "failed",
    "blocked"
}


THREAT_CONFIG = {
    "brute_force": {
        "alert_type": "BRUTE_FORCE_ATTACK",
        "risk_event": "repeated_failed_logins",
        "description": "Repeated failed login attempts detected."
    },
    "unauthorized_access": {
        "alert_type": "UNAUTHORIZED_ACCESS",
        "risk_event": "unauthorized_access",
        "description": "Repeated unauthorized access attempts detected."
    },
    "unusual_data_access": {
        "alert_type": "UNUSUAL_DATA_ACCESS",
        "risk_event": "unusual_data_access",
        "description": "Unusual data access activity detected."
    },
    "suspicious_modification": {
        "alert_type": "SUSPICIOUS_DATA_MODIFICATION",
        "risk_event": "suspicious_data_modification",
        "description": "Suspicious data modification activity detected."
    },
    "sql_injection": {
        "alert_type": "SQL_INJECTION_ATTEMPT",
        "risk_event": "sql_injection_attempt",
        "description": "A suspected SQL injection event was detected."
    }
}


def record_database_activity(
    user_id,
    activity_type,
    description,
    ip_address=None,
    status="success"
):
    """Record an application activity in activity_logs."""

    if activity_type not in ALLOWED_ACTIVITY_TYPES:
        print("Invalid activity type:", activity_type)
        return False

    if status not in ALLOWED_STATUSES:
        print("Invalid activity status:", status)
        return False

    connection = get_connection()

    if connection is None:
        print("Activity logging failed: database unavailable.")
        return False

    cursor = None

    try:
        cursor = connection.cursor()

        query = """
            INSERT INTO activity_logs
                (user_id, activity_type, description, ip_address, status)
            VALUES (%s, %s, %s, %s, %s)
        """

        cursor.execute(
            query,
            (
                user_id,
                activity_type,
                description,
                ip_address,
                status
            )
        )

        connection.commit()
        return True

    except Exception as error:
        connection.rollback()
        print("Activity logging error:", error)
        return False

    finally:
        if cursor:
            cursor.close()

        connection.close()


def get_recent_activities(limit=50):
    """Retrieve recent application activity records."""

    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 50

    limit = max(1, min(limit, 500))

    connection = get_connection()

    if connection is None:
        print("Activity retrieval failed: database unavailable.")
        return []

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        query = """
            SELECT
                al.log_id,
                al.user_id,
                u.username,
                al.activity_type,
                al.description,
                al.ip_address,
                al.status,
                al.created_at
            FROM activity_logs AS al
            LEFT JOIN users AS u
                ON al.user_id = u.user_id
            ORDER BY al.created_at DESC, al.log_id DESC
            LIMIT %s
        """

        cursor.execute(query, (limit,))
        return cursor.fetchall()

    except Exception as error:
        print("Activity retrieval error:", error)
        return []

    finally:
        if cursor:
            cursor.close()

        connection.close()


def get_activity_summary():
    """Return activity counts grouped by type and status."""

    connection = get_connection()

    if connection is None:
        return {
            "success": False,
            "total_activities": 0,
            "activity_types": [],
            "statuses": []
        }

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                activity_type,
                COUNT(*) AS total
            FROM activity_logs
            GROUP BY activity_type
            ORDER BY total DESC
        """)

        activity_types = cursor.fetchall()

        cursor.execute("""
            SELECT
                status,
                COUNT(*) AS total
            FROM activity_logs
            GROUP BY status
            ORDER BY total DESC
        """)

        statuses = cursor.fetchall()

        total_activities = sum(
            item["total"] for item in activity_types
        )

        return {
            "success": True,
            "total_activities": total_activities,
            "activity_types": activity_types,
            "statuses": statuses
        }

    except Exception as error:
        print("Activity summary error:", error)

        return {
            "success": False,
            "total_activities": 0,
            "activity_types": [],
            "statuses": []
        }

    finally:
        if cursor:
            cursor.close()

        connection.close()


def create_threat_alert(user_id, threat_name):
    """
    Create a security alert and administrator notification
    for a detected threat.

    Reuse an existing unresolved alert of the same type
    to avoid creating duplicate alerts.
    """

    threat_config = THREAT_CONFIG.get(threat_name)

    if threat_config is None:
        return {
            "success": False,
            "message": "Unsupported threat type."
        }

    connection = get_connection()

    if connection is None:
        return {
            "success": False,
            "message": "Database connection unavailable."
        }

    cursor = None
    alert_id = None
    created = False

    try:
        cursor = connection.cursor(dictionary=True)

        alert_type = threat_config["alert_type"]

        cursor.execute(
            """
            SELECT alert_id
            FROM security_alerts
            WHERE user_id = %s
              AND alert_type = %s
              AND alert_status IN ('open', 'investigating')
            ORDER BY alert_id DESC
            LIMIT 1
            """,
            (user_id, alert_type)
        )

        existing_alert = cursor.fetchone()

        if existing_alert:

            alert_id = existing_alert["alert_id"]

        else:

            risk_result = calculate_risk_score([
                threat_config["risk_event"]
            ])

            risk_score = risk_result["risk_score"]
            risk_level = risk_result["risk_level"]

            severity_mapping = {
                "low": "low",
                "moderate": "medium",
                "high": "high",
                "critical": "critical"
            }

            severity = severity_mapping[risk_level]

            risk_reason = "; ".join(
                risk_result["reasons"]
            )

            description = (
                f"{threat_config['description']} "
                f"User ID: {user_id}. "
                f"Risk score: {risk_score}/100."
            )

            cursor.execute(
                """
                INSERT INTO security_alerts
                    (
                        user_id,
                        alert_type,
                        severity,
                        description,
                        alert_status,
                        risk_score,
                        risk_reason
                    )
                VALUES (%s, %s, %s, %s, 'open', %s, %s)
                """,
                (
                    user_id,
                    alert_type,
                    severity,
                    description,
                    risk_score,
                    risk_reason
                )
            )

            alert_id = cursor.lastrowid
            created = True

        connection.commit()

    except Exception as error:
        connection.rollback()

        print("Threat alert creation failed:", repr(error))

        return {
            "success": False,
            "message": str(error)
        }

    finally:
        if cursor:
            cursor.close()

        connection.close()

    # Create notification only after the alert is committed.
    notification_result = create_notification(alert_id)

    if not notification_result.get("success"):
        print(
            "Warning: Alert saved, but notification creation failed:",
            notification_result.get("message")
        )

    return {
        "success": True,
        "alert_id": alert_id,
        "created": created,
        "notification_created": notification_result.get(
            "created", False
        ),
        "notification_success": notification_result.get(
            "success", False
        ),
        "message": (
            "Security alert and notification processed."
            if notification_result.get("success")
            else "Security alert saved, but notification failed."
        )
    }


def evaluate_user_activity(user_id):
    """
    Evaluate one user's recorded activities using all five
    threat detection rules.

    Generate security alerts and administrator notifications
    for detected threats.

    This function does not automatically block accounts.
    """

    if not user_id:
        return {
            "success": False,
            "message": "A valid user ID is required.",
            "threat_results": None,
            "generated_alerts": []
        }

    try:
        results = evaluate_all_threats(user_id)

        generated_alerts = []

        detected_threats = results.get(
            "detected_threats", []
        )

        for threat_name in detected_threats:

            alert_result = create_threat_alert(
                user_id,
                threat_name
            )

            generated_alerts.append({
                "threat": threat_name,
                **alert_result
            })

        return {
            "success": True,
            "message": "User activity evaluation completed.",
            "user_id": user_id,
            "threat_results": results,
            "generated_alerts": generated_alerts
        }

    except Exception as error:
        print("User activity evaluation error:", repr(error))

        return {
            "success": False,
            "message": "Threat evaluation failed.",
            "threat_results": None,
            "generated_alerts": []
        }

def create_system_threat_alert(threat_name="sql_injection"):
    """
    Create a system-level security alert for threats
    that cannot be associated with a specific user.

    Reuses unresolved alerts to prevent duplicates.
    Creates an administrator notification.
    """

    if threat_name != "sql_injection":
        return {
            "success": False,
            "message": "Unsupported system threat type."
        }

    threat_config = THREAT_CONFIG[threat_name]

    connection = get_connection()

    if connection is None:
        return {
            "success": False,
            "message": "Database connection unavailable."
        }

    cursor = None
    alert_id = None
    created = False

    try:
        cursor = connection.cursor(dictionary=True)

        alert_type = threat_config["alert_type"]

        # Check for an existing unresolved system-level alert.
        cursor.execute(
            """
            SELECT alert_id
            FROM security_alerts
            WHERE user_id IS NULL
              AND alert_type = %s
              AND alert_status IN ('open', 'investigating')
            ORDER BY alert_id DESC
            LIMIT 1
            """,
            (alert_type,)
        )

        existing_alert = cursor.fetchone()

        if existing_alert:

            alert_id = existing_alert["alert_id"]

        else:

            # Calculate risk using the existing risk-scoring engine.
            risk_result = calculate_risk_score([
                threat_config["risk_event"]
            ])

            risk_score = risk_result["risk_score"]
            risk_level = risk_result["risk_level"]

            severity_mapping = {
                "low": "low",
                "moderate": "medium",
                "high": "high",
                "critical": "critical"
            }

            severity = severity_mapping[risk_level]

            risk_reason = "; ".join(
                risk_result["reasons"]
            )

            description = (
                "System-level SQL injection attempt detected "
                "during login. The suspicious request was rejected. "
                f"Risk score: {risk_score}/100."
            )

            cursor.execute(
                """
                INSERT INTO security_alerts
                (
                    user_id,
                    alert_type,
                    severity,
                    description,
                    alert_status,
                    risk_score,
                    risk_reason
                )
                VALUES
                (
                    NULL,
                    %s,
                    %s,
                    %s,
                    'open',
                    %s,
                    %s
                )
                """,
                (
                    alert_type,
                    severity,
                    description,
                    risk_score,
                    risk_reason
                )
            )

            alert_id = cursor.lastrowid
            created = True

        connection.commit()

    except Exception as error:

        connection.rollback()

        print(
            "System threat alert creation failed:",
            repr(error)
        )

        return {
            "success": False,
            "message": "Unable to create system security alert."
        }

    finally:

        if cursor:
            cursor.close()

        connection.close()

    # Create or reuse the administrator notification.
    notification_result = create_notification(alert_id)

    return {
        "success": True,
        "alert_id": alert_id,
        "created": created,
        "notification_created": notification_result.get(
            "created", False
        ),
        "notification_success": notification_result.get(
            "success", False
        ),
        "message": (
            "System security alert processed."
            if notification_result.get("success")
            else "Alert saved, but notification creation failed."
        )
    }
