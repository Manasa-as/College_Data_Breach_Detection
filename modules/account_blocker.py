
from datetime import datetime, timedelta

from database.db_connection import get_connection
from modules.risk_scorer import calculate_risk_score
from modules.notification_manager import create_notification
from config import Config


def block_user(user_id):
    """
    Block an account after repeated failed login attempts.
    Generate a security alert and administrator notification.
    """

    connection = get_connection()

    if connection is None:
        print("Account blocking failed: database unavailable.")
        return False

    cursor = None
    alert_id = None

    try:
        connection.start_transaction()
        cursor = connection.cursor(dictionary=True)

        # Retrieve and lock the user record.
        cursor.execute(
            """
            SELECT user_id, username, account_status
            FROM users
            WHERE user_id = %s
            FOR UPDATE
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if user is None:
            connection.rollback()
            print("Account blocking failed: user not found.")
            return False

        if user["account_status"] == "blocked":
            connection.rollback()
            print("Account is already blocked.")
            return False

        # Block the user account.
        cursor.execute(
            """
            UPDATE users
            SET account_status = 'blocked'
            WHERE user_id = %s
            """,
            (user_id,)
        )

        reason = "Five failed login attempts within five minutes."

        blocked_until = datetime.now() + timedelta(
            minutes=Config.LOCKOUT_MINUTES
        )

        # Insert or update the block record.
        cursor.execute(
            """
            INSERT INTO blocked_users
                (user_id, reason, blocked_at, blocked_until, is_active)
            VALUES (%s, %s, NOW(), %s, TRUE)
            ON DUPLICATE KEY UPDATE
                reason = VALUES(reason),
                blocked_at = NOW(),
                blocked_until = VALUES(blocked_until),
                is_active = TRUE
            """,
            (user_id, reason, blocked_until)
        )

        # Calculate the user's risk score.
        risk_result = calculate_risk_score([
            "repeated_failed_logins",
            "blocked_account_login"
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
        risk_reason = "; ".join(risk_result["reasons"])

        description = (
            f"Repeated failed login attempts detected for "
            f"{user['username']}. Account automatically blocked. "
            f"Risk score: {risk_score}/100."
        )

        # Create the security alert.
        cursor.execute(
            """
            INSERT INTO security_alerts
                (user_id, alert_type, severity, description,
                 alert_status, risk_score, risk_reason)
            VALUES (%s, %s, %s, %s, 'open', %s, %s)
            """,
            (
                user_id,
                "BRUTE_FORCE_ATTACK",
                severity,
                description,
                risk_score,
                risk_reason
            )
        )

        # Save the generated alert ID.
        alert_id = cursor.lastrowid

        # Commit account blocking and alert creation.
        connection.commit()

        print("Account blocked successfully.")
        print("Risk score:", risk_score)
        print("Risk level:", risk_level)
        print("Risk explanation:", risk_reason)

    except Exception as error:
        connection.rollback()
        print("Account blocking error:", error)
        return False

    finally:
        if cursor:
            cursor.close()

        connection.close()

    # Create administrator notification after successful commit.
    if alert_id is not None:
        notification_result = create_notification(alert_id)

        if notification_result["success"]:
            if notification_result.get("created"):
                print("Administrator notification created successfully.")
            else:
                print("Administrator notification already exists.")
        else:
            print(
                "Warning: Account blocked, but administrator "
                "notification could not be created."
            )

    return True


def check_account_status(user_id):
    """
    Check whether an account is blocked.
    Automatically reactivate it when its lockout period expires.

    Returns:
        'active'  - account can log in
        'blocked' - account is still blocked
        None      - database or account error
    """

    connection = get_connection()

    if connection is None:
        print("Account status check failed: database unavailable.")
        return None

    cursor = None

    try:
        connection.start_transaction()
        cursor = connection.cursor(dictionary=True)

        # Lock the user row during the status check.
        cursor.execute(
            """
            SELECT user_id, account_status
            FROM users
            WHERE user_id = %s
            FOR UPDATE
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if user is None:
            connection.rollback()
            return None

        if user["account_status"] != "blocked":
            connection.commit()
            return user["account_status"]

        # Retrieve the current block record.
        cursor.execute(
            """
            SELECT blocked_until, is_active
            FROM blocked_users
            WHERE user_id = %s
            FOR UPDATE
            """,
            (user_id,)
        )

        block_record = cursor.fetchone()

        # Do not reactivate if the block record is missing,
        # inactive, or has no expiry time.
        if (
            block_record is None
            or not block_record["is_active"]
            or block_record["blocked_until"] is None
        ):
            connection.commit()
            return "blocked"

        # Check whether the lockout period has expired.
        if datetime.now() >= block_record["blocked_until"]:

            cursor.execute(
                """
                UPDATE users
                SET account_status = 'active'
                WHERE user_id = %s
                """,
                (user_id,)
            )

            cursor.execute(
                """
                UPDATE blocked_users
                SET is_active = FALSE
                WHERE user_id = %s
                """,
                (user_id,)
            )

            connection.commit()

            print("Account lockout expired. Account reactivated.")

            return "active"

        connection.commit()
        return "blocked"

    except Exception as error:
        connection.rollback()
        print("Account status check error:", error)
        return None

    finally:
        if cursor:
            cursor.close()

        connection.close()
