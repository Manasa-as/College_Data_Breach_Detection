
import sys
from pathlib import Path
import uuid

# Add the main project folder to Python's import path.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from werkzeug.security import generate_password_hash
from database.db_connection import get_connection
from modules.account_blocker import block_user


def test_account_blocker_risk():

    username = "risk_test_" + uuid.uuid4().hex[:8]
    connection = get_connection()

    if connection is None:
        print("Database connection failed.")
        return

    cursor = None
    user_id = None

    try:
        cursor = connection.cursor(dictionary=True)

        # Create a temporary test account.
        cursor.execute(
            """
            INSERT INTO users
                (username, password_hash, role, account_status)
            VALUES (%s, %s, 'student', 'active')
            """,
            (username, generate_password_hash("Temporary@Test123"))
        )

        user_id = cursor.lastrowid
        connection.commit()

        print("Temporary test account created:", username)

        # Test account blocking and notification integration.
        result = block_user(user_id)

        if not result:
            raise AssertionError("Account blocking failed.")

        # Verify account status and security alert.
        cursor.execute(
            """
            SELECT
                u.account_status,
                a.alert_id,
                a.alert_type,
                a.severity,
                a.risk_score,
                a.risk_reason
            FROM users u
            JOIN security_alerts a
                ON u.user_id = a.user_id
            WHERE u.user_id = %s
            ORDER BY a.alert_id DESC
            LIMIT 1
            """,
            (user_id,)
        )

        alert = cursor.fetchone()

        assert alert is not None
        assert alert["account_status"] == "blocked"
        assert alert["risk_score"] == 60
        assert alert["severity"] == "high"
        assert alert["alert_type"] == "BRUTE_FORCE_ATTACK"

        # Verify administrator notification.
        cursor.execute(
            """
            SELECT notification_id, is_read
            FROM admin_notifications
            WHERE alert_id = %s
            """,
            (alert["alert_id"],)
        )

        notification = cursor.fetchone()

        assert notification is not None, (
            "Administrator notification was not created."
        )
        assert notification["is_read"] == 0

        print("\nDatabase verification successful!")
        print("Account status:", alert["account_status"])
        print("Alert ID:", alert["alert_id"])
        print("Alert type:", alert["alert_type"])
        print("Severity:", alert["severity"])
        print("Risk score:", alert["risk_score"])
        print("Risk explanation:", alert["risk_reason"])
        print("Notification ID:", notification["notification_id"])
        print("Notification unread:", notification["is_read"])

        print("\nACCOUNT BLOCKING AND NOTIFICATION TEST PASSED!")

    except Exception as error:
        connection.rollback()
        print("Test failed:", error)
        raise

    finally:
        # Remove only records belonging to this temporary test user.
        if cursor:
            if user_id is not None:

                # Delete child notification records first.
                cursor.execute(
                    """
                    DELETE FROM admin_notifications
                    WHERE alert_id IN (
                        SELECT alert_id
                        FROM security_alerts
                        WHERE user_id = %s
                    )
                    """,
                    (user_id,)
                )

                # Delete the temporary security alerts.
                cursor.execute(
                    """
                    DELETE FROM security_alerts
                    WHERE user_id = %s
                    """,
                    (user_id,)
                )

                # Delete remaining temporary records.
                cursor.execute(
                    "DELETE FROM activity_logs WHERE user_id = %s",
                    (user_id,)
                )

                cursor.execute(
                    "DELETE FROM blocked_users WHERE user_id = %s",
                    (user_id,)
                )

                cursor.execute(
                    "DELETE FROM students WHERE user_id = %s",
                    (user_id,)
                )

                cursor.execute(
                    "DELETE FROM faculty WHERE user_id = %s",
                    (user_id,)
                )

                cursor.execute(
                    "DELETE FROM users WHERE user_id = %s",
                    (user_id,)
                )

                connection.commit()
                print("\nTemporary test data cleaned up.")

            cursor.close()

        connection.close()


if __name__ == "__main__":
    test_account_blocker_risk()
