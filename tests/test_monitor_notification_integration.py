
"""
SecureCampus Threat and Notification Integration Test

Tests:
1. Failed login activity recording.
2. Brute-force threat detection.
3. Security alert generation.
4. Administrator notification creation.
5. Temporary test data cleanup.
"""

import sys
from pathlib import Path
import uuid

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from werkzeug.security import generate_password_hash

from database.db_connection import get_connection

from modules.database_monitor import (
    record_database_activity,
    evaluate_user_activity
)


def run_test():

    connection = get_connection()

    if connection is None:
        print("TEST FAILED: Database connection unavailable.")
        return

    cursor = None
    user_id = None

    try:
        cursor = connection.cursor(dictionary=True)

        # STEP 1: Create a temporary test user.

        username = "monitor_test_" + uuid.uuid4().hex[:8]

        cursor.execute(
            """
            INSERT INTO users
                (username, password_hash, role, account_status)
            VALUES (%s, %s, 'student', 'active')
            """,
            (
                username,
                generate_password_hash("Temporary@Test123")
            )
        )

        user_id = cursor.lastrowid
        connection.commit()

        print("Temporary test user created:", username)
        print("Temporary user ID:", user_id)

        # STEP 2: Record five failed login attempts.

        for attempt in range(5):

            result = record_database_activity(
                user_id=user_id,
                activity_type="LOGIN",
                description="Temporary failed login test.",
                status="failed"
            )

            assert result is True, (
                f"Failed to record attempt {attempt + 1}"
            )

        print("\nFive failed login activities recorded.")

        # STEP 3: Evaluate user activity.

        evaluation = evaluate_user_activity(user_id)

        print("\nComplete evaluation result:")
        print(evaluation)

        assert evaluation["success"] is True, (
            "User activity evaluation failed."
        )

        assert evaluation["threat_results"]["brute_force"] is True, (
            "Brute-force threat was not detected."
        )

        print("\nTEST PASSED: Brute-force threat detected.")

        # STEP 4: Verify alert-generation result.

        generated_alerts = evaluation.get(
            "generated_alerts", []
        )

        print("\nGenerated alert results:")

        for item in generated_alerts:
            print(item)

        brute_force_result = next(
            (
                item for item in generated_alerts
                if item.get("threat") == "brute_force"
            ),
            None
        )

        assert brute_force_result is not None, (
            "No alert-generation result returned for brute force."
        )

        assert brute_force_result.get("success") is True, (
            "Alert generation failed: "
            + str(brute_force_result)
        )

        alert_id = brute_force_result.get("alert_id")

        assert alert_id is not None, (
            "Alert ID was not returned."
        )

        print("\nTEST PASSED: Alert generation succeeded.")
        print("Returned alert ID:", alert_id)

        # STEP 5: Verify security alert in MySQL.

        connection.commit()

        cursor.execute(
            """
            SELECT
                alert_id,
                alert_type,
                severity,
                risk_score,
                risk_reason,
                alert_status
            FROM security_alerts
            WHERE alert_id = %s
              AND user_id = %s
            """,
            (alert_id, user_id)
        )

        alert = cursor.fetchone()

        assert alert is not None, (
            "Security alert was not found in the database."
        )

        print("\nSecurity alert verified.")
        print("Alert ID:", alert["alert_id"])
        print("Alert type:", alert["alert_type"])
        print("Severity:", alert["severity"])
        print("Risk score:", alert["risk_score"])
        print("Risk explanation:", alert["risk_reason"])
        print("Alert status:", alert["alert_status"])

        assert alert["alert_type"] == "BRUTE_FORCE_ATTACK"

        # STEP 6: Verify administrator notification.

        cursor.execute(
            """
            SELECT
                notification_id,
                alert_id,
                is_read,
                created_at
            FROM admin_notifications
            WHERE alert_id = %s
            """,
            (alert_id,)
        )

        notification = cursor.fetchone()

        assert notification is not None, (
            "Administrator notification was not created."
        )

        print("\nAdministrator notification verified.")
        print("Notification ID:", notification["notification_id"])
        print("Read status:", notification["is_read"])
        print("Created at:", notification["created_at"])

        assert notification["is_read"] == 0, (
            "New notification should initially be unread."
        )

        print("\nALL THREAT NOTIFICATION INTEGRATION TESTS PASSED!")

    except Exception as error:

        connection.rollback()

        print("\nTEST FAILED:", repr(error))
        raise

    finally:

        # STEP 7: Clean up only temporary test records.

        if cursor:

            if user_id is not None:

                try:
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

                    # Delete temporary security alerts.

                    cursor.execute(
                        """
                        DELETE FROM security_alerts
                        WHERE user_id = %s
                        """,
                        (user_id,)
                    )

                    # Delete temporary activity records.

                    cursor.execute(
                        """
                        DELETE FROM activity_logs
                        WHERE user_id = %s
                        """,
                        (user_id,)
                    )

                    # Delete temporary account-blocking records.

                    cursor.execute(
                        """
                        DELETE FROM blocked_users
                        WHERE user_id = %s
                        """,
                        (user_id,)
                    )

                    # Delete temporary profiles, if any.

                    cursor.execute(
                        """
                        DELETE FROM students
                        WHERE user_id = %s
                        """,
                        (user_id,)
                    )

                    cursor.execute(
                        """
                        DELETE FROM faculty
                        WHERE user_id = %s
                        """,
                        (user_id,)
                    )

                    # Delete temporary user last.

                    cursor.execute(
                        """
                        DELETE FROM users
                        WHERE user_id = %s
                        """,
                        (user_id,)
                    )

                    connection.commit()

                    print("\nTemporary test data cleaned up.")

                except Exception as cleanup_error:

                    connection.rollback()

                    print(
                        "Cleanup warning:",
                        cleanup_error
                    )

            cursor.close()

        connection.close()


if __name__ == "__main__":
    run_test()
