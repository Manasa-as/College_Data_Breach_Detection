
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import uuid

from werkzeug.security import generate_password_hash
from database.db_connection import get_connection

from modules.database_monitor import (
    record_database_activity,
    get_recent_activities,
    get_activity_summary
)


def main():

    connection = get_connection()

    if connection is None:
        raise RuntimeError("Database connection failed.")

    cursor = None
    user_id = None

    try:
        cursor = connection.cursor()

        # Create a temporary test user.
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

        # Test 1: Record successful data access.
        result = record_database_activity(
            user_id=user_id,
            activity_type="DATA_ACCESS",
            description="Test student record access",
            ip_address="127.0.0.1",
            status="success"
        )

        assert result is True
        print("TEST 1 PASSED: Successful activity recording")

        # Test 2: Record a failed modification attempt.
        result = record_database_activity(
            user_id=user_id,
            activity_type="DATA_MODIFICATION",
            description="Test modification attempt",
            ip_address="127.0.0.1",
            status="failed"
        )

        assert result is True
        print("TEST 2 PASSED: Failed activity recording")

        # Test 3: Retrieve recent activities.
        activities = get_recent_activities(limit=50)

        test_activities = [
            activity for activity in activities
            if activity["user_id"] == user_id
        ]

        assert len(test_activities) == 2

        print("TEST 3 PASSED: Activity retrieval")

        for activity in test_activities:
            print(
                activity["activity_type"],
                "-",
                activity["status"],
                "-",
                activity["description"]
            )

        # Test 4: Retrieve activity summary.
        summary = get_activity_summary()

        assert summary["success"] is True
        assert summary["total_activities"] >= 2

        print("TEST 4 PASSED: Activity summary")

        print("\nTotal recorded activities:",
              summary["total_activities"])

        print("\nActivity types:")
        for item in summary["activity_types"]:
            print(item["activity_type"], ":", item["total"])

        print("\nActivity statuses:")
        for item in summary["statuses"]:
            print(item["status"], ":", item["total"])

        print("\nALL DATABASE MONITORING TESTS PASSED!")

    finally:
        # Remove only the temporary user's test records.
        if cursor:
            if user_id is not None:
                cursor.execute(
                    "DELETE FROM activity_logs WHERE user_id = %s",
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
    main()
