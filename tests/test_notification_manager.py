
from database.db_connection import get_connection

from modules.notification_manager import (
    create_notification,
    get_notifications,
    get_unread_notification_count,
    mark_notification_read
)


def run_test():
    connection = get_connection()

    if connection is None:
        print("TEST FAILED: Database connection unavailable.")
        return

    cursor = None
    test_alert_id = None
    test_notification_id = None
    test_user_id = None

    try:
        cursor = connection.cursor()

        # Create temporary test user.
        cursor.execute("""
            INSERT INTO users
                (username, password_hash, role, account_status)
            VALUES
                (%s, %s, %s, %s)
        """, (
            "notification_test_user",
            "temporary_test_hash",
            "student",
            "active"
        ))

        test_user_id = cursor.lastrowid

        # Create temporary security alert.
        cursor.execute("""
            INSERT INTO security_alerts
                (user_id, alert_type, severity, description,
                 alert_status, risk_score, risk_reason)
            VALUES
                (%s, %s, %s, %s, %s, %s, %s)
        """, (
            test_user_id,
            "NOTIFICATION_TEST",
            "high",
            "Temporary notification manager test alert.",
            "open",
            60,
            "Temporary test risk explanation."
        ))

        test_alert_id = cursor.lastrowid
        connection.commit()

        print("Temporary test alert created:", test_alert_id)

        # TEST 1: Create notification.
        result = create_notification(test_alert_id)

        assert result["success"] is True, result
        assert result["created"] is True, result

        print("TEST 1 PASSED: Notification created.")

        # TEST 2: Prevent duplicate notification.
        result = create_notification(test_alert_id)

        assert result["success"] is True, result
        assert result["created"] is False, result

        print("TEST 2 PASSED: Duplicate notification prevented.")

        # Retrieve notification ID.
        cursor.execute("""
            SELECT notification_id
            FROM admin_notifications
            WHERE alert_id = %s
        """, (test_alert_id,))

        row = cursor.fetchone()

        assert row is not None, "Notification record not found."

        test_notification_id = row[0]

        # TEST 3: Retrieve notifications.
        result = get_notifications(limit=50)

        assert result["success"] is True, result

        matching = [
            item for item in result["notifications"]
            if item["alert_id"] == test_alert_id
        ]

        assert len(matching) == 1
        assert matching[0]["severity"] == "high"

        print("TEST 3 PASSED: Notification retrieved with alert details.")

        # TEST 4: Check unread count.
        unread_before = get_unread_notification_count()

        assert unread_before >= 1

        print(
            "TEST 4 PASSED: Unread notification count:",
            unread_before
        )

        # TEST 5: Mark notification as read.
        result = mark_notification_read(test_notification_id)

        print("Mark notification result:", result)

        assert result["success"] is True, result

        # Refresh the test connection's transaction snapshot.
        connection.commit()

        cursor.execute("""
            SELECT is_read, read_at
            FROM admin_notifications
            WHERE notification_id = %s
        """, (test_notification_id,))

        row = cursor.fetchone()

        print("Database read status:", row)

        assert row is not None, "Notification record not found."
        assert bool(row[0]) is True, "Notification is still unread."
        assert row[1] is not None, "Read timestamp was not recorded."

        print("TEST 5 PASSED: Notification marked as read.")

        # Verify unread count after marking as read.
        unread_after = get_unread_notification_count()

        assert unread_after == unread_before - 1

        print("TEST 6 PASSED: Unread count updated correctly.")

        print("\nALL NOTIFICATION MANAGER TESTS PASSED!")

    except Exception as error:
        connection.rollback()
        print("\nTEST FAILED:", repr(error))

    finally:
        # Clean up only temporary test records.
        if cursor:
            try:
                if test_alert_id is not None:
                    cursor.execute("""
                        DELETE FROM admin_notifications
                        WHERE alert_id = %s
                    """, (test_alert_id,))

                    cursor.execute("""
                        DELETE FROM security_alerts
                        WHERE alert_id = %s
                    """, (test_alert_id,))

                if test_user_id is not None:
                    cursor.execute("""
                        DELETE FROM users
                        WHERE user_id = %s
                    """, (test_user_id,))

                connection.commit()

                print("Temporary test data cleaned up.")

            except Exception as cleanup_error:
                connection.rollback()
                print("Cleanup warning:", cleanup_error)

            cursor.close()

        connection.close()


if __name__ == "__main__":
    run_test()
