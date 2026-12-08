
import sys
from pathlib import Path
import uuid
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from database.db_connection import get_connection
from modules.account_blocker import block_user, check_account_status


def test_account_expiry():

    username = "expiry_test_" + uuid.uuid4().hex[:8]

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
            (
                username,
                generate_password_hash("Temporary@Test123")
            )
        )

        user_id = cursor.lastrowid
        connection.commit()

        print("Temporary test account created:", username)

        # Step 1: Block the temporary account.
        result = block_user(user_id)

        if not result:
            raise AssertionError("Account blocking failed.")

        print("Step 1 passed: Account successfully blocked.")

        # Step 2: Set the expiry time in the past.
        cursor.execute(
            """
            UPDATE blocked_users
            SET blocked_until = %s
            WHERE user_id = %s
            """,
            (datetime.now() - timedelta(minutes=1), user_id)
        )

        connection.commit()

        print("Step 2 passed: Lockout expiry time set in the past.")

        # Step 3: Check account status.
        status = check_account_status(user_id)

        if status != "active":
            raise AssertionError(
                f"Expected active status after expiry, got: {status}"
            )

        print("Step 3 passed: Account automatically reactivated.")

        # Step 4: Verify both database records.
        cursor.execute(
            """
            SELECT
                u.account_status,
                b.is_active,
                b.blocked_until
            FROM users u
            JOIN blocked_users b ON u.user_id = b.user_id
            WHERE u.user_id = %s
            """,
            (user_id,)
        )

        result = cursor.fetchone()

        assert result is not None
        assert result["account_status"] == "active"
        assert not result["is_active"]

        print("\nDatabase verification successful!")
        print("Account status:", result["account_status"])
        print("Block record active:", result["is_active"])
        print("Lockout expiry:", result["blocked_until"])

        print("\nALL ACCOUNT EXPIRY TESTS PASSED!")

    except Exception as error:
        connection.rollback()
        print("Test failed:", error)
        raise

    finally:
        # Remove only this temporary test account and its records.
        if cursor:
            if user_id is not None:
                cursor.execute(
                    "DELETE FROM security_alerts WHERE user_id = %s",
                    (user_id,)
                )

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
    test_account_expiry()
