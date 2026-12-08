
from database.db_connection import get_connection


def block_user(user_id):

    connection = get_connection()

    if connection is None:
        print("Account blocking failed: database unavailable.")
        return False

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        # Check whether the account exists and is active
        cursor.execute(
            """
            SELECT username, account_status
            FROM users
            WHERE user_id = %s
            FOR UPDATE
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:
            connection.rollback()
            print("User not found.")
            return False

        if user["account_status"] == "blocked":
            connection.rollback()
            print("Account is already blocked.")
            return False

        # Block the account
        cursor.execute(
            """
            UPDATE users
            SET account_status = 'blocked'
            WHERE user_id = %s
            """,
            (user_id,)
        )

        # Record the block
        cursor.execute(
            """
            INSERT INTO blocked_users
            (user_id, reason, blocked_until, is_active)
            VALUES (%s, %s, DATE_ADD(NOW(), INTERVAL 30 MINUTE), TRUE)
            """,
            (user_id, "Five failed login attempts within five minutes")
        )

        # Generate security alert
        cursor.execute(
            """
            INSERT INTO security_alerts
            (user_id, alert_type, severity, description)
            VALUES (%s, %s, %s, %s)
            """,
            (
                user_id,
                "BRUTE_FORCE_ATTACK",
                "high",
                "Account automatically blocked after five failed login attempts."
            )
        )

        connection.commit()

        print("Account blocked successfully!")
        print("Security alert generated!")

        return True

    except Exception as error:
        connection.rollback()
        print("Account blocking error:", error)
        return False

    finally:
        if cursor:
            cursor.close()

        connection.close()
