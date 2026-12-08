
from database.db_connection import get_connection


def detect_repeated_failed_logins(user_id):

    connection = get_connection()

    if connection is None:
        print("Threat detection failed: database unavailable.")
        return False

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        query = """
            SELECT COUNT(*) AS failed_count
            FROM activity_logs
            WHERE user_id = %s
            AND activity_type = 'LOGIN'
            AND status = 'failed'
            AND created_at >= NOW() - INTERVAL 5 MINUTE
        """

        cursor.execute(query, (user_id,))
        result = cursor.fetchone()

        failed_count = result["failed_count"]

        print("Failed login attempts:", failed_count)

        if failed_count >= 5:
            print("WARNING: Repeated failed login attempts detected!")
            return True

        return False

    except Exception as error:
        print("Threat detection error:", error)
        return False

    finally:
        if cursor:
            cursor.close()

        connection.close()
