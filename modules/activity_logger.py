
from database.db_connection import get_connection


def log_activity(user_id, activity_type, description, ip_address, status):

    connection = get_connection()

    if connection is None:
        print("Activity logging failed: database unavailable.")
        return

    cursor = None

    try:
        cursor = connection.cursor()

        query = """
            INSERT INTO activity_logs
            (user_id, activity_type, description, ip_address, status)
            VALUES (%s, %s, %s, %s, %s)
        """

        values = (
            user_id,
            activity_type,
            description,
            ip_address,
            status
        )

        cursor.execute(query, values)
        connection.commit()

        print("Activity logged successfully!")

    except Exception as error:
        connection.rollback()
        print("Activity logging error:", error)

    finally:
        if cursor:
            cursor.close()

        connection.close()
