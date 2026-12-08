
from database.db_connection import get_connection


def create_notification(alert_id):
    """
    Create an administrator notification for an existing security alert.
    Duplicate notifications are prevented by the database unique constraint.
    """

    if not isinstance(alert_id, int) or alert_id <= 0:
        return {
            "success": False,
            "message": "Invalid alert ID."
        }

    connection = get_connection()

    if connection is None:
        return {
            "success": False,
            "message": "Database connection unavailable."
        }

    cursor = None

    try:
        cursor = connection.cursor()

        query = """
            INSERT IGNORE INTO admin_notifications (alert_id)
            VALUES (%s)
        """

        cursor.execute(query, (alert_id,))
        connection.commit()

        if cursor.rowcount == 1:
            return {
                "success": True,
                "created": True,
                "message": "Administrator notification created."
            }

        return {
            "success": True,
            "created": False,
            "message": "Notification already exists for this alert."
        }

    except Exception as error:
        connection.rollback()
        print("Notification creation failed:", error)

        return {
            "success": False,
            "message": "Unable to create notification."
        }

    finally:
        if cursor:
            cursor.close()
        connection.close()


def get_notifications(limit=50, unread_only=False):
    """
    Retrieve administrator notifications with their security alert details.
    """

    limit = max(1, min(int(limit), 500))

    connection = get_connection()

    if connection is None:
        return {
            "success": False,
            "message": "Database connection unavailable.",
            "notifications": []
        }

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        query = """
            SELECT
                n.notification_id,
                n.alert_id,
                n.is_read,
                n.created_at AS notification_created_at,
                n.read_at,
                a.user_id,
                u.username,
                a.alert_type,
                a.severity,
                a.description,
                a.alert_status,
                a.risk_score,
                a.risk_reason,
                a.created_at AS alert_created_at

            FROM admin_notifications n

            INNER JOIN security_alerts a
                ON n.alert_id = a.alert_id

            LEFT JOIN users u
                ON a.user_id = u.user_id
        """

        if unread_only:
            query += " WHERE n.is_read = FALSE"

        query += """
            ORDER BY
                CASE a.severity
                    WHEN 'critical' THEN 1
                    WHEN 'high' THEN 2
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 4
                    ELSE 5
                END,
                n.created_at DESC
            LIMIT %s
        """

        cursor.execute(query, (limit,))
        notifications = cursor.fetchall()

        return {
            "success": True,
            "notifications": notifications,
            "total": len(notifications)
        }

    except Exception as error:
        print("Notification retrieval failed:", error)

        return {
            "success": False,
            "message": "Unable to retrieve notifications.",
            "notifications": []
        }

    finally:
        if cursor:
            cursor.close()
        connection.close()


def get_unread_notification_count():
    """
    Return the number of unread administrator notifications.
    """

    connection = get_connection()

    if connection is None:
        return 0

    cursor = None

    try:
        cursor = connection.cursor()

        query = """
            SELECT COUNT(*)
            FROM admin_notifications
            WHERE is_read = FALSE
        """

        cursor.execute(query)
        result = cursor.fetchone()

        return result[0] if result else 0

    except Exception as error:
        print("Unread notification count failed:", error)
        return 0

    finally:
        if cursor:
            cursor.close()
        connection.close()


def mark_notification_read(notification_id):
    """
    Mark one administrator notification as read.
    """

    if not isinstance(notification_id, int) or notification_id <= 0:
        return {
            "success": False,
            "message": "Invalid notification ID."
        }

    connection = get_connection()

    if connection is None:
        return {
            "success": False,
            "message": "Database connection unavailable."
        }

    cursor = None

    try:
        cursor = connection.cursor()

        query = """
            UPDATE admin_notifications
            SET
                is_read = TRUE,
                read_at = CURRENT_TIMESTAMP
            WHERE notification_id = %s
              AND is_read = FALSE
        """

        cursor.execute(query, (notification_id,))
        connection.commit()

        if cursor.rowcount == 1:
            return {
                "success": True,
                "message": "Notification marked as read."
            }

        return {
            "success": True,
            "message": "Notification is already read or does not exist."
        }

    except Exception as error:
        connection.rollback()
        print("Mark notification read failed:", error)

        return {
            "success": False,
            "message": "Unable to update notification."
        }

    finally:
        if cursor:
            cursor.close()
        connection.close()
