
from flask import (
    Blueprint,
    render_template,
    session,
    redirect,
    url_for,
    flash,
    request
)

from database.db_connection import get_connection

from modules.notification_manager import (
    get_notifications,
    get_unread_notification_count,
    mark_notification_read
)


admin_bp = Blueprint("admin", __name__)


ALLOWED_ALERT_STATUSES = {
    "open", "investigating", "resolved"
}

ALLOWED_SEVERITIES = {
    "critical", "high", "medium", "low"
}


ALLOWED_ROLES = {
    "admin", "faculty", "student"
}

ALLOWED_ACCOUNT_STATUSES = {
    "active", "blocked"
}


# --------------------------------------------------
# ADMIN ACCESS CHECK
# --------------------------------------------------

def is_admin():
    return (
        "user_id" in session
        and session.get("role") == "admin"
    )


# --------------------------------------------------
# ADMIN DASHBOARD
# --------------------------------------------------

@admin_bp.route("/admin-dashboard")
def admin_dashboard():

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if not is_admin():
        return "Access denied. Admin privileges required.", 403

    severity_filter = request.args.get(
        "severity", ""
    ).strip().lower()

    status_filter = request.args.get(
        "status", ""
    ).strip().lower()

    type_filter = request.args.get(
        "alert_type", ""
    ).strip().upper()

    if severity_filter not in ALLOWED_SEVERITIES:
        severity_filter = ""

    if status_filter not in ALLOWED_ALERT_STATUSES:
        status_filter = ""

    connection = None
    cursor = None

    try:
        connection = get_connection()

        if connection is None:
            return "Database connection failed.", 500

        cursor = connection.cursor(dictionary=True)

        # USER STATISTICS
        cursor.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(account_status = 'active') AS active,
                SUM(account_status = 'blocked') AS blocked
            FROM users
        """)

        user_stats = cursor.fetchone()

        total_users = user_stats["total"] or 0
        active_users = user_stats["active"] or 0
        blocked_users = user_stats["blocked"] or 0

        # ALERT STATISTICS
        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM security_alerts
        """)
        total_alerts = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM security_alerts
            WHERE LOWER(severity) = 'critical'
        """)
        critical_alerts = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM security_alerts
            WHERE LOWER(severity) = 'high'
        """)
        high_alerts = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM security_alerts
            WHERE LOWER(alert_status) = 'open'
        """)
        open_alerts = cursor.fetchone()["total"]

        # AVERAGE RISK SCORE
        cursor.execute("""
            SELECT COALESCE(
                ROUND(AVG(risk_score), 1), 0
            ) AS average
            FROM security_alerts
        """)

        average_risk_score = cursor.fetchone()["average"]

        # ALERT TYPES
        cursor.execute("""
            SELECT DISTINCT alert_type
            FROM security_alerts
            WHERE alert_type IS NOT NULL
            ORDER BY alert_type
        """)

        alert_types = [
            row["alert_type"]
            for row in cursor.fetchall()
        ]

        # FILTER ALERTS
        alert_query = """
            SELECT
                alert_id,
                user_id,
                alert_type,
                severity,
                alert_status,
                description,
                risk_score,
                risk_reason,
                created_at
            FROM security_alerts
            WHERE 1 = 1
        """

        alert_parameters = []

        if severity_filter:
            alert_query += " AND LOWER(severity) = %s"
            alert_parameters.append(severity_filter)

        if status_filter:
            alert_query += " AND LOWER(alert_status) = %s"
            alert_parameters.append(status_filter)

        if type_filter:
            alert_query += " AND UPPER(alert_type) = %s"
            alert_parameters.append(type_filter)

        alert_query += " ORDER BY created_at DESC"

        cursor.execute(
            alert_query,
            tuple(alert_parameters)
        )

        alerts = cursor.fetchall()

        # RECENT ACTIVITIES
        cursor.execute("""
            SELECT
                activity_logs.log_id,
                activity_logs.user_id,
                users.username,
                activity_logs.activity_type,
                activity_logs.description,
                activity_logs.ip_address,
                activity_logs.status,
                activity_logs.created_at
            FROM activity_logs
            LEFT JOIN users
                ON activity_logs.user_id = users.user_id
            ORDER BY activity_logs.created_at DESC
            LIMIT 20
        """)

        activities = cursor.fetchall()

        cursor.close()
        cursor = None

        connection.close()
        connection = None

        # NOTIFICATIONS
        notification_result = get_notifications(
            limit=10,
            unread_only=False
        )

        notifications = (
            notification_result.get("notifications", [])
            if notification_result.get("success")
            else []
        )

        unread_notifications = get_unread_notification_count()

        return render_template(
            "admin_dashboard.html",
            username=session.get("username"),
            total_users=total_users,
            active_users=active_users,
            blocked_users=blocked_users,
            total_alerts=total_alerts,
            critical_alerts=critical_alerts,
            high_alerts=high_alerts,
            open_alerts=open_alerts,
            average_risk_score=average_risk_score,
            alerts=alerts,
            activities=activities,
            notifications=notifications,
            unread_notifications=unread_notifications,
            severity_filter=severity_filter,
            status_filter=status_filter,
            type_filter=type_filter,
            alert_types=alert_types
        )

    except Exception as e:
        print("Admin dashboard error:", e)
        return "Unable to load admin dashboard.", 500

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# --------------------------------------------------
# UPDATE SECURITY ALERT STATUS
# --------------------------------------------------

@admin_bp.route(
    "/admin-alerts/<int:alert_id>/update-status",
    methods=["POST"]
)
def update_alert_status(alert_id):

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if not is_admin():
        return "Access denied. Admin privileges required.", 403

    new_status = request.form.get(
        "alert_status", ""
    ).strip().lower()

    if new_status not in ALLOWED_ALERT_STATUSES:
        flash("Invalid alert status selected.", "error")
        return redirect(
            url_for("admin.admin_dashboard") + "#alerts"
        )

    connection = None
    cursor = None

    try:
        connection = get_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(
                url_for("admin.admin_dashboard") + "#alerts"
            )

        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT alert_id, alert_status
            FROM security_alerts
            WHERE alert_id = %s
        """, (alert_id,))

        alert = cursor.fetchone()

        if alert is None:
            flash("Security alert not found.", "error")
            return redirect(
                url_for("admin.admin_dashboard") + "#alerts"
            )

        old_status = (
            alert["alert_status"] or ""
        ).strip().lower()

        cursor.execute("""
            UPDATE security_alerts
            SET alert_status = %s
            WHERE alert_id = %s
        """, (new_status, alert_id))

        connection.commit()

        if old_status == new_status:
            flash(
                f"Alert #{alert_id} is already {new_status}.",
                "info"
            )
        else:
            flash(
                f"Alert #{alert_id} updated to {new_status}.",
                "success"
            )

        print(
            f"Alert #{alert_id}: "
            f"{old_status} -> {new_status}"
        )

    except Exception as e:
        if connection is not None:
            connection.rollback()

        print("Alert status update error:", e)

        flash(
            "Unable to update alert status.",
            "error"
        )

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    return redirect(
        url_for("admin.admin_dashboard") + "#alerts"
    )


# --------------------------------------------------
# ADMIN USER MANAGEMENT
# --------------------------------------------------

@admin_bp.route("/admin-users")
def admin_users():

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if not is_admin():
        return "Access denied. Admin privileges required.", 403

    search_query = request.args.get(
        "search", ""
    ).strip()

    role_filter = request.args.get(
        "role", ""
    ).strip().lower()

    status_filter = request.args.get(
        "status", ""
    ).strip().lower()

    if role_filter not in ALLOWED_ROLES:
        role_filter = ""

    if status_filter not in ALLOWED_ACCOUNT_STATUSES:
        status_filter = ""

    connection = None
    cursor = None

    try:
        connection = get_connection()

        if connection is None:
            return "Database connection failed.", 500

        cursor = connection.cursor(dictionary=True)

        query = """
            SELECT
                user_id,
                username,
                role,
                email,
                account_status,
                created_at
            FROM users
            WHERE 1 = 1
        """

        parameters = []

        if search_query:
            query += " AND username LIKE %s"
            parameters.append(f"%{search_query}%")

        if role_filter:
            query += " AND role = %s"
            parameters.append(role_filter)

        if status_filter:
            query += " AND account_status = %s"
            parameters.append(status_filter)

        query += " ORDER BY user_id DESC"

        cursor.execute(query, tuple(parameters))
        users = cursor.fetchall()

        cursor.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(account_status = 'active') AS active,
                SUM(account_status = 'blocked') AS blocked
            FROM users
        """)

        stats = cursor.fetchone()

        return render_template(
            "admin_users.html",
            users=users,
            total_users=stats["total"] or 0,
            active_users=stats["active"] or 0,
            blocked_users_count=stats["blocked"] or 0,
            search_query=search_query,
            role_filter=role_filter,
            status_filter=status_filter,
            current_user_id=session.get("user_id")
        )

    except Exception as e:
        print("Admin user management error:", e)
        return "Unable to load user management.", 500

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# --------------------------------------------------
# BLOCK / UNBLOCK USER ACCOUNT
# --------------------------------------------------

@admin_bp.route(
    "/admin-users/<int:user_id>/update-status",
    methods=["POST"]
)
def update_user_status(user_id):

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if not is_admin():
        return "Access denied. Admin privileges required.", 403

    new_status = request.form.get(
        "account_status", ""
    ).strip().lower()

    if new_status not in ALLOWED_ACCOUNT_STATUSES:
        flash("Invalid account status selected.", "error")
        return redirect(url_for("admin.admin_users"))

    current_user_id = int(session.get("user_id"))

    if user_id == current_user_id and new_status == "blocked":
        flash("You cannot block your own account.", "error")
        return redirect(url_for("admin.admin_users"))

    connection = None
    cursor = None

    try:
        connection = get_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("admin.admin_users"))

        connection.start_transaction()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, username, role, account_status
            FROM users
            WHERE user_id = %s
            FOR UPDATE
        """, (user_id,))

        user = cursor.fetchone()

        if user is None:
            connection.rollback()
            flash("User account not found.", "error")
            return redirect(url_for("admin.admin_users"))

        # Protect all administrator accounts from manual blocking.
        if (
            user["role"] == "admin"
            and new_status == "blocked"
        ):
            connection.rollback()
            flash(
                "Administrator accounts cannot be blocked here.",
                "error"
            )
            return redirect(url_for("admin.admin_users"))

        old_status = user["account_status"]

        if old_status == new_status:
            connection.rollback()
            flash(
                f"Account is already {new_status}.",
                "info"
            )
            return redirect(url_for("admin.admin_users"))

        cursor.execute("""
            UPDATE users
            SET account_status = %s
            WHERE user_id = %s
        """, (new_status, user_id))

        if new_status == "blocked":

            cursor.execute("""
                INSERT INTO blocked_users
                    (user_id, reason, blocked_at, blocked_until, is_active)
                VALUES
                    (%s, %s, NOW(), NULL, TRUE)
                ON DUPLICATE KEY UPDATE
                    reason = VALUES(reason),
                    blocked_at = NOW(),
                    blocked_until = NULL,
                    is_active = TRUE
            """, (
                user_id,
                "Manually blocked by administrator."
            ))

        else:

            cursor.execute("""
                UPDATE blocked_users
                SET is_active = FALSE
                WHERE user_id = %s
                  AND is_active = TRUE
            """, (user_id,))

        connection.commit()

        flash(
            f"Account {user['username']} successfully "
            f"changed to {new_status}.",
            "success"
        )

        print(
            f"Admin updated user #{user_id}: "
            f"{old_status} -> {new_status}"
        )

    except Exception as e:

        if connection is not None:
            connection.rollback()

        print("User status update error:", e)

        flash(
            "Unable to update user status. Check server terminal.",
            "error"
        )

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    return redirect(url_for("admin.admin_users"))


# --------------------------------------------------
# MARK ADMIN NOTIFICATION AS READ
# --------------------------------------------------

@admin_bp.route(
    "/admin-notifications/<int:notification_id>/read",
    methods=["POST"]
)
def mark_notification_as_read(notification_id):

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if not is_admin():
        return "Access denied. Admin privileges required.", 403

    result = mark_notification_read(notification_id)

    if result.get("success"):
        flash(
            result.get(
                "message",
                "Notification marked as read."
            ),
            "success"
        )
    else:
        flash(
            "Unable to mark notification as read.",
            "error"
        )

    return redirect(
        url_for("admin.admin_dashboard") + "#notifications"
    )
