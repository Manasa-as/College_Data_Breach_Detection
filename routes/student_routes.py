
import re
import secrets
import hmac

from flask import (
    Blueprint,
    render_template,
    session,
    redirect,
    url_for,
    request,
    flash
)

from database.db_connection import get_connection

from modules.database_monitor import (
    record_database_activity,
    evaluate_user_activity
)


student_bp = Blueprint("student", __name__)


# --------------------------------------------------
# STUDENT DASHBOARD
# --------------------------------------------------

@student_bp.route("/student-dashboard")
def student_dashboard():

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if session.get("role") != "student":
        return "Access denied. Student privileges required.", 403

    connection = get_connection()

    if connection is None:
        return "Database connection failed.", 500

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                usn,
                student_name,
                department,
                semester,
                date_of_birth,
                phone
            FROM students
            WHERE user_id = %s
            """,
            (session["user_id"],)
        )

        student = cursor.fetchone()

        if student is None:
            return "Student profile not found.", 404

        if "student_update_csrf" not in session:
            session["student_update_csrf"] = secrets.token_urlsafe(32)

        return render_template(
            "student_dashboard.html",
            user=session,
            student=student,
            csrf_token=session["student_update_csrf"]
        )

    except Exception as error:
        print("Student dashboard error:", error)
        return "Unable to load student dashboard.", 500

    finally:
        if cursor:
            cursor.close()

        connection.close()


# --------------------------------------------------
# UPDATE STUDENT PHONE NUMBER
# --------------------------------------------------

@student_bp.route(
    "/student-update-phone",
    methods=["POST"]
)
def update_student_phone():

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if session.get("role") != "student":
        return "Access denied. Student privileges required.", 403

    user_id = session["user_id"]
    ip_address = request.remote_addr

    # Verify form token
    submitted_token = request.form.get("csrf_token", "")
    saved_token = session.get("student_update_csrf", "")

    if (
        not saved_token
        or not submitted_token
        or not hmac.compare_digest(submitted_token, saved_token)
    ):

        record_database_activity(
            user_id=user_id,
            activity_type="DATA_MODIFICATION",
            description="Rejected student profile update due to invalid form token.",
            ip_address=ip_address,
            status="failed"
        )

        flash("Invalid form submission. Please try again.", "error")
        return redirect(url_for("student.student_dashboard"))

    phone = request.form.get("phone", "").strip()

    # Validate phone number
    if phone and not re.fullmatch(r"\+?[0-9]{7,15}", phone):

        record_database_activity(
            user_id=user_id,
            activity_type="DATA_MODIFICATION",
            description="Rejected student phone number update due to invalid phone number format.",
            ip_address=ip_address,
            status="failed"
        )

        flash(
            "Enter a valid phone number containing 7 to 15 digits.",
            "error"
        )

        return redirect(url_for("student.student_dashboard"))

    connection = get_connection()

    if connection is None:
        flash("Database connection failed. Please try again.", "error")
        return redirect(url_for("student.student_dashboard"))

    cursor = None
    update_successful = False

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT student_id, phone
            FROM students
            WHERE user_id = %s
            """,
            (user_id,)
        )

        student = cursor.fetchone()

        if student is None:
            flash("Student profile not found.", "error")

        elif student["phone"] == (phone or None):
            flash("No changes were made to your phone number.", "info")

        else:
            cursor.execute(
                """
                UPDATE students
                SET phone = %s
                WHERE user_id = %s
                """,
                (phone or None, user_id)
            )

            connection.commit()
            update_successful = True

    except Exception as error:
        connection.rollback()
        print("Student phone update error:", error)
        flash("Unable to update phone number.", "error")

    finally:
        if cursor:
            cursor.close()

        connection.close()

    # Record activity and evaluate threats
    if update_successful:

        activity_logged = record_database_activity(
            user_id=user_id,
            activity_type="DATA_MODIFICATION",
            description="Student successfully updated their own phone number.",
            ip_address=ip_address,
            status="success"
        )

        if activity_logged:

            evaluation_result = evaluate_user_activity(user_id)

            if not evaluation_result.get("success"):
                print(
                    "Student threat evaluation warning:",
                    evaluation_result.get("message")
                )

            else:
                detected = evaluation_result.get(
                    "threat_results", {}
                ).get("detected_threats", [])

                if detected:
                    print(
                        "Security threats detected for user:",
                        user_id,
                        detected
                    )

        else:
            print(
                "Warning: Phone number updated, "
                "but activity logging failed."
            )

        flash("Phone number updated successfully.", "success")

    return redirect(url_for("student.student_dashboard"))
