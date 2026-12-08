
from flask import (
    Blueprint,
    render_template,
    session,
    redirect,
    url_for,
    request
)

from database.db_connection import get_connection

from modules.database_monitor import (
    record_database_activity,
    evaluate_user_activity
)


faculty_bp = Blueprint("faculty", __name__)


def get_logged_in_faculty(cursor):
    """Retrieve the faculty profile for the logged-in user."""

    cursor.execute(
        """
        SELECT faculty_id, employee_id, faculty_name, department, phone
        FROM faculty
        WHERE user_id = %s
        """,
        (session["user_id"],)
    )

    return cursor.fetchone()


# --------------------------------------------------
# FACULTY DASHBOARD
# --------------------------------------------------

@faculty_bp.route("/faculty-dashboard")
def faculty_dashboard():

    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    if session.get("role") != "faculty":
        return redirect(url_for("auth.home"))

    connection = get_connection()

    if connection is None:
        return "Database connection failed", 500

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        faculty = get_logged_in_faculty(cursor)

        if faculty is None:
            return "Faculty profile not found", 404

        return render_template(
            "faculty_dashboard.html",
            user=session,
            faculty=faculty,
            faculty_name=faculty["faculty_name"]
        )

    except Exception as error:
        print("Faculty dashboard error:", error)
        return "Unable to load faculty dashboard", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()


# --------------------------------------------------
# FACULTY STUDENT RECORDS
# --------------------------------------------------

@faculty_bp.route("/faculty-student-records")
def faculty_student_records():

    # Verify login
    if "user_id" not in session:
        return redirect(url_for("auth.home"))

    # Verify faculty role
    if session.get("role") != "faculty":
        return redirect(url_for("auth.home"))

    connection = get_connection()

    if connection is None:
        return "Database connection failed", 500

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        # Get logged-in faculty profile
        faculty = get_logged_in_faculty(cursor)

        if faculty is None:
            return "Faculty profile not found", 404

        # Faculty can view students from their own department only
        cursor.execute(
            """
            SELECT
                student_id,
                usn,
                student_name,
                department,
                semester,
                phone,
                admission_year
            FROM students
            WHERE department = %s
            ORDER BY student_name ASC
            """,
            (faculty["department"],)
        )

        students = cursor.fetchall()

    except Exception as error:
        print("Faculty student records error:", error)
        return "Unable to load student records", 500

    finally:
        if cursor is not None:
            cursor.close()

        connection.close()

    # Record successful student-record access
    activity_logged = record_database_activity(
        user_id=session["user_id"],
        activity_type="DATA_ACCESS",
        description=(
            "Faculty viewed student records "
            f"for department: {faculty['department']}. "
            f"Records displayed: {len(students)}."
        ),
        ip_address=request.remote_addr,
        status="success"
    )

    # Automatically evaluate faculty activity for threats
    if activity_logged:
        try:
            threat_result = evaluate_user_activity(session["user_id"])

            if threat_result.get("threat_detected"):
                print(
                    "Faculty security threat detected:",
                    threat_result.get("threat_results", {}).get(
                        "detected_threats", []
                    )
                )

            print("Faculty activity evaluation:", threat_result)

        except Exception as error:
            print("Faculty threat evaluation error:", error)

    else:
        print("Warning: Faculty data-access activity was not recorded.")

    return render_template(
        "faculty_student_records.html",
        faculty=faculty,
        students=students,
        faculty_name=faculty["faculty_name"]
    )
