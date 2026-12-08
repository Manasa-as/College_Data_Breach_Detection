
from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    session
)

from database.db_connection import get_connection

from modules.auth import verify_password
from modules.activity_logger import log_activity

from modules.threat_detector import detect_repeated_failed_logins

from modules.account_blocker import (
    block_user,
    check_account_status
)

from modules.input_security import inspect_login_inputs

from modules.database_monitor import create_system_threat_alert


# Create authentication blueprint
auth_bp = Blueprint("auth", __name__)


# ---------------- HOME / ROLE SELECTION ----------------

@auth_bp.route("/")
def home():
    return render_template("role_selection.html")


# ---------------- COMMON LOGIN FUNCTION ----------------

def authenticate_user(role):

    error = None
    ip_address = request.remote_addr

    if request.method == "POST":

        # -------- COLLECT LOGIN INPUTS --------

        if role == "student":

            usn = request.form.get(
                "usn", ""
            ).strip()

            student_name = request.form.get(
                "student_name", ""
            ).strip()

            date_of_birth = request.form.get(
                "date_of_birth", ""
            )

            password = request.form.get(
                "password", ""
            )

            inputs_to_inspect = {
                "USN": usn,
                "Student Name": student_name,
                "Date of Birth": date_of_birth
            }

        else:

            username = request.form.get(
                "username", ""
            ).strip()

            password = request.form.get(
                "password", ""
            )

            inputs_to_inspect = {
                "Username": username
            }

        # -------- SQL INJECTION INPUT DETECTION --------

        suspicious_input, detected_field = inspect_login_inputs(
            inputs_to_inspect
        )

        if suspicious_input:

            # Record the suspicious attempt
            log_activity(
                None,
                "SQL_INJECTION_ATTEMPT",
                (
                    f"Suspicious SQL injection pattern detected "
                    f"in {detected_field} field during "
                    f"{role} login."
                ),
                ip_address,
                "blocked"
            )

            # Generate system-level security alert
            alert_result = create_system_threat_alert(
                "sql_injection"
            )

            if not alert_result.get("success"):

                print(
                    "SQL injection alert generation failed:",
                    alert_result.get("message")
                )

            else:

                print(
                    "SQL injection security alert:",
                    alert_result
                )

            # Reject suspicious login request
            error = (
                "Security alert: Suspicious login input detected. "
                "Your login request has been rejected."
            )

            templates = {
                "admin": "login_admin.html",
                "faculty": "login_faculty.html",
                "student": "login_student.html"
            }

            return render_template(
                templates[role],
                error=error
            )

        # -------- DATABASE CONNECTION --------

        connection = get_connection()

        if connection is None:
            return "Database connection failed.", 500

        cursor = None
        user = None

        try:

            cursor = connection.cursor(dictionary=True)

            # -------- STUDENT AUTHENTICATION --------

            if role == "student":

                query = """
                    SELECT
                        u.user_id,
                        u.username,
                        u.password_hash,
                        u.role,
                        u.account_status,
                        s.usn,
                        s.student_name,
                        s.date_of_birth
                    FROM users u
                    JOIN students s
                        ON u.user_id = s.user_id
                    WHERE s.usn = %s
                """

                cursor.execute(query, (usn,))
                user = cursor.fetchone()

                if user:

                    profile_matches = (
                        user["student_name"].strip().casefold()
                        == student_name.casefold()
                        and user["date_of_birth"].isoformat()
                        == date_of_birth
                    )

                    if not profile_matches:
                        user = None

            # -------- ADMIN / FACULTY AUTHENTICATION --------

            else:

                query = """
                    SELECT
                        user_id,
                        username,
                        password_hash,
                        role,
                        account_status
                    FROM users
                    WHERE username = %s
                """

                cursor.execute(query, (username,))
                user = cursor.fetchone()

            # -------- ROLE VALIDATION --------

            if user is None or user["role"] != role:

                if user:

                    log_activity(
                        user["user_id"],
                        "LOGIN",
                        "Login attempted through incorrect role portal",
                        ip_address,
                        "failed"
                    )

                    threat_detected = detect_repeated_failed_logins(
                        user["user_id"]
                    )

                    if threat_detected:

                        block_user(user["user_id"])

                        error = (
                            "Security alert: Too many failed login "
                            "attempts. Your account has been blocked."
                        )

                    else:

                        error = "Invalid login details."

                else:

                    log_activity(
                        None,
                        "LOGIN",
                        "Invalid login details or profile mismatch",
                        ip_address,
                        "failed"
                    )

                    error = "Invalid login details."

            # -------- ACCOUNT STATUS VALIDATION --------

            else:

                account_status = check_account_status(
                    user["user_id"]
                )

                if account_status is None:

                    error = (
                        "Unable to verify account status. "
                        "Please try again."
                    )

                elif account_status == "blocked":

                    log_activity(
                        user["user_id"],
                        "LOGIN",
                        "Blocked account attempted login",
                        ip_address,
                        "blocked"
                    )

                    error = (
                        "Your account is temporarily blocked. "
                        "Please try again after the lockout period."
                    )

                # -------- PASSWORD VALIDATION --------

                elif verify_password(
                    password,
                    user["password_hash"]
                ):

                    log_activity(
                        user["user_id"],
                        "LOGIN",
                        f"{role.capitalize()} logged in successfully",
                        ip_address,
                        "success"
                    )

                    # Clear previous session
                    session.clear()

                    # Store authenticated user details
                    session["user_id"] = user["user_id"]
                    session["username"] = user["username"]
                    session["role"] = user["role"]

                    # Redirect to the correct dashboard
                    if role == "admin":

                        return redirect(
                            url_for("admin.admin_dashboard")
                        )

                    elif role == "faculty":

                        return redirect(
                            url_for("faculty.faculty_dashboard")
                        )

                    elif role == "student":

                        return redirect(
                            url_for("student.student_dashboard")
                        )

                # -------- INVALID PASSWORD --------

                else:

                    log_activity(
                        user["user_id"],
                        "LOGIN",
                        "Invalid password",
                        ip_address,
                        "failed"
                    )

                    threat_detected = detect_repeated_failed_logins(
                        user["user_id"]
                    )

                    if threat_detected:

                        block_user(user["user_id"])

                        error = (
                            "Security alert: Too many failed login "
                            "attempts. Your account has been blocked."
                        )

                    else:

                        error = "Invalid login details."

        except Exception as e:

            print("Authentication error:", e)

            error = "Something went wrong. Please try again."

        finally:

            if cursor:
                cursor.close()

            connection.close()

    # -------- SELECT LOGIN TEMPLATE --------

    templates = {
        "admin": "login_admin.html",
        "faculty": "login_faculty.html",
        "student": "login_student.html"
    }

    return render_template(
        templates[role],
        error=error
    )


# ---------------- ADMIN LOGIN ----------------

@auth_bp.route("/login/admin", methods=["GET", "POST"])
def admin_login():

    return authenticate_user("admin")


# ---------------- FACULTY LOGIN ----------------

@auth_bp.route("/login/faculty", methods=["GET", "POST"])
def faculty_login():

    return authenticate_user("faculty")


# ---------------- STUDENT LOGIN ----------------

@auth_bp.route("/login/student", methods=["GET", "POST"])
def student_login():

    return authenticate_user("student")


# ---------------- GENERAL DASHBOARD ----------------

@auth_bp.route("/dashboard")
def dashboard():

    if "user_id" not in session:

        return redirect(
            url_for("auth.home")
        )

    role = session.get("role")

    if role == "admin":

        return redirect(
            url_for("admin.admin_dashboard")
        )

    elif role == "faculty":

        return redirect(
            url_for("faculty.faculty_dashboard")
        )

    elif role == "student":

        return redirect(
            url_for("student.student_dashboard")
        )

    # Invalid session
    session.clear()

    return redirect(
        url_for("auth.home")
    )


# ---------------- LOGOUT ----------------

@auth_bp.route("/logout")
def logout():

    session.clear()

    return redirect(
        url_for("auth.home")
    )
