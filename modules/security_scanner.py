
"""
SecureCampus Database Security Scanner

Read-only checks for potential MySQL database weaknesses.
Includes severity-wise security summary.
"""

from database.db_connection import get_connection


def add_finding(findings, category, severity, title, details, recommendation):
    findings.append({
        "category": category,
        "severity": severity,
        "title": title,
        "details": details,
        "recommendation": recommendation
    })


def scan_table_primary_keys(cursor, findings):
    cursor.execute("""
        SELECT t.TABLE_NAME
        FROM information_schema.TABLES AS t
        WHERE t.TABLE_SCHEMA = DATABASE()
          AND t.TABLE_TYPE = 'BASE TABLE'
          AND NOT EXISTS (
              SELECT 1
              FROM information_schema.TABLE_CONSTRAINTS AS tc
              WHERE tc.TABLE_SCHEMA = t.TABLE_SCHEMA
                AND tc.TABLE_NAME = t.TABLE_NAME
                AND tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
          )
    """)

    for table in cursor.fetchall():
        add_finding(
            findings,
            "Table Structure",
            "Medium",
            f"Missing primary key: {table['TABLE_NAME']}",
            f"The table {table['TABLE_NAME']} does not have a primary key.",
            "Review the table design and add an appropriate primary key "
            "after checking existing data and relationships."
        )


def scan_table_engines(cursor, findings):
    cursor.execute("""
        SELECT TABLE_NAME, ENGINE
        FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_TYPE = 'BASE TABLE'
    """)

    for table in cursor.fetchall():
        engine = table["ENGINE"]

        if not engine or engine.upper() != "INNODB":
            add_finding(
                findings,
                "Storage Engine",
                "Medium",
                f"Review storage engine: {table['TABLE_NAME']}",
                f"The table uses {engine or 'an unknown engine'} "
                "instead of InnoDB.",
                "Check whether InnoDB is suitable. Review foreign keys, "
                "transactions and backups before considering migration."
            )


def scan_current_account_privileges(cursor, findings):
    cursor.execute("SELECT CURRENT_USER() AS current_account")
    account = cursor.fetchone()["current_account"]

    if "@" not in account:
        return

    username, host = account.split("@", 1)
    grantee = f"'{username}'@'{host}'"

    cursor.execute("""
        SELECT PRIVILEGE_TYPE
        FROM information_schema.USER_PRIVILEGES
        WHERE GRANTEE = %s
    """, (grantee,))

    privileges = {
        row["PRIVILEGE_TYPE"].upper()
        for row in cursor.fetchall()
    }

    powerful_privileges = {
        "ALL PRIVILEGES",
        "FILE",
        "SUPER",
        "SHUTDOWN",
        "PROCESS",
        "RELOAD",
        "CREATE USER"
    }

    found = sorted(privileges.intersection(powerful_privileges))

    if found:
        add_finding(
            findings,
            "Account Privileges",
            "High",
            "Database account has powerful global privileges",
            f"The current database account ({account}) has these "
            f"global privileges: {', '.join(found)}.",
            "Use a dedicated application account with only the privileges "
            "required by the application. Avoid using an administrator "
            "account for routine application connections."
        )


def scan_server_variables(cursor, findings):
    variables_to_check = [
        "local_infile",
        "require_secure_transport",
        "secure_file_priv"
    ]

    for variable in variables_to_check:
        cursor.execute(
            "SHOW GLOBAL VARIABLES LIKE %s",
            (variable,)
        )

        result = cursor.fetchone()

        if not result:
            add_finding(
                findings,
                "Server Configuration",
                "Low",
                f"Unable to inspect {variable}",
                f"MySQL did not return the {variable} variable.",
                "Review this setting manually in the MySQL configuration."
            )
            continue

        value = str(result["Value"])

        if variable == "local_infile" and value.upper() == "ON":
            add_finding(
                findings,
                "Server Configuration",
                "High",
                "Local file loading is enabled",
                "The MySQL local_infile setting is ON.",
                "Disable local_infile unless it is specifically required."
            )

        elif (
            variable == "require_secure_transport"
            and value.upper() == "OFF"
        ):
            add_finding(
                findings,
                "Network Security",
                "Medium",
                "Secure transport is not enforced",
                "MySQL does not require encrypted client connections.",
                "For network deployments, configure TLS certificates and "
                "enforce secure transport. Review local development needs."
            )

        elif variable == "secure_file_priv" and value == "":
            add_finding(
                findings,
                "Server Configuration",
                "Medium",
                "File import/export directory is unrestricted",
                "The secure_file_priv setting is empty.",
                "Review whether file import/export is needed. If required, "
                "configure a dedicated restricted directory."
            )


def generate_security_summary(findings):
    """Calculate the number of findings in each severity category."""

    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "total": len(findings)
    }

    for finding in findings:
        severity = finding["severity"].lower()

        if severity in summary and severity != "total":
            summary[severity] += 1

    if summary["critical"] > 0:
        status = "Critical Risk"
    elif summary["high"] > 0:
        status = "High Risk"
    elif summary["medium"] > 0:
        status = "Needs Attention"
    elif summary["low"] > 0:
        status = "Low Risk"
    else:
        status = "No Issues Detected"

    summary["overall_status"] = status

    return summary


def run_database_security_scan():
    """Run read-only database security checks."""

    connection = get_connection()

    if connection is None:
        return {
            "success": False,
            "message": "Could not connect to the database.",
            "findings": [],
            "total_findings": 0,
            "summary": None
        }

    cursor = None
    findings = []

    try:
        cursor = connection.cursor(dictionary=True)

        scan_table_primary_keys(cursor, findings)
        scan_table_engines(cursor, findings)
        scan_current_account_privileges(cursor, findings)
        scan_server_variables(cursor, findings)

        severity_order = {
            "Critical": 0,
            "High": 1,
            "Medium": 2,
            "Low": 3
        }

        findings.sort(
            key=lambda item: severity_order.get(
                item["severity"], 4
            )
        )

        summary = generate_security_summary(findings)

        return {
            "success": True,
            "message": "Database security scan completed.",
            "database": connection.database,
            "total_findings": len(findings),
            "summary": summary,
            "findings": findings
        }

    except Exception as error:
        print("Database security scan error:", error)

        return {
            "success": False,
            "message": "An error occurred during the security scan.",
            "findings": [],
            "total_findings": 0,
            "summary": None
        }

    finally:
        if cursor:
            cursor.close()

        connection.close()
