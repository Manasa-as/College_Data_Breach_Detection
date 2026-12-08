
import re


# Common SQL injection indicators.
# This is a basic pattern-based check for the college project,
# not a complete SQL injection prevention system.

SQL_INJECTION_PATTERNS = [
    r"'\s*(OR|AND)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+",
    r"\bUNION\s+SELECT\b",
    r"\bDROP\s+TABLE\b",
    r"\bDELETE\s+FROM\b",
    r"\bINSERT\s+INTO\b",
    r"\bUPDATE\s+\w+\s+SET\b",
    r"\bEXEC(UTE)?\b",
    r"--",
    r"/\*",
    r"\*/",
    r";\s*(SELECT|DROP|DELETE|UPDATE|INSERT)\b",
]


def detect_sql_injection_input(value):
    """
    Checks whether a submitted input contains common
    SQL injection indicators.

    Returns True if suspicious input is detected.
    """

    if not isinstance(value, str):
        return False

    value = value.strip()

    if not value:
        return False

    for pattern in SQL_INJECTION_PATTERNS:
        if re.search(pattern, value, re.IGNORECASE):
            return True

    return False


def inspect_login_inputs(input_values):
    """
    Inspects multiple login fields.

    Returns:
        (True, field_name) if suspicious input is found.
        (False, None) otherwise.
    """

    for field_name, value in input_values.items():

        if detect_sql_injection_input(value):
            return True, field_name

    return False, None
