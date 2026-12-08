
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import uuid

from werkzeug.security import generate_password_hash
from database.db_connection import get_connection

from modules.threat_detector import (
    detect_repeated_failed_logins,
    detect_unauthorized_access,
    detect_unusual_data_access,
    detect_suspicious_modifications,
    detect_sql_injection_attempt,
    evaluate_all_threats
)


def run_tests():

    connection = get_connection()

    if connection is None:
        raise RuntimeError("Database connection failed.")

    cursor = None
    user_id = None

    try:
        cursor = connection.cursor()

        # Create a temporary test user.
        username = "threat_test_" + uuid.uuid4().hex[:8]

        cursor.execute(
            """
            INSERT INTO users
                (username, password_hash, role, account_status)
            VALUES (%s, %s, 'student', 'active')
            """,
            (
                username,
                generate_password_hash("Temporary@Test123")
            )
        )

        user_id = cursor.lastrowid
        connection.commit()

        print("Temporary test user created:", username)

        # Prepare synthetic security activity records.
        test_activities = []

        # 1. Five failed login attempts.
        for _ in range(5):
            test_activities.append((
                user_id,
                "LOGIN",
                "Test failed login",
                "127.0.0.1",
                "failed"
            ))

        # 2. Three unauthorized access attempts.
        for _ in range(3):
            test_activities.append((
                user_id,
                "UNAUTHORIZED_ACCESS",
                "Test unauthorized access",
                "127.0.0.1",
                "blocked"
            ))

        # 3. Twenty successful data-access events.
        for _ in range(20):
            test_activities.append((
                user_id,
                "DATA_ACCESS",
                "Test data access",
                "127.0.0.1",
                "success"
            ))

        # 4. Five successful data modifications.
        for _ in range(5):
            test_activities.append((
                user_id,
                "DATA_MODIFICATION",
                "Test data modification",
                "127.0.0.1",
                "success"
            ))

        # 5. One suspected SQL injection event.
        test_activities.append((
            user_id,
            "SQL_INJECTION_ATTEMPT",
            "Test suspected SQL injection",
            "127.0.0.1",
            "blocked"
        ))

        cursor.executemany(
            """
            INSERT INTO activity_logs
                (user_id, activity_type, description,
                 ip_address, status)
            VALUES (%s, %s, %s, %s, %s)
            """,
            test_activities
        )

        connection.commit()

        print("Synthetic activity records inserted.")

        # Test each detection rule.
        assert detect_repeated_failed_logins(user_id) is True
        print("TEST 1 PASSED: Brute-force detection")

        assert detect_unauthorized_access(user_id) is True
        print("TEST 2 PASSED: Unauthorized access detection")

        assert detect_unusual_data_access(user_id) is True
        print("TEST 3 PASSED: Unusual data access detection")

        assert detect_suspicious_modifications(user_id) is True
        print("TEST 4 PASSED: Suspicious modification detection")

        assert detect_sql_injection_attempt(user_id) is True
        print("TEST 5 PASSED: Suspected SQL injection event detection")

        # Test combined threat evaluation.
        results = evaluate_all_threats(user_id)

        assert results["threat_detected"] is True
        assert len(results["detected_threats"]) == 5

        print("\nCombined threat evaluation:")
        print(results)

        print("\nALL FIVE THREAT DETECTION TESTS PASSED!")

    finally:
        # Clean up only this temporary user's test records.
        if cursor:
            if user_id is not None:
                cursor.execute(
                    "DELETE FROM activity_logs WHERE user_id = %s",
                    (user_id,)
                )

                cursor.execute(
                    "DELETE FROM users WHERE user_id = %s",
                    (user_id,)
                )

                connection.commit()
                print("\nTemporary test data cleaned up.")

            cursor.close()

        connection.close()


if __name__ == "__main__":
    run_tests()
