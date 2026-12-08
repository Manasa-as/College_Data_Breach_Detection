
from database.db_connection import get_connection
from modules.auth import hash_password


demo_users = [
    ("admin1", "Admin@12345", "admin", "admin@example.com"),
    ("faculty1", "Faculty@12345", "faculty", "faculty@example.com"),
    ("student1", "Student@12345", "student", "student@example.com")
]

connection = get_connection()

if connection:
    cursor = connection.cursor()

    try:
        for username, password, role, email in demo_users:

            cursor.execute(
                "SELECT user_id FROM users WHERE username = %s",
                (username,)
            )

            existing_user = cursor.fetchone()

            if existing_user:
                print(username, "already exists. Skipping.")
                continue

            password_hash = hash_password(password)

            cursor.execute(
                """
                INSERT INTO users
                (username, password_hash, role, email)
                VALUES (%s, %s, %s, %s)
                """,
                (username, password_hash, role, email)
            )

            print(role.capitalize(), "account created:", username)

        connection.commit()
        print("\nDemo accounts setup completed!")

    except Exception as error:
        connection.rollback()
        print("Error:", error)

    finally:
        cursor.close()
        connection.close()
        print("Database connection closed.")
