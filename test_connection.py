
from database.db_connection import get_connection

connection = get_connection()

if connection:
    print("Connection test successful!")

    cursor = connection.cursor()
    cursor.execute("SELECT DATABASE()")

    result = cursor.fetchone()

    print("Connected database:", result[0])

    cursor.close()
    connection.close()

    print("Database connection closed.")
else:
    print("Please check your MySQL connection settings.")
