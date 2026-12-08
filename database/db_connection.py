
import mysql.connector
from mysql.connector import Error
from config import Config


def get_connection():
    try:
        connection = mysql.connector.connect(
            host=Config.MYSQL_HOST,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=Config.MYSQL_DATABASE,
            connection_timeout=5
        )

        if connection.is_connected():
            return connection

    except Error as error:
        print("Database connection failed:", error)

    return None
