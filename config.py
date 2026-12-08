
import os
from dotenv import load_dotenv

load_dotenv()

class Config:

    # Flask session security
    SECRET_KEY = os.getenv("SECRET_KEY")

    if not SECRET_KEY:
        raise RuntimeError(
            "SECRET_KEY is missing. Please configure it in your .env file."
        )

    # MySQL database configuration
    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_USER = os.getenv("MYSQL_USER")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD")
    MYSQL_DATABASE = os.getenv(
        "MYSQL_DATABASE",
        "college_security_db"
    )

    # Session security settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    SESSION_COOKIE_SECURE = (
        os.getenv("COOKIE_SECURE", "false").lower() == "true"
    )

    # Login security settings
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 30

    # Risk levels
    RISK_LEVELS = {
        "low": (0, 19),
        "moderate": (20, 39),
        "high": (40, 69),
        "critical": (70, 100)
    }
