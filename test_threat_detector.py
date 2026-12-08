
from modules.threat_detector import detect_repeated_failed_logins

# User ID 1 belongs to admin1 in your database
result = detect_repeated_failed_logins(1)

if result:
    print("THREAT DETECTED: Brute-force login attempt!")
else:
    print("No brute-force attack detected.")
