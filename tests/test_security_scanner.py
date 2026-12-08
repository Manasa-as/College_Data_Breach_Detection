
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from modules.security_scanner import run_database_security_scan


def main():

    print("\n========== SECURECAMPUS SECURITY SCAN ==========\n")

    result = run_database_security_scan()

    if not result["success"]:
        print("Scan failed:", result["message"])
        return

    print("Database:", result["database"])
    print("Status:", result["message"])

    summary = result["summary"]

    print("\n========== SECURITY SUMMARY ==========")
    print("Overall Status:", summary["overall_status"])
    print("Total Findings:", summary["total"])
    print("Critical:", summary["critical"])
    print("High:", summary["high"])
    print("Medium:", summary["medium"])
    print("Low:", summary["low"])

    print("\n========== SECURITY FINDINGS ==========")

    if not result["findings"]:
        print("No issues detected.")

    for number, finding in enumerate(result["findings"], start=1):

        print(f"\nFinding {number}")
        print("Category:", finding["category"])
        print("Severity:", finding["severity"])
        print("Issue:", finding["title"])
        print("Details:", finding["details"])
        print("Recommendation:", finding["recommendation"])

    print("\n========== SCAN COMPLETED ==========")


if __name__ == "__main__":
    main()
