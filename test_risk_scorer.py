
from modules.risk_scorer import (
    calculate_risk_score,
    get_risk_level,
    get_risk_recommendation
)


def run_tests():

    # Test 1: Low risk
    result = calculate_risk_score(["failed_login"])
    print("Test 1:", result)

    assert result["risk_score"] == 10
    assert result["risk_level"] == "low"

    # Test 2: High risk
    result = calculate_risk_score([
        "failed_login",
        "repeated_failed_logins"
    ])
    print("Test 2:", result)

    assert result["risk_score"] == 40
    assert result["risk_level"] == "high"

    # Test 3: Critical risk
    result = calculate_risk_score([
        "repeated_failed_logins",
        "unauthorized_access",
        "database_misconfiguration"
    ])
    print("Test 3:", result)

    assert result["risk_score"] == 100
    assert result["risk_level"] == "critical"

    # Test 4: Unknown activity
    result = calculate_risk_score(["normal_login"])
    print("Test 4:", result)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"

    # Test 5: Invalid score
    try:
        get_risk_level(120)
        assert False, "Invalid score was accepted"
    except ValueError:
        print("Test 5: Invalid score rejected successfully")

    # Test 6: Recommendation
    recommendation = get_risk_recommendation("critical")
    print("Test 6:", recommendation)

    print("\nAll risk scoring tests passed!")


if __name__ == "__main__":
    run_tests()
