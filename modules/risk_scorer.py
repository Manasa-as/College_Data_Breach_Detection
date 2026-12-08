
"""
SecureCampus Risk Scoring Engine

Calculates explainable risk scores from suspicious
activities. Scores are limited to 0–100.
"""


RISK_LEVELS = {
    "low": (0, 19),
    "moderate": (20, 39),
    "high": (40, 69),
    "critical": (70, 100)
}


# Security rules and their risk contributions.
RISK_RULES = {
    "failed_login": 10,
    "repeated_failed_logins": 30,
    "unauthorized_access": 40,
    "unusual_data_access": 25,
    "suspicious_data_modification": 35,
    "blocked_account_login": 30,
    "database_misconfiguration": 45,
    "sql_injection_attempt": 50
}


def calculate_risk_score(activities):
    """
    Calculate a risk score from a list of activity types.

    Example:
        calculate_risk_score([
            "failed_login",
            "repeated_failed_logins"
        ])
    """

    score = 0
    reasons = []

    for activity in activities:

        risk_points = RISK_RULES.get(activity, 0)

        if risk_points > 0:
            score += risk_points
            reasons.append(
                f"{activity.replace('_', ' ').title()}: "
                f"+{risk_points} points"
            )

    score = min(score, 100)

    return {
        "risk_score": score,
        "risk_level": get_risk_level(score),
        "reasons": reasons
    }


def get_risk_level(score):
    """Convert a numerical score into a risk category."""

    if not isinstance(score, (int, float)) or isinstance(score, bool):
        raise ValueError("Risk score must be a number.")

    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100.")

    for level, (minimum, maximum) in RISK_LEVELS.items():
        if minimum <= score <= maximum:
            return level

    return "low"


def get_risk_recommendation(risk_level):
    """Return a security recommendation for each risk level."""

    recommendations = {
        "low": "Continue monitoring the activity.",
        "moderate": "Review the activity and monitor the account.",
        "high": "Investigate immediately and consider restricting access.",
        "critical": "Prioritize incident response and contain the threat."
    }

    return recommendations.get(
        risk_level.lower(),
        "Unknown risk level."
    )
