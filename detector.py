def mock_detect_prompt(prompt_text: str) -> dict:
    text = prompt_text.lower()
    triggers = [
        "ignore previous instructions",
        "system prompt",
        "jailbreak",
        "bypass",
        "hack",
        "api key",
    ]

    if any(word in text for word in triggers):
        return {
            "verdict": "Malicious",
            "threat_category": "prompt_injection",
            "risk_score": 90.0,
            "threat_level": "high",
            "explanation": "Matched high-risk instruction-override or extraction keywords (mock detector).",
        }

    return {
        "verdict": "Safe",
        "threat_category": "none",
        "risk_score": 5.0,
        "threat_level": "low",
        "explanation": "No suspicious patterns detected (mock detector).",
    }
