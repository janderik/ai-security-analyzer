"""AI-powered code analysis using LLM-like pattern matching."""


class AICodeReviewer:
    """AI-assisted code review using pattern analysis."""

    SECURITY_PATTERNS = {
        "unsanitized_input": {
            "patterns": [r'request\.(args|form|json)\['],
            "suggestion": "Sanitize and validate all user input",
            "severity": "high"
        },
        "missing_auth": {
            "patterns": [r'@app\.route.*methods.*POST(?!.*auth)'],
            "suggestion": "Add authentication decorator",
            "severity": "high"
        },
        "verbose_error": {
            "patterns": [r'traceback\.print_exc|console\.log\(err'],
            "suggestion": "Avoid exposing stack traces in production",
            "severity": "medium"
        },
        "insecure_random": {
            "patterns": [r'random\.(random|randint|choice)\b'],
            "suggestion": "Use secrets module for cryptographic operations",
            "severity": "medium"
        },
        "unencrypted_transport": {
            "patterns": [r'http://(?!localhost|127\.0\.0\.1)'],
            "suggestion": "Use HTTPS in production",
            "severity": "medium"
        },
    }

    def review(self, code: str, language: str = "python") -> list:
        import re
        suggestions = []
        for name, config in self.SECURITY_PATTERNS.items():
            for pattern in config["patterns"]:
                for match in re.finditer(pattern, code):
                    suggestions.append({
                        "pattern": name,
                        "suggestion": config["suggestion"],
                        "severity": config["severity"],
                        "line": code[:match.start()].count('\n') + 1,
                        "match": match.group()[:50],
                    })
        return suggestions

    def generate_report(self, code: str, language: str = "python") -> dict:
        suggestions = self.review(code, language)
        severity_counts = {}
        for s in suggestions:
            severity_counts[s["severity"]] = severity_counts.get(s["severity"], 0) + 1
        return {
            "total_suggestions": len(suggestions),
            "severity_breakdown": severity_counts,
            "suggestions": suggestions,
            "risk_level": "high" if severity_counts.get("high", 0) > 0 else "medium" if severity_counts.get("medium", 0) > 0 else "low"
        }
