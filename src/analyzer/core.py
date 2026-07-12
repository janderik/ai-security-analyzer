"""Core security analyzer engine."""
import os
from pathlib import Path
from typing import Optional
from src.rules.security_rules import DEFAULT_RULES, Severity


class SecurityAnalyzer:
    """Analyzes source code for security vulnerabilities."""

    def __init__(self, custom_rules=None):
        self.rules = custom_rules or DEFAULT_RULES

    def analyze_code(self, code: str, filename: str = "unknown") -> dict:
        ext = Path(filename).suffix
        findings = []
        for rule in self.rules:
            if ext in rule.file_types or not rule.file_types:
                findings.extend(rule.match(code))

        findings.sort(key=lambda f: list(Severity).index(Severity(f["severity"])))

        return {
            "filename": filename,
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
            "findings": findings,
        }

    def analyze_file(self, filepath: str) -> Optional[dict]:
        path = Path(filepath)
        if not path.exists():
            return None
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            code = f.read()
        return self.analyze_code(code, path.name)

    def analyze_directory(self, dirpath: str, extensions: list = None) -> list:
        extensions = extensions or ['.py', '.js', '.ts', '.java', '.rb', '.go']
        results = []
        for root, _, files in os.walk(dirpath):
            for file in files:
                if any(file.endswith(ext) for ext in extensions):
                    filepath = os.path.join(root, file)
                    result = self.analyze_file(filepath)
                    if result:
                        results.append(result)
        return results

    def get_risk_score(self, analysis: dict) -> float:
        weights = {"critical": 10, "high": 5, "medium": 2, "low": 1}
        score = sum(weights.get(f["severity"], 0) for f in analysis["findings"])
        return min(score, 100)
