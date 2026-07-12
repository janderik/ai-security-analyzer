"""Security report generation."""
import json
from datetime import datetime


class ReportGenerator:
    """Generates security analysis reports."""

    def generate_json(self, analysis: dict) -> str:
        analysis["generated_at"] = datetime.now().isoformat()
        return json.dumps(analysis, indent=2)

    def generate_summary(self, analyses: list) -> dict:
        total_findings = sum(a["total_findings"] for a in analyses)
        critical = sum(a["critical"] for a in analyses)
        high = sum(a["high"] for a in analyses)
        files_scanned = len(analyses)

        risk_level = "critical" if critical > 0 else "high" if high > 0 else "medium" if total_findings > 0 else "low"

        return {
            "summary": {
                "files_scanned": files_scanned,
                "total_findings": total_findings,
                "critical": critical,
                "high": high,
                "medium": sum(a["medium"] for a in analyses),
                "low": sum(a["low"] for a in analyses),
                "risk_level": risk_level,
            },
            "generated_at": datetime.now().isoformat()
        }

    def generate_markdown(self, analysis: dict) -> str:
        lines = [
            f"# Security Report: {analysis.get('filename', 'Unknown')}",
            f"Generated: {datetime.now().isoformat()}",
            "",
            "## Summary",
            f"- **Total Findings**: {analysis['total_findings']}",
            f"- **Critical**: {analysis['critical']}",
            f"- **High**: {analysis['high']}",
            f"- **Medium**: {analysis['medium']}",
            f"- **Low**: {analysis['low']}",
            "",
            "## Findings",
            ""
        ]
        for f in analysis.get("findings", []):
            lines.append(f"### [{f['severity'].upper()}] {f['name']}")
            lines.append(f"- **Line**: {f['line']}")
            lines.append(f"- **Category**: {f['category']}")
            lines.append(f"- **Description**: {f['description']}")
            if f.get('suggestion'):
                lines.append(f"- **Suggestion**: {f['suggestion']}")
            lines.append(f"- **Code**: `{f['match'][:80]}`")
            lines.append("")
        return "\n".join(lines)
