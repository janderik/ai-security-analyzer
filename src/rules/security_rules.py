"""Security rule definitions for code analysis."""
import re
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(Enum):
    INJECTION = "injection"
    AUTH = "authentication"
    CRYPTO = "cryptography"
    SECRETS = "secrets"
    INSECURE_DEPS = "insecure_dependencies"
    XSS = "cross_site_scripting"
    PATH_TRAVERSAL = "path_traversal"
    DESERIALIZATION = "insecure_deserialization"
    MISCONFIG = "misconfiguration"


@dataclass
class Rule:
    id: str
    name: str
    description: str
    severity: Severity
    category: Category
    pattern: str
    file_types: list
    suggestion: str = ""

    def match(self, code: str) -> list:
        matches = []
        for match in re.finditer(self.pattern, code, re.MULTILINE):
            matches.append({
                "rule_id": self.id,
                "name": self.name,
                "description": self.description,
                "severity": self.severity.value,
                "category": self.category.value,
                "line": code[:match.start()].count('\n') + 1,
                "match": match.group(),
                "suggestion": self.suggestion,
            })
        return matches


DEFAULT_RULES = [
    Rule("SEC001", "Hardcoded Password", "Potential hardcoded password detected", Severity.CRITICAL, Category.SECRETS, r'password\s*=\s*["\'][^"\']+["\']', [".py", ".js", ".java"], "Use environment variables for secrets"),
    Rule("SEC002", "SQL Injection", "Potential SQL injection vulnerability", Severity.CRITICAL, Category.INJECTION, r'(execute|query)\s*\(\s*f["\'].*\{.*\}', [".py"], "Use parameterized queries"),
    Rule("SEC003", "Hardcoded API Key", "Potential hardcoded API key", Severity.HIGH, Category.SECRETS, r'(api_key|apikey|secret_key)\s*=\s*["\'][A-Za-z0-9]{20,}["\']', [".py", ".js"], "Use environment variables"),
    Rule("SEC004", "Eval Usage", "Use of eval() is dangerous", Severity.CRITICAL, Category.INJECTION, r'\beval\s*\(', [".py", ".js"], "Avoid eval(), use safer alternatives"),
    Rule("SEC005", "Exec Usage", "Use of exec() is dangerous", Severity.CRITICAL, Category.INJECTION, r'\bexec\s*\(', [".py", ".js"], "Avoid exec()"),
    Rule("SEC006", "Weak Hash", "MD5/SHA1 should not be used for security", Severity.MEDIUM, Category.CRYPTO, r'\b(hashlib\.md5|hashlib\.sha1|createHash\s*\(\s*["\']md5)', [".py", ".js"], "Use SHA-256 or stronger"),
    Rule("SEC007", "Debug Mode", "Debug mode should be disabled in production", Severity.MEDIUM, Category.MISCONFIG, r'(DEBUG\s*=\s*True|debug\s*=\s*true)', [".py", ".js"], "Disable debug in production"),
    Rule("SEC008", "Path Traversal", "Potential path traversal vulnerability", Severity.HIGH, Category.PATH_TRAVERSAL, r'open\s*\(\s*.*\+.*\)', [".py"], "Validate and sanitize file paths"),
    Rule("SEC009", "Unsafe Deserialization", "Use of pickle/yaml.load is unsafe", Severity.HIGH, Category.DESERIALIZATION, r'(pickle\.loads|yaml\.load\s*\()', [".py"], "Use safe_load for YAML, avoid pickle"),
    Rule("SEC010", "CORS Wildcard", "CORS allows all origins", Severity.MEDIUM, Category.MISCONFIG, r'allow_origins\s*=\s*\[\s*["\']\*["\']\s*\]', [".py"], "Restrict CORS to specific origins"),
]
