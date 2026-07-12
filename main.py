#!/usr/bin/env python3
"""AI Security Analyzer - CLI and API entry point."""
import uvicorn
from fastapi import FastAPI, UploadFile, File
from src.analyzer import SecurityAnalyzer
from src.ai import AICodeReviewer
from src.reports import ReportGenerator

app = FastAPI(title="AI Security Analyzer", version="1.0.0")
analyzer = SecurityAnalyzer()
ai_reviewer = AICodeReviewer()
report_gen = ReportGenerator()

@app.post("/api/analyze")
async def analyze_code(filename: str, code: str):
    result = analyzer.analyze_code(code, filename)
    ai_suggestions = ai_reviewer.generate_report(code)
    return {"rule_analysis": result, "ai_analysis": ai_suggestions}

@app.post("/api/analyze/file")
async def analyze_file(file: UploadFile = File(...)):
    content = await file.read()
    code = content.decode('utf-8', errors='ignore')
    return analyzer.analyze_code(code, file.filename)

@app.get("/api/rules")
async def list_rules():
    return [{"id": r.id, "name": r.name, "severity": r.severity.value, "category": r.category.value} for r in analyzer.rules]

@app.get("/api/health")
async def health():
    return {"status": "healthy", "rules_count": len(analyzer.rules)}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
