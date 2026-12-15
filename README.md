# CodeSentry Pro — Agentic-Style Code Analysis & Security Assistant

A local-first academic project that reviews source code, identifies potential bugs and security weaknesses, provides remediation guidance, generates test ideas, and stores scan history.

## What is included

- Responsive dashboard with file upload and code-paste workflows.
- Seven-stage review pipeline: intake, syntax/structure, bug detection, security analysis, fix guidance, test suggestions, and report generation.
- Static analysis for Python, JavaScript/TypeScript, Java, C/C++, C#, PHP, Go, Ruby, and SQL using transparent heuristic rules.
- Python AST syntax validation plus checks for mutable default arguments and constant division by zero.
- Security checks for hardcoded credentials, unsafe `eval`, command execution, unsafe pickle deserialization, debug mode, SQL query construction patterns, and unsafe `innerHTML`.
- Risk score, severity labels, findings with line numbers, recommendations, test suggestions, and downloadable JSON reports.
- SQLite scan history, saved locally in `data/`.
- Conservative fix assistant for a small number of safe mechanical changes.
- Sample vulnerable and safer code files, plus basic automated tests.

## Run on Windows (recommended)

1. Extract the ZIP.
2. Open the extracted `CodeSentry_Pro` folder in VS Code.
3. Open the terminal in that folder.
4. Run:

   ```powershell
   py -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   python app.py
   ```

5. Open **http://127.0.0.1:5000** in your browser.

You can also double-click `run_windows.bat`.

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal, then activate again.

## Try the demo

- Use `samples/vulnerable_demo.py` to see several findings.
- Use `samples/safer_demo.py` to compare a safer example.
- Or paste code into the dashboard and click **Run intelligent scan**.

## Project structure

```text
CodeSentry_Pro/
├── app.py                 # Flask routes, upload, reports, SQLite history
├── analyzer.py            # Static analysis, scoring, fix/test suggestions
├── templates/
│   └── index.html         # Dashboard
├── static/
│   ├── style.css          # Responsive UI
│   └── app.js             # Browser interactions
├── samples/
│   ├── vulnerable_demo.py
│   └── safer_demo.py
├── tests/
│   └── test_analyzer.py
├── requirements.txt
├── run_windows.bat
├── .env.example
└── README.md
```

## Architecture / workflow

1. **Code Intake Agent** validates the uploaded file and reads source text.
2. **Syntax & Structure Agent** runs Python AST parsing when the source is Python; other languages receive supported pattern checks.
3. **Bug Detection Agent** checks selected reliability patterns.
4. **Security Analysis Agent** checks security-sensitive patterns.
5. **Fix Recommendation Agent** presents mitigation advice and a conservative fix endpoint.
6. **Test Generation Agent** creates relevant test ideas from the findings.
7. **Report Agent** stores a JSON report and scan metadata in SQLite.

The pipeline is implemented as coordinated analysis stages in a Flask application. These are agent-style software components, not independent LLM agents. This keeps the project runnable without paid API keys.

## Tests

Install dependencies, then run:

```powershell
python -m unittest discover -s tests -v
```

## Important limitations

This is a static-analysis academic prototype, not a replacement for professional SAST tools or a full compiler. Many checks are pattern-based and may produce false positives or miss issues. Non-Python language support is heuristic; only Python receives AST-based syntax parsing. Suggested fixes are intentionally limited and must be reviewed. The application does not execute uploaded code, access the internet, validate runtime behavior, or guarantee that code is secure. Never upload confidential production code to an untrusted environment.

## Viva / presentation explanation

**Problem:** Developers can overlook common coding mistakes and security weaknesses during development.

**Solution:** CodeSentry organizes static checks into a multi-stage workflow, explains detected risks, recommends mitigations, suggests tests, and preserves scan reports.

**Innovation:** A unified local dashboard combines code-quality scoring, security-oriented checks, remediation guidance, test suggestions, and a persistent scan history without requiring a paid API.

**Future enhancement:** Integrate an optional LLM provider for contextual explanations and patch proposals, add language-specific parser engines, and run tests in an isolated sandbox.
