import ast, re
from pathlib import Path

SEVERITY_WEIGHT = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}
SUPPORTED = {".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript/React",
             ".ts": "TypeScript", ".tsx": "TypeScript/React", ".java": "Java",
             ".c": "C", ".cpp": "C++", ".cs": "C#", ".php": "PHP",
             ".go": "Go", ".rb": "Ruby", ".sql": "SQL"}

def supported_file(filename):
    return Path(filename).suffix.lower() in SUPPORTED

def _finding(rule, title, severity, line, description, recommendation, snippet=""):
    return {"id":rule, "title":title, "severity":severity, "line":line,
            "description":description, "recommendation":recommendation, "snippet":snippet[:180]}

def _line_of(code, pattern):
    m = re.search(pattern, code, re.I | re.M)
    return code[:m.start()].count("\n")+1 if m else 1

def analyze_project(filename, code):
    ext = Path(filename).suffix.lower()
    language = SUPPORTED.get(ext, "Unknown")
    findings = []
    lines = code.splitlines()

    # Cross-language security and reliability checks. These are transparent heuristics.
    patterns = [
      (r"""(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*[\"\'][^\"\']{5,}[\"\']""",
       "Hardcoded credential or secret", "Critical",
       "A credential-like value appears directly in source code.",
       "Move secrets to environment variables or a managed secret store. Rotate any real exposed credential."),
      (r'(?i)\beval\s*\(',
       "Dynamic eval execution", "High",
       "eval() can execute attacker-controlled input as code.",
       "Avoid eval. Parse expected input with a safe parser and validate its type and schema."),
      (r'(?i)\b(exec|system|popen)\s*\(',
       "Potential command execution", "High",
       "A command-execution function was detected. Risk depends on whether input is trusted.",
       "Avoid shell command construction. Use safe process APIs with argument arrays and strict input validation."),
      (r'(?i)pickle\.loads?\s*\(',
       "Unsafe deserialization", "Critical",
       "Loading untrusted pickle data can execute arbitrary code.",
       "Do not unpickle untrusted data. Use JSON or another data-only format."),
      (r'(?i)\b(debug\s*=\s*True|app\.run\([^\n]*debug\s*=\s*True)',
       "Debug mode enabled", "Medium",
       "Debug mode can expose sensitive diagnostics and should not be enabled in production.",
       "Disable debug mode in production and configure logging without exposing secrets."),
      (r'(?i)SELECT\s+.+\s+FROM\s+.+(\+\s*\w+|%\s*\w+|\$\{?\w+)',
       "Possible SQL query concatenation", "High",
       "SQL appears to be assembled using dynamic values. This pattern may indicate injection risk.",
       "Use parameterized queries or prepared statements; never concatenate untrusted input into SQL."),
      (r'(?i)innerHTML\s*=',
       "Unsafe HTML injection sink", "High",
       "Assigning dynamic content to innerHTML can create cross-site scripting vulnerabilities.",
       "Use textContent for plain text or sanitize HTML with a well-maintained allow-list sanitizer."),
      (r'(?i)\bexcept\s*:',
       "Overly broad exception handler", "Low",
       "A bare exception handler can hide errors and make failures difficult to diagnose.",
       "Catch specific exception types and log actionable context."),
      (r'(?i)Math\.random\s*\(|\brandom\.(random|randint)\s*\(',
       "Non-cryptographic random generator", "Medium",
       "A general-purpose random generator was detected. It is unsuitable for security tokens.",
       "Use a cryptographically secure random generator for tokens, reset links, and security-sensitive values."),
      (r'(?i)\b(?:password|passwd)\s*[:=]\s*["\'][^"\']+["\']',
       "Possible plaintext password", "Critical",
       "A password-like literal is present in source.",
       "Remove the literal, rotate the credential, and use a secure secret manager."),
    ]
    seen = set()
    for pattern, title, severity, desc, rec in patterns:
        m = re.search(pattern, code, re.I | re.M)
        if m:
            key = title
            if key not in seen:
                line = code[:m.start()].count("\n")+1
                findings.append(_finding(title.upper().replace(" ","_"), title, severity, line, desc, rec, lines[line-1] if line <= len(lines) else ""))
                seen.add(key)

    # Python AST checks provide syntax-aware findings.
    if ext == ".py":
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    for default in node.args.defaults:
                        if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                            findings.append(_finding("PY_MUTABLE_DEFAULT", "Mutable default argument", "Medium",
                                node.lineno, f"Function '{node.name}' uses a mutable default argument.",
                                "Use None as the default and create a new list/dict inside the function.", lines[node.lineno-1] if node.lineno <= len(lines) else ""))
                            break
                if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                    if isinstance(node.right, ast.Constant) and node.right.value == 0:
                        findings.append(_finding("PY_DIV_ZERO", "Division by zero", "High", node.lineno,
                            "The expression divides by the constant zero.",
                            "Correct the denominator or validate it before division.", lines[node.lineno-1] if node.lineno <= len(lines) else ""))
            # Duplicate simple rules from AST are deduplicated below.
        except SyntaxError as exc:
            findings.append(_finding("PY_SYNTAX", "Python syntax error", "High", exc.lineno or 1,
                f"Python parser error: {exc.msg}.",
                "Fix the syntax error before running or deploying this file.",
                lines[exc.lineno-1] if exc.lineno and exc.lineno <= len(lines) else ""))

    # SQL-specific weak configuration checks.
    if ext == ".sql" and re.search(r'(?i)GRANT\s+ALL\s+ON\s+\*', code):
        findings.append(_finding("SQL_OVERPRIVILEGE", "Overly broad database privileges", "High",
            _line_of(code, r'GRANT\s+ALL'), "The script appears to grant broad privileges.",
            "Apply least-privilege permissions to specific users, tables, and operations."))

    # De-duplicate identical rule+line pairs.
    unique, used = [], set()
    for f in findings:
        k = (f["id"], f["line"])
        if k not in used:
            used.add(k); unique.append(f)
    findings = sorted(unique, key=lambda x:(-SEVERITY_WEIGHT[x["severity"]], x["line"]))
    score = max(0, 100 - sum(SEVERITY_WEIGHT[x["severity"]] for x in findings))
    critical = sum(x["severity"] == "Critical" for x in findings)
    high = sum(x["severity"] == "High" for x in findings)
    risk = "Critical" if critical else "High" if high else "Medium" if findings else "Low"
    agents = [
      {"name":"Code Intake Agent","status":"Complete","detail":f"Accepted {language} source ({len(lines)} lines)."},
      {"name":"Syntax & Structure Agent","status":"Complete","detail":"Python AST validation performed." if ext==".py" else "Language-aware structure checks limited for this file type."},
      {"name":"Bug Detection Agent","status":"Complete","detail":"Reliability patterns and selected AST checks evaluated."},
      {"name":"Security Analysis Agent","status":"Complete","detail":f"{len(findings)} candidate issue(s) identified by static rules."},
      {"name":"Fix Recommendation Agent","status":"Ready","detail":"Conservative suggestions available for review."},
      {"name":"Test Generation Agent","status":"Ready","detail":"Suggested test cases generated from findings."},
      {"name":"Report Agent","status":"Complete","detail":"Scan report stored locally."}
    ]
    return {"language":language,"score":score,"risk":risk,"findings":findings,
            "agents":agents,"metrics":{"lines":len(lines),"characters":len(code),
            "findings":len(findings),"critical":critical,"high":high,
            "medium":sum(x["severity"]=="Medium" for x in findings),
            "low":sum(x["severity"]=="Low" for x in findings)},
            "summary": f"CodeSentry reviewed {len(lines)} lines and identified {len(findings)} candidate issue(s).",
            "disclaimer":"Static heuristic analysis only. Findings require human validation; absence of findings does not prove code is secure."}

def generate_fixed_code(filename, code, findings):
    changes = []
    fixed = code
    if Path(filename).suffix.lower() == ".py":
        # Safe, mechanical fix: replace bare except with Exception.
        updated = re.sub(r'(?m)^([ \t]*)except\s*:', r'\1except Exception:', fixed)
        if updated != fixed:
            fixed = updated
            changes.append("Replaced bare except clauses with except Exception.")
    if re.search(r'(?i)debug\s*=\s*True', fixed):
        updated = re.sub(r'(?i)debug\s*=\s*True', 'debug=False', fixed, count=1)
        if updated != fixed:
            fixed = updated
            changes.append("Changed debug=True to debug=False (verify your deployment configuration).")
    if not changes:
        changes.append("No safe automatic transformation was applied. Follow the finding-specific recommendations.")
    return fixed, changes

def generate_test_suggestions(filename, code, findings):
    tests = []
    if Path(filename).suffix.lower() == ".py":
        tests.append("Run: python -m py_compile your_file.py (checks Python syntax).")
    if not findings:
        tests += ["Test normal valid inputs.", "Test empty, null, malformed, and boundary inputs.", "Test expected error handling and authorization paths."]
    for f in findings:
        title = f["title"].lower()
        if "sql" in title:
            tests.append("Security test: submit quotes, comment markers, and unexpected types; verify parameterized queries are used.")
        elif "secret" in title or "password" in title:
            tests.append("Secret scan: verify no credentials remain in source, logs, or version history.")
        elif "command" in title or "eval" in title:
            tests.append("Injection test: pass shell metacharacters and untrusted expressions; verify they are treated as data.")
        elif "html" in title:
            tests.append("XSS test: submit HTML/script payloads and verify output is safely encoded.")
        elif "division" in title:
            tests.append("Boundary test: check denominator values of zero, positive, negative, and None.")
        elif "syntax" in title:
            tests.append("Re-run the Python parser/compiler after correcting the reported line.")
        else:
            tests.append(f"Review and test: {f['title']} — confirm the recommended mitigation works.")
    return list(dict.fromkeys(tests))
