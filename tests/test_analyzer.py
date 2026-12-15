import unittest
from analyzer import analyze_project, generate_fixed_code, generate_test_suggestions

class AnalyzerTests(unittest.TestCase):
    def test_python_syntax_error_detected(self):
        result = analyze_project("broken.py", "def broken(:\n    pass")
        self.assertTrue(any(x["id"] == "PY_SYNTAX" for x in result["findings"]))

    def test_hardcoded_secret_detected(self):
        result = analyze_project("sample.py", 'API_KEY = "abc123456789"')
        self.assertTrue(any("secret" in x["title"].lower() for x in result["findings"]))

    def test_mutable_default_detected(self):
        result = analyze_project("sample.py", "def add(x, items=[]):\n    items.append(x)\n    return items")
        self.assertTrue(any(x["id"] == "PY_MUTABLE_DEFAULT" for x in result["findings"]))

    def test_score_in_range(self):
        result = analyze_project("safe.py", "def hello():\n    return 'hello'")
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)

    def test_fix_replaces_bare_except(self):
        fixed, changes = generate_fixed_code("a.py", "try:\n    pass\nexcept:\n    pass", [])
        self.assertIn("except Exception:", fixed)
        self.assertTrue(changes)

    def test_test_suggestions_present(self):
        tests = generate_test_suggestions("a.py", "print('hi')", [])
        self.assertTrue(len(tests) > 0)

if __name__ == "__main__":
    unittest.main()
