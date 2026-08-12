"""Tests for json-mask."""

import json
import subprocess
import sys
import unittest
from io import StringIO

# Import the module under test
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from mask import (
    build_matcher,
    redact,
    DEFAULT_PATTERNS,
    DEFAULT_REPLACEMENT,
    mask_value,
    exact_field_pattern,
)


def make_matcher(patterns=None):
    return build_matcher(patterns or DEFAULT_PATTERNS)


class TestMaskValue(unittest.TestCase):
    def test_string_long(self):
        m = mask_value("supersecret", "[X]")
        self.assertIn("[X]", m)
        self.assertNotEqual(m, "supersecret")

    def test_string_short(self):
        self.assertEqual(mask_value("abc", "[X]"), "[X]")

    def test_integer(self):
        self.assertEqual(mask_value(12345, "[X]"), 0)

    def test_none(self):
        self.assertEqual(mask_value(None, "[X]"), "[X]")

    def test_bool(self):
        self.assertEqual(mask_value(True, "[X]"), "[X]")


class TestRedact(unittest.TestCase):
    def setUp(self):
        self.matcher = make_matcher()

    def test_basic_password(self):
        obj = {"password": "secret123", "user": "alice"}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertNotEqual(result["password"], "secret123")
        self.assertEqual(result["user"], "alice")

    def test_nested_token(self):
        # 'auth' itself matches — the whole dict gets replaced
        obj = {"auth": {"token": "abc123", "expires": 3600}}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(result["auth"], DEFAULT_REPLACEMENT)

    def test_nested_token_no_auth_key(self):
        # When parent key is clean, nested token should be redacted
        obj = {"credentials": {"token": "abc123", "expires": 3600}}
        # 'credentials' matches — whole thing replaced
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(result["credentials"], DEFAULT_REPLACEMENT)

    def test_nested_token_clean_parent(self):
        # Parent key is clean, child 'token' key should be redacted
        obj = {"config": {"token": "abc123", "expires": 3600}}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertIn(DEFAULT_REPLACEMENT, result["config"]["token"])
        self.assertEqual(result["config"]["expires"], 3600)

    def test_list_of_objects(self):
        obj = [
            {"api_key": "key1", "name": "service1"},
            {"api_key": "key2", "name": "service2"},
        ]
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        for item in result:
            self.assertIn(DEFAULT_REPLACEMENT, item["api_key"])
            self.assertNotIn(DEFAULT_REPLACEMENT, item["name"])

    def test_deeply_nested(self):
        obj = {"level1": {"level2": {"level3": {"password": "deep"}}}}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(
            result["level1"]["level2"]["level3"]["password"], DEFAULT_REPLACEMENT
        )

    def test_no_sensitive_fields(self):
        obj = {"name": "Alice", "age": 30, "email": "alice@example.com"}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(result, obj)

    def test_case_insensitive(self):
        obj = {"PASSWORD": "secret", "Api_Key": "key123"}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertNotEqual(result["PASSWORD"], "secret")
        self.assertNotEqual(result["Api_Key"], "key123")

    def test_integer_password(self):
        obj = {"pin": 1234}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(result["pin"], 0)

    def test_none_value(self):
        obj = {"secret": None}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(result["secret"], DEFAULT_REPLACEMENT)

    def test_stats_collected(self):
        obj = {"password": "x", "user": "alice"}
        stats = {}
        redact(obj, self.matcher, DEFAULT_REPLACEMENT, stats=stats)
        self.assertIn("password", stats)
        self.assertNotIn("user", stats)

    def test_empty_object(self):
        self.assertEqual(redact({}, self.matcher, DEFAULT_REPLACEMENT), {})

    def test_empty_list(self):
        self.assertEqual(redact([], self.matcher, DEFAULT_REPLACEMENT), [])

    def test_list_value_under_sensitive_key(self):
        obj = {"credentials": ["user:pass", "admin:secret"]}
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(result["credentials"], DEFAULT_REPLACEMENT)

    def test_dict_value_under_sensitive_key(self):
        obj = {"auth": {"user": "alice", "pass": "pw"}}
        # 'auth' matches — the whole nested dict should be replaced
        result = redact(obj, self.matcher, DEFAULT_REPLACEMENT)
        self.assertEqual(result["auth"], DEFAULT_REPLACEMENT)

    def test_custom_replacement(self):
        obj = {"password": "secret"}
        result = redact(obj, self.matcher, "***")
        self.assertIn("***", result["password"])

    def test_custom_pattern(self):
        matcher = build_matcher([r"ssn"])
        obj = {"ssn": "123-45-6789", "name": "Bob"}
        result = redact(obj, matcher, DEFAULT_REPLACEMENT)
        self.assertNotEqual(result["ssn"], "123-45-6789")
        self.assertEqual(result["name"], "Bob")

    def test_exact_field_pattern_does_not_match_substrings(self):
        matcher = build_matcher([exact_field_pattern("id")])
        obj = {"id": "1234", "userid": "keep", "identity": "keep"}
        result = redact(obj, matcher, DEFAULT_REPLACEMENT)
        self.assertNotEqual(result["id"], "1234")
        self.assertEqual(result["userid"], "keep")
        self.assertEqual(result["identity"], "keep")


class TestCLI(unittest.TestCase):
    def run_mask(self, input_data, extra_args=None):
        cmd = [sys.executable, "mask.py"] + (extra_args or [])
        proc = subprocess.run(
            cmd,
            input=json.dumps(input_data),
            capture_output=True,
            text=True,
            cwd=__file__.rsplit("/", 1)[0],
        )
        return proc

    def test_basic_redaction(self):
        proc = self.run_mask({"password": "s3cr3t", "user": "alice"})
        self.assertEqual(proc.returncode, 0)
        output = json.loads(proc.stdout)
        self.assertNotEqual(output["password"], "s3cr3t")
        self.assertEqual(output["user"], "alice")

    def test_custom_fields(self):
        proc = self.run_mask(
            {"mysecret": "x", "safe": "y"}, ["--fields", "mysecret", "--only"]
        )
        self.assertEqual(proc.returncode, 0)
        output = json.loads(proc.stdout)
        self.assertNotEqual(output["mysecret"], "x")
        self.assertEqual(output["safe"], "y")

    def test_custom_fields_are_exact(self):
        proc = self.run_mask(
            {"id": "1234", "userid": "alice", "identity": "public"},
            ["--fields", "id", "--only"],
        )
        self.assertEqual(proc.returncode, 0)
        output = json.loads(proc.stdout)
        self.assertNotEqual(output["id"], "1234")
        self.assertEqual(output["userid"], "alice")
        self.assertEqual(output["identity"], "public")

    def test_pretty_output(self):
        proc = self.run_mask({"password": "x"}, ["--pretty"])
        self.assertEqual(proc.returncode, 0)
        # Pretty output should contain newlines
        self.assertIn("\n", proc.stdout)

    def test_dry_run_shows_info(self):
        input_data = {"password": "secret"}
        proc = self.run_mask(input_data, ["--dry-run"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("[dry-run]", proc.stderr)
        self.assertEqual(json.loads(proc.stdout), input_data)

    def test_no_sensitive_fields_dry_run(self):
        input_data = {"name": "Alice"}
        proc = self.run_mask(input_data, ["--dry-run"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No sensitive fields", proc.stderr)
        self.assertEqual(json.loads(proc.stdout), input_data)

    def test_invalid_json(self):
        cmd = [sys.executable, "mask.py"]
        proc = subprocess.run(
            cmd,
            input="not json at all",
            capture_output=True,
            text=True,
            cwd=__file__.rsplit("/", 1)[0],
        )
        # Should pass through with error on stderr (exit 1 when all lines failed)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("invalid JSON", proc.stderr)

    def test_list_defaults(self):
        cmd = [sys.executable, "mask.py", "--list-defaults"]
        proc = subprocess.run(
            cmd, capture_output=True, text=True, cwd=__file__.rsplit("/", 1)[0]
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("password", proc.stdout)

    def test_invalid_pattern_returns_usage_error(self):
        cmd = [sys.executable, "mask.py", "--pattern", "[", "--quiet"]
        proc = subprocess.run(
            cmd,
            input='{"safe":"value"}',
            capture_output=True,
            text=True,
            cwd=__file__.rsplit("/", 1)[0],
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid regex pattern", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_quiet_suppresses_stderr(self):
        proc = self.run_mask({"password": "secret"}, ["--quiet"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stderr, "")

    def test_custom_replacement(self):
        proc = self.run_mask({"password": "secret"}, ["--replacement", "***"])
        self.assertEqual(proc.returncode, 0)
        output = json.loads(proc.stdout)
        self.assertIn("***", output["password"])

    def test_ndjson_input(self):
        cmd = [sys.executable, "mask.py", "--quiet"]
        ndjson = '\n'.join([
            json.dumps({"password": "p1", "id": 1}),
            json.dumps({"token": "t2", "id": 2}),
        ])
        proc = subprocess.run(
            cmd,
            input=ndjson,
            capture_output=True,
            text=True,
            cwd=__file__.rsplit("/", 1)[0],
        )
        self.assertEqual(proc.returncode, 0)
        lines = [l for l in proc.stdout.strip().split("\n") if l]
        self.assertEqual(len(lines), 2)
        obj1 = json.loads(lines[0])
        obj2 = json.loads(lines[1])
        self.assertEqual(obj1["id"], 1)
        self.assertEqual(obj2["id"], 2)
        self.assertNotEqual(obj1["password"], "p1")
        self.assertNotEqual(obj2["token"], "t2")

    def test_dry_run_ndjson_preserves_stdout(self):
        cmd = [sys.executable, "mask.py", "--dry-run"]
        ndjson = '\n'.join([
            json.dumps({"password": "p1", "id": 1}),
            json.dumps({"token": "t2", "id": 2}),
        ])
        proc = subprocess.run(
            cmd,
            input=ndjson,
            capture_output=True,
            text=True,
            cwd=__file__.rsplit("/", 1)[0],
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.rstrip("\n"), ndjson)
        self.assertIn("[dry-run]", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
