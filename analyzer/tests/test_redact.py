import json
import unittest

from tests import helpers  # noqa: F401  (thêm analyzer/ vào sys.path)
from app.redact import MAX_BODY, Redactor, is_sensitive_name, is_sensitive_variable


class SensitiveNameTest(unittest.TestCase):
    def test_sensitive(self):
        for name in ["password", "Password", "user_password", "pwd", "pass", "api_key", "apiKey",
                     "access_token", "sessionid", "user[password]", "json.user.pwd", "otp", "csrf_token"]:
            self.assertTrue(is_sensitive_name(name), name)

    def test_not_sensitive(self):
        # So theo thành phần của tên, không theo chuỗi con
        for name in ["username", "author", "bypass", "passenger", "keyword", "q", "email", "content", "id"]:
            self.assertFalse(is_sensitive_name(name), name)

    def test_variables(self):
        self.assertTrue(is_sensitive_variable("ARGS:password"))
        self.assertTrue(is_sensitive_variable("ARGS_POST:json.user.pwd"))
        self.assertTrue(is_sensitive_variable("REQUEST_COOKIES:theme"))  # mọi giá trị cookie
        self.assertTrue(is_sensitive_variable("REQUEST_HEADERS:Authorization"))
        self.assertFalse(is_sensitive_variable("REQUEST_HEADERS:Host"))
        self.assertFalse(is_sensitive_variable("ARGS:q"))
        self.assertFalse(is_sensitive_variable("ARGS_NAMES:password"))  # chỉ là tên tham số
        self.assertFalse(is_sensitive_variable("REQUEST_COOKIES_NAMES:sid"))


class RedactorTest(unittest.TestCase):
    def setUp(self):
        self.r = Redactor()

    def test_query_masks_value_keeps_name(self):
        out = self.r.query("username=alice&password=alice123&remember=1")
        self.assertEqual(out, "username=alice&password=[REDACTED:8]&remember=1")
        self.assertEqual(self.r.count, 1)

    def test_uri(self):
        self.assertEqual(self.r.uri("/reset?token=abcdef&page=2"), "/reset?token=[REDACTED:6]&page=2")
        self.assertEqual(self.r.uri("/search?q=laptop"), "/search?q=laptop")
        self.assertEqual(self.r.uri("/"), "/")
        self.assertEqual(self.r.count, 1)

    def test_percent_encoded_name(self):
        # Tên tham số bị mã hóa URL vẫn được nhận ra
        self.assertEqual(self.r.query("pass%77ord=x1"), "pass%77ord=[REDACTED:2]")

    def test_headers(self):
        out = self.r.headers({
            "Host": "localhost:8080",
            "Cookie": "sid=abc123; theme=dark",
            "Authorization": "Bearer eyJabc.def.ghi",
            "X-Api-Key": "k-123",
        })
        self.assertEqual(out["Host"], "localhost:8080")
        self.assertEqual(out["Cookie"], "sid=[REDACTED:6]; theme=[REDACTED:4]")
        self.assertEqual(out["Authorization"], "Bearer [REDACTED:14]")
        self.assertEqual(out["X-Api-Key"], "[REDACTED:5]")

    def test_urlencoded_body(self):
        out = self.r.body("username=alice&password=Secret-99", "application/x-www-form-urlencoded")
        self.assertEqual(out, "username=alice&password=[REDACTED:9]")

    def test_json_body_nested(self):
        body = json.dumps({"user": {"name": "an", "password": "p@ss"}, "items": [{"token": "t1"}], "n": 1})
        out = json.loads(self.r.body(body, "application/json; charset=utf-8"))
        self.assertEqual(out["user"], {"name": "an", "password": "[REDACTED:4]"})
        self.assertEqual(out["items"], [{"token": "[REDACTED:2]"}])
        self.assertEqual(out["n"], 1)

    def test_broken_json_falls_back_to_text(self):
        out = self.r.body('{"password": "abc", "x": ', "application/json")
        self.assertNotIn("abc", out)

    def test_multipart(self):
        b = "----B"
        body = (f"--{b}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nLe Hoa\r\n"
                f"--{b}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nHoa@2026\r\n"
                f"--{b}--\r\n")
        out = self.r.body(body, f"multipart/form-data; boundary={b}")
        self.assertIn("Le Hoa", out)
        self.assertNotIn("Hoa@2026", out)
        self.assertIn("[REDACTED:8]", out)

    def test_nested_sensitive_value_is_masked_as_a_whole(self):
        body = json.dumps({"credentials": {"value": "sample value"}, "items": [{"name": "public"}]})
        redacted = json.loads(self.r.body(body, "application/json"))
        self.assertTrue(redacted["credentials"].startswith("[REDACTED:"))
        self.assertEqual(redacted["items"], [{"name": "public"}])

    def test_unknown_content_type_text_fallback(self):
        out = self.r.body("user=an password=hunter2 note=ok", "text/plain")
        self.assertNotIn("hunter2", out)
        self.assertIn("note=ok", out)

    def test_no_double_mask(self):
        once = self.r.query("password=abc")
        self.assertEqual(self.r.body(once, "application/x-www-form-urlencoded"), once)

    def test_body_truncated(self):
        out = self.r.body("a" * (MAX_BODY + 100), "text/plain")
        self.assertLess(len(out), MAX_BODY + 100)
        self.assertIn("cắt bớt", out)

    def test_rule_data_sensitive_variable(self):
        data = "Matched Data: abc found within ARGS:password: abc-Secret"
        out = self.r.rule_data(data, "ARGS:password")
        self.assertNotIn("Secret", out)
        self.assertIn("ARGS:password", out)

    def test_rule_data_variable_only_in_text(self):
        out = self.r.rule_data("Matched Data: x found within ARGS_POST:pwd: x-Secret", "")
        self.assertNotIn("Secret", out)

    def test_rule_data_normal_kept(self):
        data = "Matched Data: laptop found within ARGS:q: laptop"
        self.assertEqual(self.r.rule_data(data, "ARGS:q"), data)
        self.assertEqual(self.r.count, 0)


if __name__ == "__main__":
    unittest.main()
