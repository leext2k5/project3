import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class FeedbackTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        folder = Path(temporary.name)
        env = patch.dict("os.environ", {"DB_PATH": str(folder / "web.db"), "UPLOAD_DIR": str(folder / "uploads")})
        source = Path(__file__).resolve().parents[1] / "app.py"
        spec = importlib.util.spec_from_file_location("test_lab_web", source)
        self.web = importlib.util.module_from_spec(spec)
        self.addCleanup(sys.modules.pop, spec.name, None)
        sys.modules[spec.name] = self.web
        with env:
            spec.loader.exec_module(self.web)
        self.client = self.web.app.test_client()

    def test_feedback_persists_and_confirmation_is_shown_once(self):
        result = self.client.post("/feedback", data={"content": "Góp ý mẫu"}, follow_redirects=True)
        self.assertIn("Đã gửi góp ý", result.text)
        self.web.init_db()
        result = self.client.get("/feedback")
        self.assertIn("Góp ý mẫu", result.text)
        self.assertNotIn("Đã gửi góp ý", result.text)

    def test_empty_feedback_is_reported_as_error(self):
        result = self.client.post("/feedback", data={"content": " "})
        self.assertEqual(result.status_code, 400)
        self.assertIn('role="alert"', result.text)
        self.assertNotIn("Đã gửi góp ý", self.client.get("/feedback?sent=1").text)
        self.assertEqual(self.client.post("/api/feedback", json={"content": " "}).status_code, 400)
