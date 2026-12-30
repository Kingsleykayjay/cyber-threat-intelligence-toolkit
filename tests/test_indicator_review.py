import tempfile
import unittest
from pathlib import Path

from indicator_review import load, summarize, validate

BASE = {
    "indicator": "192.0.2.5", "type": "ipv4", "source": "fictional-log",
    "confidence": "low", "status": "unverified", "synthetic": "true",
    "note": "example only",
}


class TestIndicatorReview(unittest.TestCase):
    def test_fixture(self):
        rows = load(Path(__file__).resolve().parents[1] / "examples/synthetic_indicators.csv")
        self.assertEqual(validate(rows), [])
        self.assertEqual(summarize(rows)["total"], 4)
        self.assertEqual(summarize(rows)["type"], {"domain": 2, "ipv4": 2})

    def test_reserved_domain(self):
        self.assertEqual(validate([dict(BASE, type="domain", indicator="demo.example")]), [])
        self.assertTrue(validate([dict(BASE, type="domain", indicator="example.com")]))

    def test_non_documentation_ip(self):
        self.assertTrue(validate([dict(BASE, indicator="10.0.0.5")]))

    def test_bad_ip(self):
        self.assertTrue(validate([dict(BASE, indicator="192.0.2.999")]))

    def test_synthetic_required(self):
        self.assertTrue(validate([dict(BASE, synthetic="false")]))

    def test_duplicate(self):
        self.assertTrue(validate([BASE, BASE.copy()]))

    def test_bad_enums(self):
        self.assertTrue(validate([dict(BASE, confidence="certain", status="malicious")]))

    def test_missing_field(self):
        self.assertTrue(validate([dict(BASE, note="")]))

    def test_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.csv"
            p.write_text("wrong,fields\na,b\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load(p)


if __name__ == "__main__":
    unittest.main()
