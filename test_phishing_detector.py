
import unittest
from phishing_detector import (
    detect_phrases,
    calculate_risk,
    get_risk_level,
    extract_urls,
    analyse_urls
)


class TestPhishingDetector(unittest.TestCase):

    def test_detect_phrases(self):
        email = "URGENT! Please reset your password."
        result = detect_phrases(email)

        self.assertIn("urgent", result)
        self.assertIn("password", result)
        self.assertIn("reset your password", result)

    def test_calculate_risk(self):
        detected_words = ["urgent", "password"]
        suspicious_urls = []

        result = calculate_risk(detected_words, suspicious_urls)

        self.assertEqual(result, 20)

    def test_risk_level(self):
        self.assertEqual(get_risk_level(10), "LOW")
        self.assertEqual(get_risk_level(30), "MEDIUM")
        self.assertEqual(get_risk_level(60), "HIGH")

    def test_extract_urls(self):
        email = "Visit https://example.com and www.google.com"
        result = extract_urls(email)

        self.assertEqual(len(result), 2)

    def test_no_urls(self):
        email = "Hello, this is a normal email."
        result = extract_urls(email)

        self.assertEqual(result, [])

    def test_detect_http_url(self):
        urls = ["http://example.com"]
        result = analyse_urls(urls)

        self.assertTrue(
            any("Unencrypted HTTP connection" in reasons
                for url, reasons in result)
        )

    def test_detect_shortener(self):
        urls = ["https://bit.ly/example"]
        result = analyse_urls(urls)

        self.assertTrue(
            any("URL shortener detected" in reasons
                for url, reasons in result)
        )
if __name__ == "__main__":
    unittest.main()


    