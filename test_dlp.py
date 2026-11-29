
import unittest
from io import BytesIO

from docx import Document
from pypdf import PdfWriter

from dlp_engine import (
    luhn_valid,
    verhoeff_valid,
    aadhaar_valid,
    scan_sensitive_data,
    classify_document,
    extract_text,
    inspect_document,
    DLPError,
)


class TestAdvancedDLP(unittest.TestCase):

    def test_valid_credit_card(self):
        self.assertTrue(
            luhn_valid("4111 1111 1111 1111")
        )

    def test_invalid_credit_card(self):
        self.assertFalse(
            luhn_valid("4111 1111 1111 1112")
        )

    def test_verhoeff_checksum(self):
        self.assertTrue(verhoeff_valid("2363"))
        self.assertFalse(verhoeff_valid("2364"))

    def test_aadhaar_checksum(self):
        prefix = "23456789012"

        valid = [
            prefix + str(i)
            for i in range(10)
            if aadhaar_valid(prefix + str(i))
        ]

        self.assertEqual(len(valid), 1)

        self.assertFalse(
            aadhaar_valid("123456789012")
        )

    def test_pan_detection(self):
        findings = scan_sensitive_data(
            "PAN example ABCDE1234F"
        )

        self.assertTrue(
            any(
                item["type"] == "PAN Number"
                for item in findings
            )
        )

    def test_api_key_detection(self):
        findings = scan_sensitive_data(
            "api_key=synthetic-test-key"
        )

        self.assertEqual(
            classify_document(findings),
            "Confidential"
        )

    def test_normal_document(self):
        result = inspect_document(
            "notes.txt",
            b"Meeting on Monday"
        )

        self.assertEqual(
            result["classification"],
            "Normal"
        )

    def test_confidential_csv(self):
        result = inspect_document(
            "customers.csv",
            b"name,card\nTest,4111111111111111"
        )

        self.assertEqual(
            result["classification"],
            "Confidential"
        )

    def test_docx_extraction(self):
        document = Document()

        document.add_paragraph(
            "PAN example ABCDE1234F"
        )

        output = BytesIO()
        document.save(output)

        result = inspect_document(
            "test.docx",
            output.getvalue()
        )

        self.assertEqual(
            result["classification"],
            "Confidential"
        )

    def test_docx_table_extraction(self):
        document = Document()
        table = document.add_table(
            rows=1, cols=1
        )

        table.cell(0, 0).text = (
            "api_key=synthetic-test-key"
        )

        output = BytesIO()
        document.save(output)

        result = inspect_document(
            "table.docx",
            output.getvalue()
        )

        self.assertEqual(
            result["classification"],
            "Confidential"
        )

    def test_blank_pdf_rejected(self):
        writer = PdfWriter()

        writer.add_blank_page(
            width=100, height=100
        )

        output = BytesIO()
        writer.write(output)

        with self.assertRaises(DLPError):
            extract_text(
                "blank.pdf",
                output.getvalue()
            )

    def test_unsupported_extension(self):
        with self.assertRaises(DLPError):
            extract_text(
                "test.exe",
                b"test data"
            )

    def test_invalid_pdf(self):
        with self.assertRaises(DLPError):
            extract_text(
                "invalid.pdf",
                b"This is not a PDF document"
            )

    def test_empty_document(self):
        with self.assertRaises(DLPError):
            extract_text("empty.txt", b"")

    def test_file_size_limit(self):
        with self.assertRaises(DLPError):
            extract_text(
                "large.txt",
                b"x" * (6 * 1024 * 1024)
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
