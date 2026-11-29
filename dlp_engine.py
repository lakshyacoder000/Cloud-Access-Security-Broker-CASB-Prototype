
import re
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from pypdf import PdfReader
from docx import Document


MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_TEXT_SIZE = 500_000
MAX_UNCOMPRESSED_SIZE = 20 * 1024 * 1024
MAX_PDF_PAGES = 50

SUPPORTED_EXTENSIONS = {
    ".pdf", ".docx", ".txt", ".csv"
}


class DLPError(Exception):
    pass


# --------------------------------------------------
# CREDIT CARD VALIDATION - LUHN ALGORITHM
# --------------------------------------------------

def luhn_valid(number):
    digits = re.sub(r"[ -]", "", number)

    if not re.fullmatch(r"[0-9]{13,19}", digits):
        return False

    if len(set(digits)) == 1:
        return False

    total = 0

    for index, digit in enumerate(reversed(digits)):
        value = int(digit)

        if index % 2 == 1:
            value *= 2

            if value > 9:
                value -= 9

        total += value

    return total % 10 == 0


# --------------------------------------------------
# AADHAAR-LIKE IDENTIFIER - VERHOEFF CHECKSUM
# --------------------------------------------------

D_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]

P_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(number):
    digits = re.sub(r"[ -]", "", number)

    if not re.fullmatch(r"[0-9]+", digits):
        return False

    checksum = 0

    for index, digit in enumerate(reversed(digits)):
        checksum = D_TABLE[checksum][
            P_TABLE[index % 8][int(digit)]
        ]

    return checksum == 0


def aadhaar_valid(number):
    digits = re.sub(r"[ -]", "", number)

    return (
        bool(re.fullmatch(r"[2-9][0-9]{11}", digits))
        and verhoeff_valid(digits)
    )


# --------------------------------------------------
# ADVANCED SENSITIVE DATA DETECTION
# --------------------------------------------------

def scan_sensitive_data(text):
    findings = []

    def add_finding(name, count, severity):
        if count:
            findings.append({
                "type": name,
                "count": count,
                "severity": severity,
            })

    # Credit card candidates with Luhn validation
    cards = re.findall(
        r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])",
        text,
    )

    valid_cards = [
        card for card in cards
        if luhn_valid(card)
    ]

    add_finding(
        "Credit Card (Luhn Validated)",
        len(valid_cards),
        "high",
    )

    # Aadhaar-like identifiers
    aadhaar_candidates = re.findall(
        r"(?<![0-9])[0-9]{4}[ -]?[0-9]{4}"
        r"[ -]?[0-9]{4}(?![0-9])",
        text,
    )

    valid_aadhaar = [
        value for value in aadhaar_candidates
        if aadhaar_valid(value)
    ]

    add_finding(
        "Aadhaar-like ID (Checksum Validated)",
        len(valid_aadhaar),
        "high",
    )

    # PAN format detection
    pan = re.findall(
        r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        text.upper(),
    )

    add_finding(
        "PAN Number",
        len(pan),
        "high",
    )

    # Passwords, API keys, tokens and secrets
    credentials = re.findall(
        r"""(?i)\b(?:api[_ -]?key|access[_ -]?token|"""
        r"""password|passwd|secret|token|"""
        r"""client[_ -]?secret|private[_ -]?key)"""
        r"""["']?\s*[:=]\s*["']?[^\s"',;]+""",
        text,
    )

    add_finding(
        "Password/API Key",
        len(credentials),
        "high",
    )

    # Common credential prefixes
    prefixed_keys = re.findall(
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
        r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
        r"|\bsk-[A-Za-z0-9_-]{20,}\b",
        text,
    )

    add_finding(
        "Cloud/API Credential Pattern",
        len(prefixed_keys),
        "high",
    )

    emails = re.findall(
        r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b",
        text,
    )

    add_finding(
        "Email Address",
        len(emails),
        "low",
    )

    phones = re.findall(
        r"(?<![0-9])[6-9][0-9]{9}(?![0-9])",
        text,
    )

    add_finding(
        "Phone Number",
        len(phones),
        "medium",
    )

    keywords = re.findall(
        r"\b(?:strictly confidential|"
        r"internal use only|"
        r"trade secret|"
        r"salary details)\b",
        text,
        flags=re.IGNORECASE,
    )

    add_finding(
        "Confidential Business Information",
        len(keywords),
        "high",
    )

    return findings


# --------------------------------------------------
# CLASSIFICATION
# --------------------------------------------------

def classify_document(findings):
    if any(
        item["severity"] in ("high", "medium")
        for item in findings
    ):
        return "Confidential"

    if findings:
        return "Internal"

    return "Normal"


# --------------------------------------------------
# DOCUMENT EXTRACTION
# --------------------------------------------------

def extract_text(filename, data):
    extension = Path(filename).suffix.lower()

    if extension not in SUPPORTED_EXTENSIONS:
        raise DLPError("Unsupported document type")

    if not data:
        raise DLPError("Empty file")

    if len(data) > MAX_FILE_SIZE:
        raise DLPError("Maximum file size is 5 MB")

    try:
        if extension in (".txt", ".csv"):
            text = data.decode("utf-8-sig")

            if "\x00" in text:
                raise DLPError("Invalid text document")

        elif extension == ".pdf":
            reader = PdfReader(BytesIO(data))

            if reader.is_encrypted:
                raise DLPError(
                    "Encrypted PDF cannot be inspected"
                )

            if len(reader.pages) > MAX_PDF_PAGES:
                raise DLPError(
                    "PDF exceeds the 50-page limit"
                )

            # Reject embedded files which this prototype
            # cannot reliably inspect.
            root = reader.trailer["/Root"]
            names = root.get("/Names")

            if names and names.get_object().get(
                "/EmbeddedFiles"
            ):
                raise DLPError(
                    "PDF contains embedded files"
                )

            pages = []
            total = 0

            for page in reader.pages:
                page_text = page.extract_text() or ""

                if not page_text.strip():
                    raise DLPError(
                        "PDF contains a page without "
                        "extractable text; OCR required"
                    )

                total += len(page_text)

                if total > MAX_TEXT_SIZE:
                    raise DLPError(
                        "Extracted text exceeds limit"
                    )

                pages.append(page_text)

            text = "\n".join(pages)

        elif extension == ".docx":

            # Basic archive safety checks
            with ZipFile(BytesIO(data)) as archive:
                entries = archive.infolist()

                if len(entries) > 500:
                    raise DLPError(
                        "Document archive is too complex"
                    )

                total = sum(
                    item.file_size for item in entries
                )

                if total > MAX_UNCOMPRESSED_SIZE:
                    raise DLPError(
                        "Document archive exceeds limit"
                    )

                if any(
                    name.lower().startswith(
                        "word/embeddings/"
                    )
                    or name.lower().endswith(
                        "vbaproject.bin"
                    )
                    for name in archive.namelist()
                ):
                    raise DLPError(
                        "Embedded objects or macros "
                        "are not supported"
                    )

            document = Document(BytesIO(data))
            parts = []

            # Inspect body paragraphs and tables.
            for paragraph in document.paragraphs:
                parts.append(paragraph.text)

            for table in document.tables:
                for row in table.rows:
                    for cell in row.cells:
                        parts.append(cell.text)

            # Inspect headers and footers.
            for section in document.sections:
                for area in (
                    section.header,
                    section.footer,
                    section.first_page_header,
                    section.first_page_footer,
                    section.even_page_header,
                    section.even_page_footer,
                ):
                    for paragraph in area.paragraphs:
                        parts.append(paragraph.text)

                    for table in area.tables:
                        for row in table.rows:
                            for cell in row.cells:
                                parts.append(cell.text)

            text = "\n".join(parts)

        else:
            raise DLPError("Unsupported document")

    except DLPError:
        raise

    except Exception:
        raise DLPError(
            "Unable to read document. "
            "File may be invalid, encrypted or corrupted."
        ) from None

    if not text.strip():
        raise DLPError(
            "No extractable text found in document"
        )

    if len(text) > MAX_TEXT_SIZE:
        raise DLPError(
            "Extracted text exceeds scanning limit"
        )

    return text


def inspect_document(filename, data):
    text = extract_text(filename, data)
    findings = scan_sensitive_data(text)

    return {
        "filename": filename,
        "file_type": Path(filename).suffix.lower(),
        "size_bytes": len(data),
        "characters_scanned": len(text),
        "classification": classify_document(findings),
        "findings": findings,
        "text": text,
    }
