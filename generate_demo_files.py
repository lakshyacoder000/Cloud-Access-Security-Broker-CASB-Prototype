
from pathlib import Path

from docx import Document
from pypdf import PdfWriter
from pypdf.generic import (
    DictionaryObject,
    NameObject,
    DecodedStreamObject,
    ArrayObject,
    NumberObject,
)

from dlp_engine import aadhaar_valid


folder = Path("demo_documents")
folder.mkdir(exist_ok=True)

# Generate a synthetic checksum-valid ID.
prefix = "23456789012"

synthetic_id = next(
    prefix + str(i)
    for i in range(10)
    if aadhaar_valid(prefix + str(i))
)

formatted_id = (
    synthetic_id[:4] + " " +
    synthetic_id[4:8] + " " +
    synthetic_id[8:]
)


# 1. Normal text file

(folder / "normal_notes.txt").write_text(
    "Team meeting on Monday.\n"
    "Project presentation on Tuesday.\n"
    "Complete the documentation.",
    encoding="utf-8",
)


# 2. Confidential CSV file

(folder / "confidential_customers.csv").write_text(
    "name,card,email\n"
    "Demo Customer,4111 1111 1111 1111,"
    "customer@example.com\n"
    "Test Customer,5555 5555 5555 4444,"
    "test@example.com\n",
    encoding="utf-8",
)


# 3. Credentials text file

(folder / "credentials.txt").write_text(
    "DEMONSTRATION DATA ONLY\n"
    "api_key=synthetic-demo-key\n"
    "password=not-a-real-password\n"
    "secret=example-test-secret\n",
    encoding="utf-8",
)


# 4. Confidential Word document

document = Document()

document.add_heading(
    "Synthetic KYC Document",
    level=1
)

document.add_paragraph(
    "Demonstration data only. "
    "Not an actual customer record."
)

document.add_paragraph(
    f"Aadhaar-like test ID: {formatted_id}"
)

document.add_paragraph(
    "PAN format example: ABCDE1234F"
)

document.add_paragraph(
    "Email: demo@example.com"
)

document.save(
    folder / "confidential_kyc.docx"
)


# 5. Normal Word document

document = Document()

document.add_heading(
    "Project Summary",
    level=1
)

document.add_paragraph(
    "Cloud security project presentation."
)

document.save(
    folder / "normal_project.docx"
)


# 6. Text-based PDF document

writer = PdfWriter()

page = writer.add_blank_page(
    width=595,
    height=842
)

font = DictionaryObject({
    NameObject("/Type"): NameObject("/Font"),
    NameObject("/Subtype"): NameObject("/Type1"),
    NameObject("/BaseFont"): NameObject("/Helvetica"),
})

page[NameObject("/Resources")] = DictionaryObject({
    NameObject("/Font"): DictionaryObject({
        NameObject("/F1"): font
    })
})

content = DecodedStreamObject()

content.set_data(
    b"BT /F1 16 Tf 50 780 Td "
    b"(Synthetic Confidential Report) Tj "
    b"0 -30 Td "
    b"(PAN example: ABCDE1234F) Tj "
    b"0 -30 Td "
    b"(Test card: 4111 1111 1111 1111) Tj ET"
)

page[NameObject("/Contents")] = writer._add_object(
    content
)

with open(
    folder / "confidential_report.pdf", "wb"
) as output:
    writer.write(output)


print("\nDemo documents generated successfully:\n")

for file in sorted(folder.iterdir()):
    print(" -", file)
