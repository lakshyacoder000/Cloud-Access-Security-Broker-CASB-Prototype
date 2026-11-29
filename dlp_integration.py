
from flask import (
    request,
    jsonify,
    render_template,
)

from werkzeug.utils import secure_filename

from dlp_engine import (
    inspect_document,
    DLPError,
    MAX_FILE_SIZE,
)


def merge_findings(legacy, advanced):
    merged = {}

    validated = {
        "Credit Card (Luhn Validated)",
        "Aadhaar-like ID (Checksum Validated)"
    }

    # Preserve legacy findings for conservative policy checks.
    for item in legacy:
        finding = dict(item)
        key = finding["type"]

        if key in ("Credit Card", "Aadhaar Number"):
            finding["type"] = (
                key + " (Unverified Pattern)"
            )
            key = finding["type"]

        merged[key] = finding

    # Add advanced findings with checksum validation.
    for item in advanced:
        key = item["type"]

        if key in merged:
            merged[key]["count"] = max(
                merged[key]["count"],
                item["count"]
            )
        else:
            merged[key] = dict(item)

    return list(merged.values())


def install_dlp(
    app,
    users,
    files,
    locked,
    current_user,
    login_required,
    can_view,
    add_file,
    file_view,
    dlp_scan,
    is_sensitive,
    is_malware,
    log,
    alert,
):
    import time

    @app.get("/dlp-dashboard")
    @login_required
    def dlp_dashboard():
        return render_template("dlp_dashboard.html")

    @app.post("/api/dlp/upload")
    @login_required
    def upload_document():
        user = current_user()

        if locked.get(user, 0) > time.time():
            log(
                user, "UPLOAD", "-", "BLOCKED",
                "Account locked"
            )

            return jsonify(
                error="Account is locked"
            ), 423

        if users[user]["role"] == "external":
            log(
                user, "UPLOAD", "-", "BLOCKED",
                "External user document upload"
            )

            return jsonify(
                error="External users cannot upload"
            ), 403

        # Allow a small amount of multipart overhead.
        if (
            request.content_length is not None
            and request.content_length >
                MAX_FILE_SIZE + 65536
        ):
            return jsonify(
                error="Maximum file size is 5 MB"
            ), 413

        uploaded = request.files.get("file")

        if uploaded is None:
            return jsonify(
                error="Please select a document"
            ), 400

        name = secure_filename(
            uploaded.filename or ""
        )

        if not name:
            return jsonify(
                error="Invalid filename"
            ), 400

        visibility = request.form.get(
            "visibility", "private"
        )

        if visibility not in ("private", "public"):
            return jsonify(
                error="Invalid visibility"
            ), 400

        data = uploaded.stream.read(
            MAX_FILE_SIZE + 1
        )

        if len(data) > MAX_FILE_SIZE:
            log(
                user, "UPLOAD", name, "BLOCKED",
                "Document size limit exceeded"
            )

            return jsonify(
                error="Maximum file size is 5 MB"
            ), 413

        # Original malware policy remains active.
        if is_malware(
            name,
            data.decode("latin-1")
        ):
            log(
                user, "UPLOAD", name, "BLOCKED",
                "Malware signature or extension"
            )

            alert(
                "high", user,
                f"Malware upload blocked: {name}"
            )

            return jsonify(
                error="BLOCKED: malware detected"
            ), 403

        try:
            inspection = inspect_document(
                name, data
            )

        except DLPError as error:
            log(
                user, "UPLOAD", name, "BLOCKED",
                str(error)
            )

            return jsonify(
                error=str(error),
                decision="BLOCKED",
            ), 422

        text = inspection["text"]

        # Also scan the extracted document text.
        if is_malware(name, text):
            log(
                user, "UPLOAD", name, "BLOCKED",
                "Malware signature in document"
            )

            alert(
                "high", user,
                f"Malware detected in {name}"
            )

            return jsonify(
                error="BLOCKED: malware detected"
            ), 403

        findings = merge_findings(
            dlp_scan(text),
            inspection["findings"],
        )

        sensitive = is_sensitive(findings)

        classification = (
            "Confidential"
            if sensitive
            else inspection["classification"]
        )

        scan_result = {
            "filename": name,
            "file_type": inspection["file_type"],
            "size_bytes": len(data),
            "characters_scanned":
                inspection["characters_scanned"],
            "classification": classification,
            "findings": findings,
        }

        if sensitive and visibility == "public":

            types = ", ".join(
                item["type"] for item in findings
            )

            log(
                user, "UPLOAD", name, "BLOCKED",
                f"Advanced DLP: {types}"
            )

            alert(
                "high", user,
                f"Advanced DLP prevented a leak: {name}"
            )

            return jsonify(
                error=(
                    "BLOCKED: confidential documents "
                    "cannot be uploaded publicly"
                ),
                decision="BLOCKED",
                scan=scan_result,
            ), 403

        # Reuse the existing CASB file store.
        stored = add_file(
            user, name, text, visibility
        )

        # Preserve original bytes for authorized download.
        stored["raw_bytes"] = data
        stored["document_type"] = inspection["file_type"]
        stored["size_bytes"] = len(data)
        stored["advanced_dlp"] = True

        stored["findings"] = findings

        # Keep original Normal/Confidential labels
        # compatible with existing sharing policies.
        stored["label"] = (
            "Confidential"
            if sensitive
            else "Normal"
        )

        stored["classification"] = classification

        if sensitive:
            alert(
                "medium", user,
                f"Advanced DLP classified {name} "
                "as Confidential"
            )

        # This also feeds the existing AI risk engine.
        log(
            user, "UPLOAD", name, "ALLOWED",
            f"Advanced DLP: {classification}"
        )

        return jsonify(
            message="Document scanned and uploaded",
            decision="ALLOWED",
            scan=scan_result,
            file=file_view(stored),
        )

    @app.get("/api/dlp/documents")
    @login_required
    def list_documents():
        user = current_user()
        documents = []

        for file in files.values():
            if not file.get("advanced_dlp"):
                continue

            if not can_view(user, file):
                continue

            documents.append({
                "id": file["id"],
                "name": file["name"],
                "owner": file["owner"],
                "visibility": file["visibility"],
                "classification":
                    file["classification"],
                "size_bytes": file["size_bytes"],
                "findings": file["findings"],
                "created": file["created"],
            })

        return jsonify(documents)
