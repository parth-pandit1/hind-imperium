"""End-to-end API integration tests matching frontend contract."""

import io
from pathlib import Path
from fastapi.testclient import TestClient


def test_health_check(client: TestClient):
    """Health check endpoint returns status ok."""
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["service"] == "Hind Imperium"


def test_upload_and_e2e_scan(client: TestClient, eicar_file: Path):
    """Upload sample, trigger analysis pipeline, and fetch complete report."""
    eicar_bytes = eicar_file.read_bytes()

    # 1. POST /api/v1/scans (Upload)
    upload_res = client.post(
        "/api/v1/scans",
        files={"file": ("eicar.com", io.BytesIO(eicar_bytes), "application/octet-stream")},
    )
    assert upload_res.status_code == 202
    scan_id = upload_res.json()["id"]
    assert scan_id

    # 2. GET /api/v1/scans/{id}
    report_res = client.get(f"/api/v1/scans/{scan_id}")
    assert report_res.status_code == 200
    report = report_res.json()

    assert report["id"] == scan_id
    assert report["filename"] == "eicar.com"
    assert report["status"] == "done"
    assert report["progress_stage"] == "done"
    assert report["score"]["severity"] == "critical"
    assert report["score"]["value"] >= 80
    assert any(m["rule"] == "eicar_test_file" for m in report["yara"])

    # Contract checks
    assert "intel" in report
    assert "virustotal" in report["intel"]
    assert "malwarebazaar" in report["intel"]
    assert "ai" in report
    assert "entropy" in report
    assert "strings" in report
    assert "iocs" in report

    # 3. GET /api/v1/scans (List past scans)
    list_res = client.get("/api/v1/scans")
    assert list_res.status_code == 200
    list_data = list_res.json()
    assert list_data["total"] >= 1
    assert any(item["id"] == scan_id for item in list_data["items"])

    # 4. GET /api/v1/scans with severity filter
    filtered_res = client.get("/api/v1/scans?severity=critical")
    assert filtered_res.status_code == 200
    assert any(item["id"] == scan_id for item in filtered_res.json()["items"])

    # 5. GET /api/v1/stats
    stats_res = client.get("/api/v1/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert stats["total_scans"] >= 1
    assert stats["threats_detected"] >= 1


def test_hash_lookup_existing(client: TestClient, eicar_file: Path):
    """Querying an existing hash returns the existing scan ID."""
    eicar_bytes = eicar_file.read_bytes()
    upload_res = client.post(
        "/api/v1/scans",
        files={"file": ("eicar.com", io.BytesIO(eicar_bytes), "application/octet-stream")},
    )
    scan_id = upload_res.json()["id"]
    report = client.get(f"/api/v1/scans/{scan_id}").json()
    sha256 = report["sha256"]

    # Hash lookup
    lookup_res = client.post("/api/v1/scans/hash", json={"hash": sha256})
    assert lookup_res.status_code == 200
    assert lookup_res.json()["id"] == scan_id


def test_hash_lookup_unknown(client: TestClient):
    """Querying an unknown hash creates a local record and returns an id."""
    dummy_sha256 = "0" * 64
    res = client.post("/api/v1/scans/hash", json={"hash": dummy_sha256})
    assert res.status_code == 200
    new_id = res.json()["id"]
    assert new_id

    # Verify report is accessible
    report_res = client.get(f"/api/v1/scans/{new_id}")
    assert report_res.status_code == 200


def test_reject_empty_file(client: TestClient):
    """Empty files (0 bytes) are rejected with HTTP 400."""
    res = client.post(
        "/api/v1/scans",
        files={"file": ("empty.bin", io.BytesIO(b""), "application/octet-stream")},
    )
    assert res.status_code == 400
    assert "empty" in res.json()["detail"].lower()


def test_reject_invalid_hash(client: TestClient):
    """Invalid hash formats are rejected with HTTP 400."""
    res = client.post("/api/v1/scans/hash", json={"hash": "not_a_valid_hash"})
    assert res.status_code == 400


def test_scan_not_found(client: TestClient):
    """Non-existent scan IDs return HTTP 404."""
    res = client.get("/api/v1/scans/00000000-0000-0000-0000-000000000000")
    assert res.status_code == 404
