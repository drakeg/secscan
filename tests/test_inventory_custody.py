"""Sprint 82: tenant-scoped server custody metadata for unverified inventory."""

from __future__ import annotations

from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from fastapi import Request
from fastapi.testclient import TestClient
import pytest

from secscan.service import create_app
from secscan.tenant_inventory import TenantWorkloadInventoryStore


IMAGE = "123456789012.dkr.ecr.us-east-1.amazonaws.com/app@sha256:" + "a" * 64


def _snapshot(timestamp: str = "2026-11-28T19:00:00+00:00") -> dict[str, object]:
    return {
        "schema_version": 1,
        "generated_at": timestamp,
        "workload_count": 1,
        "workloads": [{
            "account_id": "123456789012",
            "region": "us-east-1",
            "cluster": "prod",
            "service": "api",
            "immutable_image_targets": [IMAGE],
        }],
    }


def _client(root: Path) -> TestClient:
    app = create_app(job_root=root, job_database=root / "jobs.db", runner=lambda _: 0)

    @app.middleware("http")
    async def fake_session(request: Request, call_next):
        tenant = request.headers.get("x-test-tenant")
        if tenant:
            request.state.secscan_user = SimpleNamespace(tenant_id=tenant)
        return await call_next(request)

    return TestClient(app)


def test_receipt_is_server_generated_and_tenant_scoped(tmp_path: Path) -> None:
    client = _client(tmp_path)
    url = "/api/v1/workload-inventory/ecs"
    headers = {"x-test-tenant": "alpha"}
    body = _snapshot()
    body["received_at"] = "1999-01-01T00:00:00+00:00"
    body["verification_status"] = "aws_verified"
    response = client.put(url, json=body, headers=headers)
    assert response.status_code == 200, response.text
    receipt = response.json()["receipt"]
    assert receipt["verification_status"] == "operator_provided_unverified"
    assert receipt["received_at"] != body["received_at"]
    assert datetime.fromisoformat(receipt["received_at"]).tzinfo is not None
    stored = client.get(url, headers=headers)
    assert stored.status_code == 200
    assert stored.json()["receipt"] == receipt
    normalized = stored.json()["snapshot"]
    assert "verification_status" not in normalized
    expected = hashlib.sha256(json.dumps(normalized, sort_keys=True).encode("utf-8")).hexdigest()
    assert receipt["snapshot_sha256"] == expected
    assert client.get(url, headers={"x-test-tenant": "beta"}).status_code == 404
    assert _client(tmp_path).get(url, headers=headers).json()["receipt"] == receipt


def test_older_snapshot_cannot_replace_newer_snapshot(tmp_path: Path) -> None:
    client = _client(tmp_path)
    url = "/api/v1/workload-inventory/ecs"
    headers = {"x-test-tenant": "alpha"}
    assert client.put(url, json=_snapshot(), headers=headers).status_code == 200
    before = client.get(url, headers=headers).json()
    older = _snapshot("2026-11-27T19:00:00+00:00")
    older["workloads"] = []
    older["workload_count"] = 0
    invalid = client.put(url, json=older, headers=headers)
    assert invalid.status_code == 422
    assert client.get(url, headers=headers).json() == before
    assert client.put(url, json=_snapshot(), headers={"x-test-tenant": "beta"}).status_code == 200
    assert client.get(url, headers={"x-test-tenant": "beta"}).json()["snapshot"]["workload_count"] == 1


def test_existing_database_migrates_without_inventing_receipt(tmp_path: Path) -> None:
    database = tmp_path / "legacy.db"
    with sqlite3.connect(database) as connection:
        connection.execute(
            """CREATE TABLE tenant_workload_inventory (
               tenant_id TEXT NOT NULL, source TEXT NOT NULL,
               snapshot_json TEXT NOT NULL, PRIMARY KEY(tenant_id, source))"""
        )
        connection.execute(
            "INSERT INTO tenant_workload_inventory VALUES (?, ?, ?)",
            ("alpha", "ecs", json.dumps(_snapshot())),
        )
    store = TenantWorkloadInventoryStore(database)
    assert store.get("alpha", "ecs") is not None
    assert store.receipt("alpha", "ecs") is None
    assert store.receipt("beta", "ecs") is None
    store.put("alpha", "ecs", _snapshot())
    assert store.receipt("alpha", "ecs") is not None


def test_rejected_invalid_upload_preserves_receipt(tmp_path: Path) -> None:
    store = TenantWorkloadInventoryStore(tmp_path / "jobs.db")
    store.put("alpha", "ecs", _snapshot())
    receipt = store.receipt("alpha", "ecs")
    with pytest.raises(ValueError, match="out-of-order"):
        store.put("alpha", "ecs", _snapshot("2026-11-26T19:00:00+00:00"))
    assert store.receipt("alpha", "ecs") == receipt
