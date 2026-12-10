"""Regression coverage for tenant-isolated, white-label workspace settings."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from secscan.branding import BrandingUpdate, TenantBrandingStore


def test_tenant_isolation_and_restart_persistence(tmp_path: Path) -> None:
    database = tmp_path / "secscan.db"
    store = TenantBrandingStore(database)
    assert store.get("alpha").company_name == "secscan"
    update = BrandingUpdate(company_name="  Acme Security  ", tagline=" Managed assessments ", accent_color="#AAbbCC")
    actual = store.put("alpha", update)
    assert actual.company_name == "Acme Security"
    assert actual.tagline == "Managed assessments"
    assert actual.accent_color == "#aabbcc"
    assert store.get("beta").company_name == "secscan"
    assert store.get("").company_name == "secscan"
    restarted = TenantBrandingStore(database)
    assert restarted.get("alpha") == actual
    assert restarted.get("beta").accent_color == "#16a34a"
    restarted.put("beta", BrandingUpdate(company_name="Beta Security"))
    assert restarted.get("alpha") == actual


@pytest.mark.parametrize("payload", [
    {"company_name": ""},
    {"company_name": "x" * 81},
    {"company_name": "Hello\nInjected"},
    {"company_name": "Company", "tagline": "\rBad"},
    {"company_name": "Company", "accent_color": "red"},
    {"company_name": "Company", "accent_color": "#fff;background:url(evil)"},
])
def test_branding_validation_rejects_unsafe_values(payload: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        BrandingUpdate(**payload)


def test_store_refuses_unscoped_writes(tmp_path: Path) -> None:
    store = TenantBrandingStore(tmp_path / "jobs.db")
    with pytest.raises(ValueError, match="authenticated tenant"):
        store.put("", BrandingUpdate(company_name="Spoofed"))


def test_dashboard_uses_text_not_html_for_tenant_branding() -> None:
    root = Path(__file__).resolve().parent.parent / "secscan" / "web_assets"
    html = (root / "index.html").read_text(encoding="utf-8")
    script = (root / "branding.js").read_text(encoding="utf-8")
    assert 'id="branding-nav"' in html
    assert 'id="branding-form"' in html
    assert "company.textContent = branding.company_name" in script
    assert "tagline.textContent = branding.tagline" in script
    assert "company.innerHTML" not in script
    assert "tenant_id" not in script


def test_auth_guard_remains_server_side() -> None:
    source = (Path(__file__).resolve().parent.parent / "secscan" / "web.py").read_text(encoding="utf-8")
    assert 'branding_auth.membership_role(actor.id, actor.tenant_id) != "owner"' in source
    assert 'isinstance(actor, User)' in source
