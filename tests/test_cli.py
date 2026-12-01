"""
tests/test_cli.py — Typer CLI Entegrasyon & Duman Testleri (Offline)
"""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

import main as cli_main
from core.database import DiosintDatabase
from utils.cache_manager import ResponseCache

runner = CliRunner()


def test_cli_help_and_utility_commands(tmp_path: Path, monkeypatch) -> None:
    # Testleri izole geçici DB ve cache üzerinde çalıştır
    test_db = DiosintDatabase(db_path=tmp_path / "cli.db")
    test_cache = ResponseCache(db_path=tmp_path / "cli_cache.db")
    monkeypatch.setattr(cli_main, "db", test_db)
    monkeypatch.setattr(cli_main, "response_cache", test_cache)

    res_help = runner.invoke(cli_main.app, ["--help"])
    assert res_help.exit_code == 0
    assert "subdomains" in res_help.output
    assert "pivot" in res_help.output
    assert "diff" in res_help.output

    res_plugins = runner.invoke(cli_main.app, ["plugins"])
    assert res_plugins.exit_code == 0
    assert "dns_security_audit" in res_plugins.output

    res_cache = runner.invoke(cli_main.app, ["cache"])
    assert res_cache.exit_code == 0
    assert "TTL" in res_cache.output


def test_cli_phone_history_diff_and_export_flow(tmp_path: Path, monkeypatch) -> None:
    test_db = DiosintDatabase(db_path=tmp_path / "cli_flow.db")
    monkeypatch.setattr(cli_main, "db", test_db)
    monkeypatch.setattr("utils.exporters.REPORTS_DIR", tmp_path)
    monkeypatch.setattr("utils.output_handler.REPORTS_DIR", tmp_path)

    # İki kez phone komutu çalıştırıp SQLite geçmişi ve --diff akışını doğrula
    r1 = runner.invoke(cli_main.app, ["phone", "--target", "+905551234567", "--output", "none"])
    assert r1.exit_code == 0

    r2 = runner.invoke(
        cli_main.app,
        ["phone", "--target", "+905551234567", "--output", "none", "--diff"],
    )
    assert r2.exit_code == 0

    r_hist = runner.invoke(cli_main.app, ["history", "--target", "+905551234567"])
    assert r_hist.exit_code == 0
    assert "+905551234567" in r_hist.output

    scans = test_db.list_scans(target="+905551234567")
    assert len(scans) == 2

    # Kayıtlı scan_id'den STIX/MISP/GraphML dışa aktarım
    r_exp = runner.invoke(
        cli_main.app,
        ["export", "--scan-id", scans[0]["scan_id"], "--format", "stix,misp,graphml"],
    )
    assert r_exp.exit_code == 0
    assert "STIX" in r_exp.output
    assert "MISP" in r_exp.output
    assert "GRAPHML" in r_exp.output


def test_cli_exif_with_pdf_document(tmp_path: Path, monkeypatch) -> None:
    test_db = DiosintDatabase(db_path=tmp_path / "cli_pdf.db")
    monkeypatch.setattr(cli_main, "db", test_db)
    monkeypatch.setattr("utils.exporters.REPORTS_DIR", tmp_path)

    pdf_file = tmp_path / "evidence.pdf"
    pdf_file.write_bytes(b"%PDF-1.4\n1 0 obj << /Author (Test Researcher) /Title (Evidence) >> endobj\n%%EOF\n")

    res = runner.invoke(
        cli_main.app,
        ["exif", "--file", str(pdf_file), "--output", "none", "--export", "stix", "--no-cache"],
    )
    assert res.exit_code == 0
    assert "STIX" in res.output
