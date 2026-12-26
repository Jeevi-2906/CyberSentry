import os
import sys
import tempfile
import unittest
from pathlib import Path

_tmp_dir = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_tmp_dir.name) / 'test_cybersentry.db'}"
os.environ["APP_ENV"] = "test"
os.environ["MONITOR_SCHEDULER_ENABLED"] = "false"

BACKEND_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402
from app.database import engine, SessionLocal  # noqa: E402
from app.db_migrate import run_safe_migrations, seed_demo_dataset  # noqa: E402
from app.main import app  # noqa: E402
from app.algorithms.inspector import validate_url_safety  # noqa: E402
from app.algorithms.identifier_extractor import extract_comprehensive_indicators  # noqa: E402
from app.algorithms.payment_intel import analyze_payment_infrastructure  # noqa: E402
from app.algorithms.payment_risk_engine import calculate_payment_risk  # noqa: E402


class TestCyberSentryComprehensive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run_safe_migrations()
        db = SessionLocal()
        try:
            seed_demo_dataset(db)
        finally:
            db.close()
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        engine.dispose()
        _tmp_dir.cleanup()

    def _login(self, username: str) -> dict:
        res = self.client.post("/api/auth/login", json={"username": username, "password": "TNPolice@2026"})
        self.assertEqual(res.status_code, 200, res.text)
        return {"Authorization": f"Bearer {res.json()['access_token']}"}

    def test_01_ssrf_and_redirect_safety(self):
        for bad in ["http://127.0.0.1/admin", "http://localhost:8000", "http://169.254.169.254/latest/meta-data", "http://192.168.1.1", "http://test.internal"]:
            with self.assertRaises(ValueError):
                validate_url_safety(bad)

    def test_02_rbac_permissions(self):
        analyst_h = self._login("analyst.demo")
        res = self.client.post("/api/investigations/scan", headers=analyst_h, json={"targets": [{"url": "https://invest-example.in"}]})
        self.assertEqual(res.status_code, 403)

    def test_03_indicator_extraction_multilingual_and_social(self):
        sample = (
            "Visit https://pay-collect-example.in/fee or https://t.me/tnrelief_help. "
            "IG @apex_wealth_official, fb.com/kychelp.demo, wa.me/919800055667. "
            "UPI rajesh.kumar99@ybl IP 203.0.113.45 Wallet 0x742d35Cc6634C0532925a3b844Bc454e4438f44e "
            "Phone +91 98000 11223 and Tamil digits ௯௮௦௦௦௧௧௨௨௩"
        )
        inds = extract_comprehensive_indicators(sample, "TEST-01")
        types = {i["identifier_type"] for i in inds}
        for expected in ("url", "domain", "payment_link", "telegram", "instagram", "facebook", "whatsapp", "upi", "ip_address", "crypto_wallet", "phone"):
            self.assertIn(expected, types)

    def test_04_payment_intel_and_risk_separation(self):
        p_intel = analyze_payment_infrastructure(
            "tngov-relief-verify-example.in",
            '<form><input name="card_number"/></form>',
            "Official Government Scheme verification fee Rs 999 UPI rajesh.kumar99@ybl Link https://pay-collect-example.in/fee",
            "State Relief Desk",
        )
        p_risk = calculate_payment_risk(p_intel)
        self.assertGreaterEqual(p_risk["payment_risk_score"], 50.0)
        self.assertIn("UPI", p_intel["payment_methods"])

    def test_05_ncrp_csv_xlsx_and_invalid_upload(self):
        headers = self._login("inspector.demo")

        # Invalid extension
        bad_res = self.client.post("/api/complaints/ncrp/preview", headers=headers, files={"file": ("bad.txt", b"hello", "text/plain")})
        self.assertEqual(bad_res.status_code, 400)

        # CSV Preview + Import + Duplicate detection
        csv_path = ROOT_DIR / "sample_data" / "ncrp_sample_complaints.csv"
        csv_bytes = csv_path.read_bytes()
        prev_csv = self.client.post("/api/complaints/ncrp/preview", headers=headers, files={"file": ("ncrp_sample_complaints.csv", csv_bytes, "text/csv")})
        self.assertEqual(prev_csv.status_code, 200)
        imp_csv = self.client.post("/api/complaints/ncrp/import", headers=headers, files={"file": ("ncrp_sample_complaints.csv", csv_bytes, "text/csv")})
        self.assertEqual(imp_csv.status_code, 200, imp_csv.text)
        self.assertEqual(imp_csv.json()["successful_records"], 5)

        # Re-upload same CSV -> all 5 skipped as duplicates
        dup_csv = self.client.post("/api/complaints/ncrp/import", headers=headers, files={"file": ("ncrp_sample_complaints.csv", csv_bytes, "text/csv")})
        self.assertEqual(dup_csv.status_code, 200)
        self.assertEqual(dup_csv.json()["skipped_records"], 5)

        # XLSX Preview + Import
        xlsx_path = ROOT_DIR / "sample_data" / "ncrp_sample_complaints.xlsx"
        xlsx_bytes = xlsx_path.read_bytes()
        imp_xlsx = self.client.post(
            "/api/complaints/ncrp/import",
            headers=headers,
            files={"file": ("ncrp_sample_complaints.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        )
        self.assertEqual(imp_xlsx.status_code, 200, imp_xlsx.text)
        self.assertEqual(imp_xlsx.json()["successful_records"], 3)

    def test_06_full_connected_workflow_end_to_end(self):
        inv_h = self._login("inspector.demo")
        sup_h = self._login("supervisor.demo")

        # 1. Scan all 6 synthetic sample sites (investment cluster + fake govt + look-alike + benign control)
        samples = self.client.get("/api/investigations/samples", headers=inv_h).json()["samples"]
        self.assertEqual(len(samples), 6)
        targets = [{"url": s["url"], "website_name": s["website_name"], "category": s["category"]} for s in samples]
        scan_res = self.client.post("/api/investigations/scan", headers=inv_h, json={"targets": targets})
        self.assertEqual(scan_res.status_code, 200, scan_res.text)
        scan_data = scan_res.json()
        self.assertEqual(scan_data["scanned_count"], 6)
        self.assertGreaterEqual(scan_data["campaigns_discovered"], 1)

        invs_by_domain = {i["domain"]: i for i in scan_data["investigations"]}
        benign_inv = invs_by_domain["chennai-library-benign-example.in"]
        govt_inv = invs_by_domain["tngov-relief-verify-example.in"]
        self.assertLess(benign_inv["risk_score"], 15.0)
        self.assertGreaterEqual(govt_inv["risk_score"], 45.0)

        # 2. Check Indicators & Fuzzy/Look-alike Correlation
        ind_res = self.client.get("/api/complaints/indicators", headers=inv_h)
        self.assertEqual(ind_res.status_code, 200)
        match_types = {m["match_type"] for m in ind_res.json()["intelligence_matches"]}
        self.assertIn("lookalike_homoglyph", match_types)

        # 3. Domain Intel & Blacklist Checks
        dom_res = self.client.get("/api/domain-intel", headers=inv_h)
        self.assertEqual(dom_res.status_code, 200)
        self.assertGreaterEqual(len(dom_res.json()["records"]), 6)
        bl_res = self.client.get("/api/blacklist", headers=inv_h)
        self.assertEqual(bl_res.status_code, 200)
        self.assertTrue(any(c["status"] == "Confirmed Blacklisted" for c in bl_res.json()["checks"]))

        # 4. Payment Intel, Red Flags & Classification
        pay_res = self.client.get("/api/payment-intel", headers=inv_h)
        self.assertEqual(pay_res.status_code, 200)
        risk_res = self.client.get("/api/risk-assessments", headers=inv_h)
        self.assertEqual(risk_res.status_code, 200)

        # 5. Persistent NetworkX Campaign IDs
        net_1 = self.client.get("/api/network/graph", headers=inv_h).json()
        net_2 = self.client.get("/api/network/graph", headers=inv_h).json()
        self.assertEqual(
            [c["campaign_code"] for c in net_1["campaigns"]],
            [c["campaign_code"] for c in net_2["campaigns"]],
        )

        # 6. Draft Notice Gate (blocked before verification)
        blocked_not = self.client.post("/api/notices/draft", headers=inv_h, json={"investigation_id": govt_inv["id"]})
        self.assertEqual(blocked_not.status_code, 400)

        # 7. Officer Verification -> Unlocks Section 79(3)(b) Draft Notice (PDF + DOCX)
        ver_res = self.client.post(
            f"/api/verifications/{govt_inv['id']}",
            headers=inv_h,
            json={"decision": "Accepted", "final_category": "Fake government website", "remarks": "Verified synthetic govt impersonation"},
        )
        self.assertEqual(ver_res.status_code, 200)

        not_res = self.client.post("/api/notices/draft", headers=inv_h, json={"investigation_id": govt_inv["id"]})
        self.assertEqual(not_res.status_code, 200, not_res.text)
        notice_id = not_res.json()["id"]
        notices_list = self.client.get("/api/notices", headers=inv_h).json()["notices"]
        self.assertIn("Template A: Government Portal Impersonation", notices_list[0]["legal_context"])

        # Supervisor approves draft notice
        app_res = self.client.post(f"/api/notices/{notice_id}/approve", headers=sup_h)
        self.assertEqual(app_res.status_code, 200)

        pdf_not = self.client.get(f"/api/notices/{notice_id}/download/pdf", headers=inv_h)
        docx_not = self.client.get(f"/api/notices/{notice_id}/download/docx", headers=inv_h)
        self.assertTrue(pdf_not.content.startswith(b"%PDF"))
        self.assertTrue(docx_not.content.startswith(b"PK"))

        # 8. Evidence SHA-256 Verification
        ev_list = self.client.get("/api/evidence", headers=inv_h).json()["evidence"]
        ev_ver = self.client.post(f"/api/evidence/{ev_list[0]['id']}/verify", headers=inv_h)
        self.assertEqual(ev_ver.status_code, 200)
        self.assertEqual(ev_ver.json()["verification_status"], "verified")

        # 9. Periodic Monitoring + Manual Check + Toggle + CSV/XLSX Export
        mon_add = self.client.post("/api/monitoring", headers=inv_h, json={"website_id": govt_inv["website_id"], "frequency_minutes": 30})
        self.assertEqual(mon_add.status_code, 200)
        target_id = mon_add.json()["id"]
        self.assertEqual(self.client.post(f"/api/monitoring/{target_id}/check", headers=inv_h).status_code, 200)
        self.assertEqual(self.client.post(f"/api/monitoring/{target_id}/toggle", headers=inv_h).status_code, 200)
        self.assertEqual(self.client.get("/api/monitoring/export/csv", headers=inv_h).status_code, 200)
        self.assertEqual(self.client.get("/api/monitoring/export/xlsx", headers=inv_h).status_code, 200)

        # 10. Investigation PDF Report
        rpt = self.client.get(f"/api/reports/{govt_inv['id']}/download", headers=inv_h)
        self.assertEqual(rpt.status_code, 200)
        self.assertTrue(rpt.content.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
