import os
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

# Configure isolated test DB before importing app modules
_tmp_dir = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_tmp_dir.name) / 'test_scamtrace.db'}"

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402
from app.database import Base, engine, SessionLocal  # noqa: E402
from app.models import Officer, Website, Complaint  # noqa: E402
from app.utils.auth import hash_password  # noqa: E402
from app.main import app  # noqa: E402
from app.algorithms.inspector import validate_url_safety  # noqa: E402


class TestScamTraceEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Base.metadata.create_all(bind=engine)
        db = SessionLocal()
        try:
            officer = Officer(
                username="inspector.demo",
                full_name="Inspector Aravind Kumar (Demo)",
                badge_number="TNCC-DEMO-2026",
                role="Cyber Patrolling Officer",
                department="TN Cyber Crime Wing - Demo Unit",
                password_hash=hash_password("TNPolice@2026"),
                is_demo=True,
            )
            db.add(officer)
            db.add_all([
                Website(domain="invest-example.in", url="https://invest-example.in", website_name="Apex Sovereign Capital", is_sample=True, status="pending"),
                Website(domain="quick-profit-example.in", url="https://quick-profit-example.in", website_name="Rapid Yield Trade", is_sample=True, status="pending"),
                Website(domain="secure-return-example.in", url="https://secure-return-example.in", website_name="Shield Return Partners", is_sample=True, status="pending"),
            ])
            db.add_all([
                Complaint(
                    complaint_code="CMP-2026-1001",
                    website_url="https://invest-example.in",
                    reported_domain="invest-example.in",
                    reported_phone="+919800011223",
                    reported_upi="wealthdesk.demo@okaxis",
                    reported_email="support@invest-example.in",
                    complaint_category="Investment Fraud",
                    complainant_district="Chennai Cyber Cell",
                    amount_reported_inr=45000.0,
                    description="Demo complaint 1",
                    complaint_date=date(2026, 12, 10),
                    investigation_status="Open",
                ),
                Complaint(
                    complaint_code="CMP-2026-1003",
                    website_url="https://secure-return-example.in",
                    reported_domain="secure-return-example.in",
                    reported_phone="+919800011223",
                    reported_upi="shielddesk.demo@okaxis",
                    reported_email="help@secure-return-example.in",
                    complaint_category="Investment Fraud",
                    complainant_district="Madurai Cyber Cell",
                    amount_reported_inr=30000.0,
                    description="Demo complaint 3",
                    complaint_date=date(2026, 12, 18),
                    investigation_status="Open",
                ),
            ])
            db.commit()
        finally:
            db.close()
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        engine.dispose()
        _tmp_dir.cleanup()

    def test_01_ssrf_guard(self):
        for bad in ["http://127.0.0.1/admin", "http://localhost:8000", "http://169.254.169.254/latest/meta-data", "http://192.168.1.1"]:
            with self.assertRaises(ValueError):
                validate_url_safety(bad)

    def test_02_full_demo_workflow(self):
        # Step 1: Login
        login_res = self.client.post("/api/auth/login", json={"username": "inspector.demo", "password": "TNPolice@2026"})
        self.assertEqual(login_res.status_code, 200)
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Step 2-6: Scan all 3 synthetic sample websites
        samples_res = self.client.get("/api/investigations/samples", headers=headers)
        self.assertEqual(samples_res.status_code, 200)
        targets = [{"url": s["url"], "website_name": s["website_name"], "category": s["category"]} for s in samples_res.json()["samples"]]
        self.assertEqual(len(targets), 3)

        scan_res = self.client.post("/api/investigations/scan", headers=headers, json={"targets": targets})
        self.assertEqual(scan_res.status_code, 200, scan_res.text)
        scan_data = scan_res.json()
        self.assertEqual(scan_data["scanned_count"], 3)
        self.assertGreaterEqual(scan_data["campaigns_discovered"], 1)
        self.assertGreaterEqual(len(scan_data["alerts_created"]), 1)

        # Step 7: Scam DNA & Pairwise Comparisons
        dna_res = self.client.get("/api/dna", headers=headers)
        self.assertEqual(dna_res.status_code, 200)
        fps = dna_res.json()["fingerprints"]
        self.assertEqual(len(fps), 3)
        for fp in fps:
            self.assertIsNotNone(fp["phash_value"])
            self.assertIsNotNone(fp["dhash_value"])
            self.assertFalse(fp["technical_info"]["available"])

        site_ids = [fp["website_id"] for fp in fps]
        comp_res = self.client.post("/api/dna/compare", headers=headers, json={"website_a_id": site_ids[0], "website_b_id": site_ids[1]})
        self.assertEqual(comp_res.status_code, 200)
        comp = comp_res.json()["comparison"]
        self.assertGreater(comp["overall_score"], 25.0)
        self.assertEqual(comp["technical_score"], 0.0)
        self.assertGreater(len(comp["explanation"]), 0)

        # Step 8: Fraud Network
        net_res = self.client.get("/api/network/graph", headers=headers)
        self.assertEqual(net_res.status_code, 200)
        net = net_res.json()
        self.assertGreaterEqual(len(net["campaigns"]), 1)
        self.assertGreater(len(net["edges"]), 3)

        # Step 9: Complaint Correlation
        cmp_res = self.client.get("/api/complaints/correlate", headers=headers)
        self.assertEqual(cmp_res.status_code, 200)
        matched = [c for c in cmp_res.json()["complaints"] if c["linked_websites"]]
        self.assertGreaterEqual(len(matched), 2)

        # Step 10: Alerts
        alerts_res = self.client.get("/api/alerts", headers=headers)
        self.assertEqual(alerts_res.status_code, 200)
        self.assertGreaterEqual(len(alerts_res.json()["alerts"]), 1)

        # Step 11: Evidence Vault & SHA-256 Verification
        ev_res = self.client.get("/api/evidence", headers=headers)
        self.assertEqual(ev_res.status_code, 200)
        ev_list = ev_res.json()["evidence"]
        self.assertEqual(len(ev_list), 3)
        ver_res = self.client.post(f"/api/evidence/{ev_list[0]['id']}/verify", headers=headers)
        self.assertEqual(ver_res.status_code, 200)
        self.assertEqual(ver_res.json()["verification_status"], "verified")

        # Step 12: Dashboard live stats & PDF Report Download
        dash_res = self.client.get("/api/dashboard/stats", headers=headers)
        self.assertEqual(dash_res.status_code, 200)
        self.assertEqual(dash_res.json()["kpis"]["total_websites_analysed"], 3)

        inv_id = scan_data["investigations"][0]["id"]
        pdf_res = self.client.get(f"/api/reports/{inv_id}/download", headers=headers)
        self.assertEqual(pdf_res.status_code, 200)
        self.assertEqual(pdf_res.headers["content-type"], "application/pdf")
        self.assertTrue(pdf_res.content.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
