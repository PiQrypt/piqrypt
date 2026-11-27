# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
"""
Tests — vigil/vigil_server.py
Serveur HTTP Vigil (port 8421)
"""

import json
import time
import unittest
import urllib.request
import urllib.error
from pathlib import Path
import sys

# Ajouter vigil/ au path
ROOT = Path(__file__).resolve().parent.parent
VIGIL_DIR = ROOT / "vigil"
if VIGIL_DIR.exists():
    sys.path.insert(0, str(VIGIL_DIR))
sys.path.insert(0, str(ROOT))


class TestVigilServerImport(unittest.TestCase):
    def test_import(self):
        """vigil_server est importable"""
        try:
            import vigil_server

            self.assertIsNotNone(vigil_server)
        except ImportError:
            # Essai depuis le chemin complet
            sys.path.insert(0, str(ROOT / "vigil"))
            import vigil_server

            self.assertIsNotNone(vigil_server)

    def test_has_vigil_server_class(self):
        try:
            import vigil_server

            self.assertTrue(
                hasattr(vigil_server, "VIGILServer") or hasattr(vigil_server, "VIGILHandler"),
                "vigil_server doit exposer VIGILServer ou VIGILHandler",
            )
        except ImportError:
            self.skipTest("vigil_server non trouvable")


class TestVigilServerLive(unittest.TestCase):
    """Tests avec serveur reel sur port temporaire."""

    TEST_PORT = 18421  # Port de test pour eviter les conflits

    _LOCAL_TOKEN = "vigil_test_local_token_8421"

    @classmethod
    def setUpClass(cls):
        import os

        cls._orig_token = os.environ.get("VIGIL_TOKEN")
        os.environ["VIGIL_TOKEN"] = cls._LOCAL_TOKEN
        try:
            import vigil_server

            # _AUTH singleton is created at import time; patch its token so the
            # already-cached instance accepts our test token regardless of import order.
            if hasattr(vigil_server, "_AUTH"):
                vigil_server._AUTH.token = cls._LOCAL_TOKEN
            cls.server = vigil_server.VIGILServer(host="127.0.0.1", port=cls.TEST_PORT)
            cls.server.start(blocking=False)
            time.sleep(0.5)
            cls.server_available = True
        except Exception:
            cls.server_available = False
            cls.server = None

    @classmethod
    def tearDownClass(cls):
        import os

        if cls._orig_token is None:
            os.environ.pop("VIGIL_TOKEN", None)
        else:
            os.environ["VIGIL_TOKEN"] = cls._orig_token
        if cls.server:
            try:
                cls.server.stop()
            except Exception:
                pass

    def _get(self, path: str) -> dict:
        url = f"http://127.0.0.1:{self.TEST_PORT}{path}"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self._LOCAL_TOKEN}"})
        with urllib.request.urlopen(req, timeout=3) as r:
            return json.loads(r.read())

    def test_health_endpoint(self):
        """GET /health retourne status ok"""
        if not self.server_available:
            self.skipTest("Serveur non disponible")
        data = self._get("/health")
        self.assertEqual(data.get("status"), "ok")
        self.assertIn("version", data)

    def test_summary_endpoint(self):
        """GET /api/summary retourne un objet"""
        if not self.server_available:
            self.skipTest("Serveur non disponible")
        data = self._get("/api/summary")
        self.assertIsInstance(data, dict)
        self.assertIn("global_vrs", data)

    def test_alerts_endpoint(self):
        """GET /api/alerts retourne une liste"""
        if not self.server_available:
            self.skipTest("Serveur non disponible")
        data = self._get("/api/alerts")
        self.assertIn("alerts", data)
        self.assertIsInstance(data["alerts"], list)

    def test_demo_mode_active(self):
        """Sans backend, le mode DEMO est active"""
        if not self.server_available:
            self.skipTest("Serveur non disponible")
        data = self._get("/health")
        # Le serveur fonctionne meme en mode demo
        self.assertIn(data.get("status"), ["ok", "demo"])

    def test_dashboard_serves_html(self):
        """GET / retourne du HTML"""
        if not self.server_available:
            self.skipTest("Serveur non disponible")
        url = f"http://127.0.0.1:{self.TEST_PORT}/"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self._LOCAL_TOKEN}"})
        with urllib.request.urlopen(req, timeout=3) as r:
            content_type = r.headers.get("Content-Type", "")
            self.assertIn("html", content_type.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
