"""Logs in as admin for the self-tests and returns the Authorization header.
Set BIOPAY_ADMIN_USER and BIOPAY_ADMIN_PASSWORD first, or you will be asked once per test run.
"""
import getpass
import json
import os
import urllib.request

_token = None


def admin_headers(base="http://127.0.0.1:8000"):
    global _token
    if _token is None:
        user = os.getenv("BIOPAY_ADMIN_USER") or input("Admin username: ")
        password = os.getenv("BIOPAY_ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
        req = urllib.request.Request(base + "/admin/login", method="POST",
                                     data=json.dumps({"username": user, "password": password}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as r:
            _token = json.loads(r.read())["token"]
    return {"Authorization": "Bearer " + _token}