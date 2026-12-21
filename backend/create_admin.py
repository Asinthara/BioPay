"""Creates an admin account, or changes its password if it already exists.

    python create_admin.py admin
    python create_admin.py kiosk        (a separate account for the enrolment kiosk)

The password is asked on the screen. For automated use set BIOPAY_ADMIN_PASSWORD first.
"""
import getpass
import os
import sys

import admin_auth
from database import Base, SessionLocal, engine
import models  # noqa: F401  (registers the tables)

Base.metadata.create_all(bind=engine)
username = (sys.argv[1] if len(sys.argv) > 1 else input("Admin username: ")).strip()
password = os.getenv("BIOPAY_ADMIN_PASSWORD")
if not password:
    password = getpass.getpass("Password (at least 8 characters): ")
    if password != getpass.getpass("Repeat the password: "):
        raise SystemExit("The two passwords do not match.")
db = SessionLocal()
try:
    print(f"Admin '{username}' {admin_auth.create_or_update_admin(db, username, password)}.")
except ValueError as e:
    raise SystemExit(str(e))
finally:
    db.close()