from database import SessionLocal, engine, Base
from security import hash_pin
import models

Base.metadata.create_all(bind=engine)
db = SessionLocal()

if db.query(models.User).count() > 0:
    print("Already seeded.")
else:
    users = [("Ravi", "1234", 5000, "1111"),
             ("Sita", "5678", 3000, "2222"),
             ("Kiran", "9012", 800, "3333")]
    for i, (name, aadhaar, bal, pin) in enumerate(users, start=1):
        u = models.User(name=name, aadhaar_ref=aadhaar, pin_hash=hash_pin(pin))
        db.add(u)
        db.flush()
        db.add(models.BankAccount(user_id=u.id, balance=bal, hold_amount=500))
        db.add(models.FingerprintTemplate(user_id=u.id, finger_no=1, sensor_slot=i))

    shops = ["Ravi Tea Stall", "Sri Kirana Store"]
    for j, shop in enumerate(shops, start=1):
        m = models.Merchant(shop_name=shop)
        db.add(m)
        db.flush()
        db.add(models.Terminal(merchant_id=m.id, device_key=f"demo-key-{j}", location=shop))

    db.commit()
    print("Seed data added: 3 users (PINs 1111/2222/3333), 2 merchants, 2 terminals.")

db.close()