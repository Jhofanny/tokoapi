"""TokoAPI — test suite (unittest, test-first / superpowers TDD).

Dijalankan: python -m unittest discover -s tests -v
Setiap tes memakai DB SQLite in-memory + secret test eksplisit.
"""
import hashlib
import hmac
import json
import os
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

os.environ["TOKOAPI_TESTING"] = "1"

from tokoapi import create_app, db  # noqa: E402
from tokoapi.auth import hash_password  # noqa: E402
from tokoapi.models import Order, Product, User  # noqa: E402


def _h(token):
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


# Kredensial Tripay PALSU (hanya untuk menghitung signature di tes;
# panggilan HTTP ke Tripay selalu di-mock, tidak pernah ke internet).
TRIPAY_TEST_MERCHANT_CODE = "T0001"
TRIPAY_TEST_API_KEY = "test-tripay-api-key-1234567890"
TRIPAY_TEST_PRIVATE_KEY = "test-tripay-private-key-1234567890"


def _sig_tripay_callback(raw_bytes):
    """Signature webhook Tripay: HMAC-SHA256(raw body, private_key)."""
    return hmac.new(TRIPAY_TEST_PRIVATE_KEY.encode("utf-8"), raw_bytes,
                    hashlib.sha256).hexdigest()


def _tripay_create_envelope(**overrides):
    """Envelope sukses POST /transaction/create (bentuk sesuai docs
    resmi Tripay) untuk respons palsu urlopen."""
    data = {
        "reference": "T0001000000000000006",
        "merchant_ref": "TOKO-1-123",
        "payment_method": "QRIS2",
        "payment_name": "QRIS2",
        "amount": 90000,
        "fee_merchant": 1380,
        "fee_customer": 0,
        "total_fee": 1380,
        "amount_received": 88620,
        "pay_code": None,
        "pay_url": None,
        "checkout_url":
            "https://tripay.co.id/checkout/T0001000000000000006",
        "status": "UNPAID",
        "expired_time": int(time.time()) + 1800,
        "instructions": [
            {"title": "Cara bayar",
             "steps": ["Buka aplikasi pembayaran apa saja",
                       "Scan kode QR di atas",
                       "Periksa nominal Rp90.000 lalu bayar"]}],
        "qr_string": "00020101021226570011ID.DANA.WWW0118936009153150123456"
                     "020915015678905303UMI5204541453033605405900005802ID"
                     "5914TokoAPI Store6007Jakarta61051016062070703A016304ABCD",
        "qr_url": "https://tripay.co.id/qr/T0001000000000000006",
    }
    data.update(overrides)
    return {"success": True, "message": "", "data": data}


class _FakeTripayResponse:
    """Respons palsu urlopen untuk Tripay: mendukung with + read()."""

    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _CaptureUrlopen:
    """Mock urlopen yang merekam Request terakhir (untuk memeriksa
    payload yang dikirim ke Tripay) lalu mengembalikan respons palsu."""

    def __init__(self, payload):
        self.payload = payload
        self.request = None

    def __call__(self, req, timeout=None):
        self.request = req
        return _FakeTripayResponse(self.payload)

    def body(self):
        return json.loads(self.request.data.decode("utf-8"))


class TokoAPITestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
            "SECRET_KEY": "test-secret-key-123456",
            "SIM_WEBHOOK_SECRET": "webhook-test-secret",
            "TRIPAY_MERCHANT_CODE": TRIPAY_TEST_MERCHANT_CODE,
            "TRIPAY_API_KEY": TRIPAY_TEST_API_KEY,
            "TRIPAY_PRIVATE_KEY": TRIPAY_TEST_PRIVATE_KEY,
            "RATE_LIMIT_LOGIN": 5,
        })
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()
            admin = User(email="admin@toko.local", name="Admin",
                         role="admin")
            admin.password_hash = hash_password("AdminKuat123")
            db.session.add(admin)
            db.session.commit()
            self.admin_id = admin.id
        self.admin_token = self._login("admin@toko.local", "AdminKuat123")

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    # -- helpers ------------------------------------------------------
    def _login(self, email, password):
        r = self.client.post("/api/auth/login",
                             json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()["access_token"]

    def _register(self, email="user@toko.local", password="UserKuat123",
                  name="User"):
        return self.client.post("/api/auth/register", json={
            "email": email, "password": password, "name": name})

    def _mk_product(self, **kw):
        d = {"sku": "SKU-1", "name": "Kopi Arabika 250g", "price": 45000,
             "stock": 10, "category": "minuman", "description": "Kopi enak"}
        d.update(kw)
        r = self.client.post("/api/products", json=d,
                             headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        return r.get_json()

    def _add_cart(self, token, product_id, qty=1):
        return self.client.post("/api/cart", json={
            "product_id": product_id, "qty": qty}, headers=_h(token))

    def _checkout(self, token):
        return self.client.post("/api/checkout", json={},
                                headers=_h(token))

    # -- 1. config fail-secure ----------------------------------------
    def test_missing_jwt_secret_raises_in_production(self):
        with self.assertRaises(RuntimeError):
            create_app({"TESTING": False, "ENV": "production",
                        "JWT_SECRET_KEY": None, "SECRET_KEY": None})

    # -- 2. auth -------------------------------------------------------
    def test_register_ok_returns_user_without_password(self):
        r = self._register()
        self.assertEqual(r.status_code, 201)
        body = r.get_json()
        self.assertEqual(body["email"], "user@toko.local")
        self.assertEqual(body["role"], "user")
        self.assertNotIn("password", json.dumps(body))

    def test_register_duplicate_email_409(self):
        self.assertEqual(self._register().status_code, 201)
        self.assertEqual(self._register().status_code, 409)

    def test_register_weak_password_400(self):
        self.assertEqual(self._register(password="123").status_code, 400)

    def test_register_bad_email_400(self):
        self.assertEqual(self._register(email="bukan-email").status_code, 400)

    def test_login_ok_returns_access_and_refresh(self):
        self._register()
        r = self.client.post("/api/auth/login", json={
            "email": "user@toko.local", "password": "UserKuat123"})
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertIn("access_token", body)
        self.assertIn("refresh_token", body)
        self.assertEqual(body["token_type"], "Bearer")

    def test_login_wrong_password_401(self):
        self._register()
        r = self.client.post("/api/auth/login", json={
            "email": "user@toko.local", "password": "Salah12345"})
        self.assertEqual(r.status_code, 401)

    def test_login_rate_limit_429_after_5_failures(self):
        self._register()
        for _ in range(5):
            self.client.post("/api/auth/login", json={
                "email": "user@toko.local", "password": "Salah12345"})
        r = self.client.post("/api/auth/login", json={
            "email": "user@toko.local", "password": "Salah12345"})
        self.assertEqual(r.status_code, 429)

    def test_refresh_token_returns_new_access(self):
        self._register()
        r = self.client.post("/api/auth/login", json={
            "email": "user@toko.local", "password": "UserKuat123"})
        refresh = r.get_json()["refresh_token"]
        r2 = self.client.post("/api/auth/refresh", json={
            "refresh_token": refresh})
        self.assertEqual(r2.status_code, 200)
        self.assertIn("access_token", r2.get_json())

    def test_refresh_with_access_token_rejected(self):
        self._register()
        token = self._login("user@toko.local", "UserKuat123")
        r = self.client.post("/api/auth/refresh", json={
            "refresh_token": token})
        self.assertIn(r.status_code, (400, 401))

    def test_protected_without_token_401(self):
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_protected_with_bad_token_401(self):
        r = self.client.get("/api/me", headers=_h("token-palsu"))
        self.assertEqual(r.status_code, 401)

    def test_me_returns_current_user(self):
        self._register()
        token = self._login("user@toko.local", "UserKuat123")
        r = self.client.get("/api/me", headers=_h(token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["email"], "user@toko.local")

    # -- 3. produk ------------------------------------------------------
    def test_admin_create_product_201(self):
        p = self._mk_product()
        self.assertEqual(p["name"], "Kopi Arabika 250g")
        self.assertEqual(p["stock"], 10)

    def test_user_cannot_create_product_403(self):
        self._register()
        token = self._login("user@toko.local", "UserKuat123")
        r = self.client.post("/api/products", json={
            "sku": "X", "name": "Y", "price": 1000, "stock": 1},
            headers=_h(token))
        self.assertEqual(r.status_code, 403)

    def test_create_product_validation_400(self):
        for bad in ({"sku": "X", "name": "Y", "price": -1, "stock": 1},
                    {"sku": "X", "name": "Y", "price": 1000, "stock": -2},
                    {"sku": "X", "name": "", "price": 1000, "stock": 1}):
            r = self.client.post("/api/products", json=bad,
                                 headers=_h(self.admin_token))
            self.assertEqual(r.status_code, 400, bad)

    def test_list_products_public_pagination(self):
        self._mk_product(sku="A", name="Kopi A")
        self._mk_product(sku="B", name="Teh B", category="minuman")
        self._mk_product(sku="C", name="Gula C", category="bahan")
        r = self.client.get("/api/products?page=1&per_page=2")
        body = r.get_json()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(body["items"]), 2)
        self.assertEqual(body["total"], 3)
        self.assertEqual(body["pages"], 2)

    def test_list_products_per_page_capped_at_50(self):
        r = self.client.get("/api/products?per_page=500")
        self.assertLessEqual(r.get_json()["per_page"], 50)

    def test_search_filter_products(self):
        self._mk_product(sku="A", name="Kopi Arabika", price=45000,
                         category="minuman")
        self._mk_product(sku="B", name="Teh Melati", price=15000,
                         category="minuman")
        self._mk_product(sku="C", name="Gula Pasir", price=12000,
                         category="bahan")
        r = self.client.get("/api/products?q=kopi")
        self.assertEqual([i["sku"] for i in r.get_json()["items"]], ["A"])
        r = self.client.get("/api/products?category=bahan")
        self.assertEqual([i["sku"] for i in r.get_json()["items"]], ["C"])
        r = self.client.get("/api/products?min_price=14000&max_price=20000")
        self.assertEqual([i["sku"] for i in r.get_json()["items"]], ["B"])
        # wildcard user di-escape: '%' haram jadi cocok-semua
        r = self.client.get("/api/products?q=%")
        self.assertEqual(r.get_json()["total"], 0)

    def test_get_update_delete_product(self):
        p = self._mk_product()
        pid = p["id"]
        self.assertEqual(self.client.get(f"/api/products/{pid}").status_code, 200)
        r = self.client.put(f"/api/products/{pid}", json={"price": 50000},
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["price"], 50000)
        r = self.client.delete(f"/api/products/{pid}",
                               headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.get(f"/api/products/{pid}").status_code, 404)

    # -- 4. keranjang ----------------------------------------------------
    def _user_token(self):
        self._register()
        return self._login("user@toko.local", "UserKuat123")

    def test_cart_add_list_update_remove(self):
        token = self._user_token()
        p = self._mk_product(stock=5)
        r = self._add_cart(token, p["id"], 2)
        self.assertEqual(r.status_code, 201)
        r = self.client.get("/api/cart", headers=_h(token))
        self.assertEqual(len(r.get_json()["items"]), 1)
        self.assertEqual(r.get_json()["total"], 90000)
        r = self.client.put(f"/api/cart/{p['id']}", json={"qty": 3},
                            headers=_h(token))
        self.assertEqual(r.get_json()["total"], 135000)
        r = self.client.delete(f"/api/cart/{p['id']}", headers=_h(token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.get("/api/cart", headers=_h(token))
                         .get_json()["items"], [])

    def test_cart_add_more_than_stock_400(self):
        token = self._user_token()
        p = self._mk_product(stock=2)
        self.assertEqual(self._add_cart(token, p["id"], 3).status_code, 400)

    def test_cart_add_bad_qty_400(self):
        token = self._user_token()
        p = self._mk_product()
        self.assertEqual(self._add_cart(token, p["id"], 0).status_code, 400)

    def test_cart_isolated_per_user(self):
        t1 = self._user_token()
        self._register(email="lain@toko.local")
        t2 = self._login("lain@toko.local", "UserKuat123")
        p = self._mk_product()
        self._add_cart(t1, p["id"], 1)
        self.assertEqual(self.client.get("/api/cart", headers=_h(t2))
                         .get_json()["items"], [])

    # -- 5. checkout ------------------------------------------------------
    def test_checkout_ok_reserves_stock_and_clears_cart(self):
        token = self._user_token()
        p = self._mk_product(stock=10, price=45000)
        self._add_cart(token, p["id"], 2)
        r = self._checkout(token)
        self.assertEqual(r.status_code, 201)
        body = r.get_json()
        self.assertEqual(body["status"], "menunggu_bayar")
        self.assertEqual(body["total"], 90000)
        self.assertEqual(body["payment"], "TRIPAY")
        with self.app.app_context():
            prod = db.session.get(Product, p["id"])
            self.assertEqual(prod.stock, 8)  # dikunci saat checkout
        self.assertEqual(self.client.get("/api/cart", headers=_h(token))
                         .get_json()["items"], [])

    def test_checkout_empty_cart_400(self):
        token = self._user_token()
        self.assertEqual(self._checkout(token).status_code, 400)

    def test_checkout_insufficient_stock_400_and_stock_intact(self):
        token = self._user_token()
        p = self._mk_product(stock=1)
        self._add_cart(token, p["id"], 1)
        with self.app.app_context():
            prod = db.session.get(Product, p["id"])
            prod.stock = 0
            db.session.commit()
        self.assertEqual(self._checkout(token).status_code, 400)
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 0)

    # -- 6. bayar Tripay + webhook --------------------------------------
    def _paid_order_setup(self, price=45000, qty=2, stock=10, sku="SKU-1"):
        token = self._user_token()
        p = self._mk_product(stock=stock, price=price, sku=sku)
        self._add_cart(token, p["id"], qty)
        order = self._checkout(token).get_json()
        return token, p, order

    def _tripay_ref(self, order_id):
        return f"TOKO-{order_id}-{int(time.time())}"

    def _pay(self, token, order_id, method="QRIS2"):
        return self.client.post(f"/api/orders/{order_id}/pay",
                                json={"method": method}, headers=_h(token))

    def _tripay_webhook_raw(self, payload, event="payment_status",
                            signature=None):
        # Signature dihitung atas byte mentah yang persis dikirim
        # (seperti Tripay asli) — BUKAN json.dumps ulang di server.
        raw = json.dumps(payload).encode("utf-8")
        sig = (signature if signature is not None
               else _sig_tripay_callback(raw))
        return self.client.post(
            "/api/webhooks/tripay", data=raw,
            content_type="application/json",
            headers={"X-Callback-Signature": sig,
                     "X-Callback-Event": event})

    def _tripay_webhook(self, merchant_ref, tx_status, total_amount=90000,
                        fee_customer=0, event="payment_status"):
        payload = {
            "reference": "T0001000000000000006",
            "merchant_ref": merchant_ref,
            "payment_method": "BRI Virtual Account",
            "payment_method_code": "BRIVA",
            "total_amount": total_amount,
            "fee_merchant": 4250,
            "fee_customer": fee_customer,
            "total_fee": 4250 + fee_customer,
            "amount_received": total_amount - 4250,
            "is_closed_payment": 1,
            "status": tx_status,
            "paid_at": 1700000000 if tx_status == "PAID" else None,
            "note": None,
        }
        return self._tripay_webhook_raw(payload, event=event)

    def test_pay_ok_returns_qris_instructions(self):
        token, p, order = self._paid_order_setup()
        fake = _FakeTripayResponse(_tripay_create_envelope())
        with patch("urllib.request.urlopen", return_value=fake):
            r = self._pay(token, order["id"], "QRIS2")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["reference"], "T0001000000000000006")
        self.assertEqual(body["method"], "QRIS2")
        self.assertEqual(body["qr_url"],
                         "https://tripay.co.id/qr/T0001000000000000006")
        self.assertEqual(body["instructions"][0]["title"], "Cara bayar")
        self.assertEqual(body["amount"], 90000)
        with self.app.app_context():
            o = db.session.get(Order, order["id"])
            self.assertEqual(o.status, "menunggu_bayar")
            self.assertEqual(o.payment, "TRIPAY")
            self.assertEqual(o.payment_method, "QRIS2")
            self.assertEqual(o.payment_ref, "T0001000000000000006")

    def test_pay_ok_returns_va_pay_code(self):
        token, p, order = self._paid_order_setup()
        fake = _FakeTripayResponse(_tripay_create_envelope(
            payment_method="BRIVA", payment_name="BRI Virtual Account",
            pay_code="57585748548596587", qr_url=None, qr_string=None))
        with patch("urllib.request.urlopen", return_value=fake):
            r = self._pay(token, order["id"], "BRIVA")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["pay_code"], "57585748548596587")
        self.assertEqual(body["payment_name"], "BRI Virtual Account")
        self.assertIsNone(body["qr_url"])

    def test_pay_ok_redirect_returns_checkout_url(self):
        token, p, order = self._paid_order_setup()
        fake = _FakeTripayResponse(_tripay_create_envelope(
            payment_method="DANA", payment_name="DANA",
            pay_code=None, qr_url=None, qr_string=None))
        with patch("urllib.request.urlopen", return_value=fake):
            r = self._pay(token, order["id"], "DANA")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(
            r.get_json()["checkout_url"],
            "https://tripay.co.id/checkout/T0001000000000000006")

    def test_pay_removed_methods_400(self):
        # GOPAY + OVO dihapus 2026-12-01 setelah terbukti gagal live:
        # Tripay menolak GOPAY ("Payment method is not exists!") dan
        # OVO butuh nomor HP yang tidak kami simpan.
        for method in ("GOPAY", "OVO"):
            token, p, order = self._paid_order_setup(sku=f"SKU-{method}")
            r = self._pay(token, order["id"], method)
            self.assertEqual(r.status_code, 400, method)

    def test_pay_unknown_method_400(self):
        token, p, order = self._paid_order_setup()
        r = self._pay(token, order["id"], "LINKAJA")
        self.assertEqual(r.status_code, 400)
        r = self._pay(token, order["id"], "TIDAK-ADA")
        self.assertEqual(r.status_code, 400)

    def test_pay_below_min_amount_400(self):
        # BRIVA min Rp10.000 — pesanan Rp5.000 ditolak sebelum Tripay.
        token, p, order = self._paid_order_setup(price=5000, qty=1)
        r = self._pay(token, order["id"], "BRIVA")
        self.assertEqual(r.status_code, 400)
        self.assertIn("Rp10.000", r.get_json()["error"])

    def test_pay_qris_below_va_min_ok(self):
        # QRIS min Rp1.000 — pesanan Rp5.000 lolos.
        token, p, order = self._paid_order_setup(price=5000, qty=1)
        fake = _FakeTripayResponse(_tripay_create_envelope(amount=5000))
        with patch("urllib.request.urlopen", return_value=fake):
            r = self._pay(token, order["id"], "QRIS2")
        self.assertEqual(r.status_code, 200)

    def test_pay_alfamart_expiry_60_min(self):
        # ALFAMART menolak expired_time < 60 menit (docs Tripay).
        token, p, order = self._paid_order_setup()
        cap = _CaptureUrlopen(_tripay_create_envelope(
            payment_method="ALFAMART", payment_name="Alfamart"))
        with patch("urllib.request.urlopen", cap):
            r = self._pay(token, order["id"], "ALFAMART")
        self.assertEqual(r.status_code, 200)
        sent = cap.body()
        self.assertEqual(sent["method"], "ALFAMART")
        now = int(time.time())
        self.assertGreaterEqual(sent["expired_time"], now + 55 * 60)
        self.assertLessEqual(sent["expired_time"], now + 65 * 60)
        # Signature terkirim = HMAC(merchant_code + ref + amount).
        expect = hmac.new(
            TRIPAY_TEST_PRIVATE_KEY.encode(),
            f"{TRIPAY_TEST_MERCHANT_CODE}{sent['merchant_ref']}90000"
            .encode(), hashlib.sha256).hexdigest()
        self.assertEqual(sent["signature"], expect)

    def test_pay_qris_expiry_30_min(self):
        token, p, order = self._paid_order_setup()
        cap = _CaptureUrlopen(_tripay_create_envelope())
        with patch("urllib.request.urlopen", cap):
            r = self._pay(token, order["id"], "QRIS2")
        self.assertEqual(r.status_code, 200)
        now = int(time.time())
        self.assertGreaterEqual(cap.body()["expired_time"], now + 29 * 60)
        self.assertLessEqual(cap.body()["expired_time"], now + 31 * 60)

    def test_pay_without_login_401(self):
        token, p, order = self._paid_order_setup()
        r = self.client.post(f"/api/orders/{order['id']}/pay",
                             json={"method": "QRIS2"})
        self.assertEqual(r.status_code, 401)

    def test_pay_other_users_order_403(self):
        token, p, order = self._paid_order_setup()
        self._register(email="lain@toko.local")
        t2 = self._login("lain@toko.local", "UserKuat123")
        r = self._pay(t2, order["id"], "QRIS2")
        self.assertEqual(r.status_code, 403)

    def test_pay_expired_order_410(self):
        token, p, order = self._paid_order_setup()
        with self.app.app_context():
            o = db.session.get(Order, order["id"])
            o.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.session.commit()
        r = self._pay(token, order["id"], "QRIS2")
        self.assertEqual(r.status_code, 410)
        self.assertEqual(r.get_json()["status"], "kedaluwarsa")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_pay_twice_allowed_retry_then_409_after_paid(self):
        # Bayar dua kali sebelum lunas = coba lagi (transaksi baru),
        # bukan error: pengguna boleh ganti metode lalu bayar ulang.
        token, p, order = self._paid_order_setup()
        fake = _FakeTripayResponse(_tripay_create_envelope())
        with patch("urllib.request.urlopen", return_value=fake):
            self.assertEqual(self._pay(token, order["id"], "QRIS2")
                             .status_code, 200)
            self.assertEqual(self._pay(token, order["id"], "BRIVA")
                             .status_code, 200)
        # Setelah webhook PAID, bayar lagi -> 409.
        ref = self._tripay_ref(order["id"])
        self.assertEqual(
            self._tripay_webhook(ref, "PAID").status_code, 200)
        with patch("urllib.request.urlopen", return_value=fake):
            r = self._pay(token, order["id"], "QRIS2")
        self.assertEqual(r.status_code, 409)

    def test_pay_tripay_error_502(self):
        token, p, order = self._paid_order_setup()
        err = urllib.error.HTTPError(
            "https://tripay.co.id/api-sandbox/transaction/create",
            401, "Unauthorized", {}, None)
        with patch("urllib.request.urlopen", side_effect=err):
            r = self._pay(token, order["id"], "QRIS2")
        self.assertEqual(r.status_code, 502)

    def test_pay_without_keys_503(self):
        app2 = create_app({"TESTING": True,
                           "SQLALCHEMY_DATABASE_URI": "sqlite://",
                           "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
                           "SECRET_KEY": "test-secret-key-123456"})
        c2 = app2.test_client()
        with app2.app_context():
            db.create_all()
            u = User(email="u@toko.local", name="U")
            u.password_hash = hash_password("UserKuat123")
            db.session.add(u)
            db.session.commit()
        r = c2.post("/api/auth/login", json={
            "email": "u@toko.local", "password": "UserKuat123"})
        tok = r.get_json()["access_token"]
        r = c2.post("/api/orders/1/pay", json={"method": "QRIS2"},
                    headers=_h(tok))
        self.assertEqual(r.status_code, 503)

    def test_webhook_paid_marks_paid(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "PAID")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["success"])
        self.assertEqual(r.get_json()["order"]["status"], "dibayar")
        self.assertIn("Tripay", r.get_json()["order"]["payment_note"])
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 8)

    def test_webhook_unpaid_keeps_waiting(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "UNPAID")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "menunggu_bayar")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 8)

    def test_webhook_expired_restores_stock(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "EXPIRED")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "kedaluwarsa")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_webhook_failed_restores_stock(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "FAILED")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "gagal")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_webhook_refund_restores_stock(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "REFUND")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "gagal")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_webhook_wrong_signature_403(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook_raw(
            {"reference": "T0001000000000000006", "merchant_ref": ref,
             "total_amount": 90000, "fee_customer": 0, "status": "PAID"},
            signature="0" * 64)
        self.assertEqual(r.status_code, 403)
        with self.app.app_context():
            self.assertEqual(db.session.get(Order, order["id"]).status,
                             "menunggu_bayar")

    def test_webhook_wrong_event_400(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "PAID", event="refund_status")
        self.assertEqual(r.status_code, 400)
        with self.app.app_context():
            self.assertEqual(db.session.get(Order, order["id"]).status,
                             "menunggu_bayar")

    def test_webhook_wrong_amount_400(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        # Signature VALID untuk jumlah yang salah — server harus menolak
        # karena jumlah tidak cocok dengan total pesanan.
        r = self._tripay_webhook(ref, "PAID", total_amount=1)
        self.assertEqual(r.status_code, 400)
        with self.app.app_context():
            self.assertEqual(db.session.get(Order, order["id"]).status,
                             "menunggu_bayar")

    def test_webhook_amount_with_fee_customer_ok(self):
        # total_amount = total pesanan + fee pelanggan (bila biaya
        # dibebankan ke pelanggan) tetap diterima.
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "PAID", total_amount=91500,
                                 fee_customer=1500)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "dibayar")

    def test_webhook_duplicate_ignored(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "FAILED")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "gagal")
        # Notifikasi duplikat: tetap 200, stok TIDAK kembali dua kali.
        r = self._tripay_webhook(ref, "FAILED")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "gagal")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_webhook_duplicate_paid_ignored(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        self.assertEqual(
            self._tripay_webhook(ref, "PAID").status_code, 200)
        r = self._tripay_webhook(ref, "PAID")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "dibayar")

    def test_webhook_unknown_status_400(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        r = self._tripay_webhook(ref, "WEIRD")
        self.assertEqual(r.status_code, 400)

    def test_webhook_malformed_merchant_ref_400(self):
        # Signature VALID untuk string ini — server harus menolak karena
        # format merchant_ref bukan TOKO-<id>-<ts>.
        r = self._tripay_webhook("bukan-format", "PAID")
        self.assertEqual(r.status_code, 400)

    def test_webhook_without_private_key_503(self):
        app2 = create_app({"TESTING": True,
                           "SQLALCHEMY_DATABASE_URI": "sqlite://",
                           "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
                           "SECRET_KEY": "test-secret-key-123456"})
        c2 = app2.test_client()
        with app2.app_context():
            db.create_all()
        r = c2.post("/api/webhooks/tripay", data=b"{}",
                    content_type="application/json",
                    headers={"X-Callback-Signature": "x" * 64,
                             "X-Callback-Event": "payment_status"})
        self.assertEqual(r.status_code, 503)

    def test_payment_status_paid_syncs_order(self):
        token, p, order = self._paid_order_setup()
        fake = _FakeTripayResponse(_tripay_create_envelope())
        with patch("urllib.request.urlopen", return_value=fake):
            self.assertEqual(self._pay(token, order["id"], "QRIS2")
                             .status_code, 200)
        detail = {"success": True, "message": "", "data": {
            "reference": "T0001000000000000006",
            "merchant_ref": "TOKO-1-123",
            "payment_method": "QRIS2", "payment_name": "QRIS2",
            "amount": 90000, "status": "PAID"}}
        with patch("urllib.request.urlopen",
                   return_value=_FakeTripayResponse(detail)):
            r = self.client.get(
                f"/api/orders/{order['id']}/payment-status",
                headers=_h(token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["tripay_status"], "PAID")
        self.assertEqual(r.get_json()["order"]["status"], "dibayar")

    def test_payment_status_unpaid_keeps_waiting(self):
        token, p, order = self._paid_order_setup()
        fake = _FakeTripayResponse(_tripay_create_envelope())
        with patch("urllib.request.urlopen", return_value=fake):
            self.assertEqual(self._pay(token, order["id"], "QRIS2")
                             .status_code, 200)
        detail = {"success": True, "message": "", "data": {
            "reference": "T0001000000000000006", "status": "UNPAID"}}
        with patch("urllib.request.urlopen",
                   return_value=_FakeTripayResponse(detail)):
            r = self.client.get(
                f"/api/orders/{order['id']}/payment-status",
                headers=_h(token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["order"]["status"], "menunggu_bayar")

    def test_payment_status_without_ref_400(self):
        token, p, order = self._paid_order_setup()
        r = self.client.get(f"/api/orders/{order['id']}/payment-status",
                            headers=_h(token))
        self.assertEqual(r.status_code, 400)

    def test_payment_status_other_user_403(self):
        token, p, order = self._paid_order_setup()
        self._register(email="lain@toko.local")
        t2 = self._login("lain@toko.local", "UserKuat123")
        r = self.client.get(f"/api/orders/{order['id']}/payment-status",
                            headers=_h(t2))
        self.assertEqual(r.status_code, 403)

    def test_payment_status_tripay_error_502(self):
        token, p, order = self._paid_order_setup()
        fake = _FakeTripayResponse(_tripay_create_envelope())
        with patch("urllib.request.urlopen", return_value=fake):
            self.assertEqual(self._pay(token, order["id"], "QRIS2")
                             .status_code, 200)
        err = urllib.error.HTTPError(
            "https://tripay.co.id/api-sandbox/transaction/detail",
            500, "Server Error", {}, None)
        with patch("urllib.request.urlopen", side_effect=err):
            r = self.client.get(
                f"/api/orders/{order['id']}/payment-status",
                headers=_h(token))
        self.assertEqual(r.status_code, 502)

    def test_payment_status_already_paid_skips_tripay(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        self.assertEqual(
            self._tripay_webhook(ref, "PAID").status_code, 200)
        # Tripay TIDAK boleh dipanggil lagi — pesanan sudah final.
        with patch("urllib.request.urlopen",
                   side_effect=AssertionError("tidak boleh dipanggil")):
            r = self.client.get(
                f"/api/orders/{order['id']}/payment-status",
                headers=_h(token))
        self.assertEqual(r.status_code, 200)
        self.assertIsNone(r.get_json()["tripay_status"])
        self.assertEqual(r.get_json()["order"]["status"], "dibayar")

    # -- 7. admin pesanan + audit log --------------------------------------
    def test_admin_list_orders_and_change_status(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        self.assertEqual(
            self._tripay_webhook(ref, "PAID").status_code, 200)
        r = self.client.get("/api/admin/orders",
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.get_json()["items"]), 1)
        r = self.client.put(f"/api/admin/orders/{order['id']}",
                            json={"status": "dikirim"},
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "dikirim")
        # user biasa tidak boleh
        r = self.client.get("/api/admin/orders", headers=_h(token))
        self.assertEqual(r.status_code, 403)

    def test_admin_invalid_status_transition_400(self):
        token, p, order = self._paid_order_setup()
        r = self.client.put(f"/api/admin/orders/{order['id']}",
                            json={"status": "selesai"},
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 400)  # menunggu_bayar -> selesai tak valid

    def test_admin_sales_report_sums_paid_only(self):
        # 1 pesanan dibayar lalu dikirim (2 x 45000 = 90000),
        # 1 menunggu bayar (25000), 1 gagal (18000).
        token, p, order1 = self._paid_order_setup()
        ref = self._tripay_ref(order1["id"])
        self.assertEqual(
            self._tripay_webhook(ref, "PAID").status_code, 200)
        self.assertEqual(self.client.put(
            f"/api/admin/orders/{order1['id']}",
            json={"status": "dikirim"},
            headers=_h(self.admin_token)).status_code, 200)
        self._paid_order_setup(price=25000, qty=1, sku="SKU-2")
        token3, p3, order3 = self._paid_order_setup(
            price=18000, qty=1, sku="SKU-3")
        ref3 = self._tripay_ref(order3["id"])
        self.assertEqual(
            self._tripay_webhook(ref3, "FAILED",
                                 total_amount=18000).status_code, 200)
        r = self.client.get("/api/admin/reports/sales",
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d["revenue_total"], 90000)
        self.assertEqual(d["paid_orders"], 1)
        self.assertEqual(d["orders_by_status"]["dikirim"], 1)
        self.assertEqual(d["orders_by_status"]["menunggu_bayar"], 1)
        self.assertEqual(d["orders_by_status"]["gagal"], 1)
        self.assertEqual(len(d["top_products"]), 1)
        self.assertEqual(d["top_products"][0]["product_name"],
                         "Kopi Arabika 250g")
        self.assertEqual(d["top_products"][0]["qty"], 2)
        self.assertEqual(d["top_products"][0]["revenue"], 90000)
        self.assertEqual(len(d["revenue_by_day"]), 1)
        self.assertEqual(d["revenue_by_day"][0]["revenue"], 90000)
        self.assertEqual(d["revenue_by_day"][0]["orders"], 1)

    def test_admin_sales_report_empty_and_forbidden(self):
        r = self.client.get("/api/admin/reports/sales",
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d["revenue_total"], 0)
        self.assertEqual(d["paid_orders"], 0)
        self.assertEqual(d["orders_by_status"], {})
        self.assertEqual(d["top_products"], [])
        self.assertEqual(d["revenue_by_day"], [])
        token = self._user_token()
        r = self.client.get("/api/admin/reports/sales",
                            headers=_h(token))
        self.assertEqual(r.status_code, 403)

    def test_audit_log_records_admin_and_payment(self):
        token, p, order = self._paid_order_setup()
        ref = self._tripay_ref(order["id"])
        self.assertEqual(
            self._tripay_webhook(ref, "PAID").status_code, 200)
        self.client.put(f"/api/admin/orders/{order['id']}",
                        json={"status": "dikirim"},
                        headers=_h(self.admin_token))
        r = self.client.get("/api/admin/audit-logs",
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        actions = [e["action"] for e in r.get_json()["items"]]
        self.assertIn("order.status", actions)
        self.assertIn("order.paid_tripay", actions)

    # -- 8. docs + keamanan dasar ------------------------------------------
    def test_docs_home_200_and_mentions_tripay(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Tripay", r.get_data(as_text=True))
        self.assertIn("TokoAPI", r.get_data(as_text=True))

    def test_health_200(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_search_injection_is_harmless(self):
        self._mk_product(sku="A", name="Kopi")
        r = self.client.get("/api/products?q=' OR '1'='1")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["total"], 0)

    def test_unknown_route_404_json(self):
        r = self.client.get("/api/tidak-ada")
        self.assertEqual(r.status_code, 404)
        self.assertIn("error", r.get_json())


# -- 9. security review 2 (2026-11-30) ----------------------------------
class TokoAPISecurityReview2TestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
            "SECRET_KEY": "test-secret-key-123456",
            "SIM_WEBHOOK_SECRET": "webhook-test-secret",
            "TRIPAY_MERCHANT_CODE": TRIPAY_TEST_MERCHANT_CODE,
            "TRIPAY_API_KEY": TRIPAY_TEST_API_KEY,
            "TRIPAY_PRIVATE_KEY": TRIPAY_TEST_PRIVATE_KEY,
            "RATE_LIMIT_LOGIN": 5,
        })
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()
            admin = User(email="admin@toko.local", name="Admin",
                         role="admin")
            admin.password_hash = hash_password("AdminKuat123")
            db.session.add(admin)
            db.session.commit()
        self.admin_token = self._login("admin@toko.local", "AdminKuat123")

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def _login(self, email, password):
        r = self.client.post("/api/auth/login",
                             json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()["access_token"]

    def _register(self, email="user@toko.local", password="UserKuat123"):
        return self.client.post("/api/auth/register", json={
            "email": email, "password": password, "name": "User"})

    def _user_token(self, email="user@toko.local"):
        self._register(email=email)
        return self._login(email, "UserKuat123")

    def _mk_product(self, **kw):
        d = {"sku": "SKU-1", "name": "Kopi Arabika 250g", "price": 45000,
             "stock": 10}
        d.update(kw)
        r = self.client.post("/api/products", json=d,
                             headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        return r.get_json()

    def _paid_order_setup(self, stock=10):
        token = self._user_token()
        p = self._mk_product(stock=stock, price=45000)
        self.client.post("/api/cart", json={"product_id": p["id"], "qty": 2},
                         headers=_h(token))
        order = self.client.post("/api/checkout", json={},
                                 headers=_h(token)).get_json()
        return token, p, order

    # -- body JSON non-dict tidak lagi 500 ------------------------------
    def test_register_json_array_body_400_not_500(self):
        r = self.client.post("/api/auth/register", data="[1,2,3]",
                             content_type="application/json")
        self.assertEqual(r.status_code, 400)

    def test_register_json_string_body_400_not_500(self):
        r = self.client.post("/api/auth/register", data='"hello"',
                             content_type="application/json")
        self.assertEqual(r.status_code, 400)

    # -- pagination my_orders --------------------------------------------
    def test_my_orders_bad_page_400_not_500(self):
        token = self._user_token()
        self.assertEqual(
            self.client.get("/api/orders?page=abc",
                            headers=_h(token)).status_code, 400)
        self.assertEqual(
            self.client.get("/api/orders?per_page=xyz",
                            headers=_h(token)).status_code, 400)

    # -- webhook Tripay: field tak valid -------------------------------
    def _tripay_raw(self, payload, event="payment_status"):
        raw = json.dumps(payload).encode("utf-8")
        return self.client.post(
            "/api/webhooks/tripay", data=raw,
            content_type="application/json",
            headers={"X-Callback-Signature": _sig_tripay_callback(raw),
                     "X-Callback-Event": event})

    def test_webhook_merchant_ref_dict_400_not_500(self):
        r = self._tripay_raw({
            "reference": "T0001000000000000006",
            "merchant_ref": {"a": 1},
            "total_amount": 90000, "fee_customer": 0, "status": "PAID"})
        self.assertEqual(r.status_code, 400)

    def test_webhook_merchant_ref_string_400_not_500(self):
        r = self._tripay_raw({
            "reference": "T0001000000000000006",
            "merchant_ref": "TOKO-abc-123",
            "total_amount": 90000, "fee_customer": 0, "status": "PAID"})
        self.assertEqual(r.status_code, 400)

    # -- batas nilai -------------------------------------------------------
    def test_create_product_huge_price_400_not_500(self):
        r = self.client.post("/api/products", json={
            "sku": "BIG", "name": "Big", "price": 10 ** 30, "stock": 1},
            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 400)

    def test_register_password_too_long_400(self):
        r = self._register(email="big@toko.local", password="x" * 5000)
        self.assertEqual(r.status_code, 400)

    def test_register_password_128_ok(self):
        r = self._register(email="p128@toko.local", password="x" * 128)
        self.assertEqual(r.status_code, 201)

    # -- hapus produk di keranjang -----------------------------------------
    def test_delete_product_in_cart_keeps_cart_working(self):
        token = self._user_token()
        p = self._mk_product(stock=5)
        self.assertEqual(self.client.post(
            "/api/cart", json={"product_id": p["id"], "qty": 1},
            headers=_h(token)).status_code, 201)
        self.assertEqual(self.client.delete(
            f"/api/products/{p['id']}",
            headers=_h(self.admin_token)).status_code, 200)
        r = self.client.get("/api/cart", headers=_h(token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["items"], [])
        # checkout keranjang kosong -> 400, bukan 500
        r = self.client.post("/api/checkout", json={}, headers=_h(token))
        self.assertEqual(r.status_code, 400)

    # -- secret minimal 32 karakter -----------------------------------------
    def test_short_secret_raises_in_production(self):
        with self.assertRaises(RuntimeError):
            create_app({"TESTING": False,
                        "JWT_SECRET_KEY": "pendek",
                        "SECRET_KEY": "x" * 32})
        with self.assertRaises(RuntimeError):
            create_app({"TESTING": False,
                        "JWT_SECRET_KEY": "x" * 32,
                        "SECRET_KEY": "pendek"})
        app_ok = create_app({"TESTING": False,
                             "SQLALCHEMY_DATABASE_URI": "sqlite://",
                             "JWT_SECRET_KEY": "x" * 32,
                             "SECRET_KEY": "y" * 32})
        self.assertIsNotNone(app_ok)

    # -- header: HSTS + CSP --------------------------------------------------
    def test_hsts_present_on_https_absent_on_http(self):
        r = self.client.get("/", base_url="https://tokoapi.meyzel.my.id")
        self.assertIn("Strict-Transport-Security", r.headers)
        self.assertIn("includeSubDomains",
                      r.headers["Strict-Transport-Security"])
        r = self.client.get("/", base_url="http://localhost")
        self.assertNotIn("Strict-Transport-Security", r.headers)

    def test_csp_hardened(self):
        r = self.client.get("/")
        csp = r.headers["Content-Security-Policy"]
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    # -- klaim status atomik ---------------------------------------------------
    def test_claim_order_status_cas(self):
        from tokoapi.routes import _claim_order_status
        _, _, order = self._paid_order_setup()
        with self.app.app_context():
            o = db.session.get(Order, order["id"])
            self.assertTrue(_claim_order_status(o, "dibayar"))
            # Klaim kedua atas status yang sama gagal: sudah diklaim.
            self.assertFalse(_claim_order_status(o, "dibayar"))
            db.session.rollback()

    def test_pay_failed_twice_restores_stock_once(self):
        token, p, order = self._paid_order_setup(stock=10)
        ref = f"TOKO-{order['id']}-{int(time.time())}"
        payload = {
            "reference": "T0001000000000000006",
            "merchant_ref": ref,
            "payment_method": "BRI Virtual Account",
            "payment_method_code": "BRIVA",
            "total_amount": 90000, "fee_merchant": 4250,
            "fee_customer": 0, "total_fee": 4250,
            "amount_received": 85750, "is_closed_payment": 1,
            "status": "FAILED", "paid_at": None, "note": None}
        raw = json.dumps(payload).encode("utf-8")
        headers = {"X-Callback-Signature": _sig_tripay_callback(raw),
                   "X-Callback-Event": "payment_status"}
        r = self.client.post("/api/webhooks/tripay", data=raw,
                             content_type="application/json",
                             headers=headers)
        self.assertEqual(r.status_code, 200)
        # Notifikasi duplikat: tetap 200, stok TIDAK kembali dua kali.
        r = self.client.post("/api/webhooks/tripay", data=raw,
                             content_type="application/json",
                             headers=headers)
        self.assertEqual(r.status_code, 200)
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    # -- rate limit dict dibatasi ----------------------------------------------
    def test_login_attempts_dict_pruned_when_huge(self):
        now = time.time()
        with self.app.app_context():
            for i in range(10005):
                self.app.login_attempts[(f"10.0.{i // 256}.{i % 256}",
                                         f"u{i}@toko.local")] = [now - 3600]
        from tokoapi.routes import _login_allowed
        with self.app.app_context():
            self.assertTrue(_login_allowed("1.2.3.4", "x@toko.local"))
            self.assertLessEqual(len(self.app.login_attempts), 10001)

    # -- race checkout: dua checkout bersamaan, stok terakhir --------------------
    def test_concurrent_checkout_last_item_no_oversell(self):
        import os
        import tempfile
        import threading
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            app2 = create_app({
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{path}",
                "SQLALCHEMY_ENGINE_OPTIONS": {
                    "connect_args": {"check_same_thread": False}},
                "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
                "SECRET_KEY": "test-secret-key-123456",
                "SIM_WEBHOOK_SECRET": "webhook-test-secret",
                "RATE_LIMIT_LOGIN": 5,
            })
            c2 = app2.test_client()
            with app2.app_context():
                db.create_all()
                admin = User(email="admin@toko.local", name="Admin",
                             role="admin")
                admin.password_hash = hash_password("AdminKuat123")
                db.session.add(admin)
                db.session.commit()
            admin_tok = c2.post("/api/auth/login", json={
                "email": "admin@toko.local",
                "password": "AdminKuat123"}).get_json()["access_token"]
            prod = c2.post("/api/products", json={
                "sku": "RACE", "name": "Race", "price": 1000, "stock": 1},
                headers=_h(admin_tok)).get_json()
            toks = []
            for email in ("a@toko.local", "b@toko.local"):
                c2.post("/api/auth/register", json={
                    "email": email, "password": "UserKuat123",
                    "name": "U"})
                toks.append(c2.post("/api/auth/login", json={
                    "email": email,
                    "password": "UserKuat123"}).get_json()["access_token"])
                c2.post("/api/cart",
                        json={"product_id": prod["id"], "qty": 1},
                        headers=_h(toks[-1]))
            barrier = threading.Barrier(2)
            results = []

            def _do(tok):
                client = app2.test_client()
                barrier.wait(timeout=10)
                r = client.post("/api/checkout", json={},
                                headers=_h(tok))
                results.append(r.status_code)

            threads = [threading.Thread(target=_do, args=(t,))
                       for t in toks]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(sorted(results), [201, 400])
            with app2.app_context():
                self.assertEqual(
                    db.session.get(Product, prod["id"]).stock, 0)
                self.assertEqual(
                    db.session.query(Order).count(), 1)
        finally:
            os.unlink(path)


# -- 10. security review 3 (2026-11-30): M-4, M-5, M-6, L-12/13/14 ----
class TokoAPISecurityReview3TestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
            "SECRET_KEY": "test-secret-key-123456",
            "SIM_WEBHOOK_SECRET": "webhook-test-secret",
            "TRIPAY_MERCHANT_CODE": TRIPAY_TEST_MERCHANT_CODE,
            "TRIPAY_API_KEY": TRIPAY_TEST_API_KEY,
            "TRIPAY_PRIVATE_KEY": TRIPAY_TEST_PRIVATE_KEY,
            "RATE_LIMIT_LOGIN": 5,
        })
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()
            admin = User(email="admin@toko.local", name="Admin",
                         role="admin")
            admin.password_hash = hash_password("AdminKuat123")
            db.session.add(admin)
            db.session.commit()
        self.admin_token = self._login("admin@toko.local", "AdminKuat123")

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def _login(self, email, password):
        r = self.client.post("/api/auth/login",
                             json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()["access_token"]

    def _login_full(self, email, password):
        r = self.client.post("/api/auth/login",
                             json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def _register(self, email="user@toko.local", password="UserKuat123"):
        return self.client.post("/api/auth/register", json={
            "email": email, "password": password, "name": "User"})

    def _mk_product(self, **kw):
        d = {"sku": "SKU-1", "name": "Kopi Arabika 250g", "price": 45000,
             "stock": 10}
        d.update(kw)
        r = self.client.post("/api/products", json=d,
                             headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        return r.get_json()

    def _make_order(self, token, product_id, qty=2):
        self.client.post("/api/cart", json={"product_id": product_id,
                                            "qty": qty}, headers=_h(token))
        r = self.client.post("/api/checkout", json={}, headers=_h(token))
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        return r.get_json()

    # -- T1: rate limit login per-email lintas IP (M-4) -----------------
    def test_login_rate_limit_per_email_blocks_many_ips(self):
        self._register()
        # 10 gagal dari 10 IP berbeda: batas per (IP, email) = 5 tidak
        # kena (tiap IP baru), tapi batas per-email DB = 10 harus kena.
        for i in range(10):
            r = self.client.post(
                "/api/auth/login",
                json={"email": "user@toko.local", "password": "Salah12345"},
                headers={"X-Forwarded-For": f"203.0.113.{i + 1}"})
            self.assertEqual(r.status_code, 401, f"percobaan {i + 1}")
        r = self.client.post(
            "/api/auth/login",
            json={"email": "user@toko.local", "password": "Salah12345"},
            headers={"X-Forwarded-For": "203.0.113.99"})
        self.assertEqual(r.status_code, 429)

    def test_login_success_resets_per_email_limit(self):
        self._register()
        for i in range(10):
            self.client.post(
                "/api/auth/login",
                json={"email": "user@toko.local", "password": "Salah12345"},
                headers={"X-Forwarded-For": f"203.0.113.{i + 1}"})
        # Lockout berlaku: login benar pun ditolak selama jendela
        # 15 menit (kalau password benar bisa menerobos, batasnya
        # tidak ada gunanya bagi penyerang ber-IP-banyak).
        r = self.client.post(
            "/api/auth/login",
            json={"email": "user@toko.local", "password": "UserKuat123"},
            headers={"X-Forwarded-For": "203.0.113.99"})
        self.assertEqual(r.status_code, 429)
        # Setelah jendela lewat (baris dibuat tua), login benar
        # berhasil lagi dan jejak gagal dibersihkan.
        from tokoapi.models import LoginAttempt
        with self.app.app_context():
            old = datetime.now(timezone.utc) - timedelta(minutes=16)
            LoginAttempt.query.update(
                {"created_at": old.replace(tzinfo=None)})
            db.session.commit()
        r = self.client.post(
            "/api/auth/login",
            json={"email": "user@toko.local", "password": "UserKuat123"},
            headers={"X-Forwarded-For": "203.0.113.99"})
        self.assertEqual(r.status_code, 200)
        with self.app.app_context():
            self.assertEqual(LoginAttempt.query.count(), 0)

    # -- T2: rotasi + revocation refresh token (M-5) ---------------------
    def test_refresh_rotates_old_refresh_rejected(self):
        self._register()
        body = self._login_full("user@toko.local", "UserKuat123")
        old_refresh = body["refresh_token"]
        r = self.client.post("/api/auth/refresh",
                             json={"refresh_token": old_refresh})
        self.assertEqual(r.status_code, 200)
        self.assertIn("access_token", r.get_json())
        # Rotasi: refresh baru diterbitkan, yang lama tidak berlaku.
        self.assertIn("refresh_token", r.get_json())
        self.assertNotEqual(r.get_json()["refresh_token"], old_refresh)
        r2 = self.client.post("/api/auth/refresh",
                              json={"refresh_token": old_refresh})
        self.assertEqual(r2.status_code, 401)

    def test_reused_revoked_refresh_revokes_all(self):
        self._register()
        body = self._login_full("user@toko.local", "UserKuat123")
        old_refresh = body["refresh_token"]
        new_refresh = self.client.post(
            "/api/auth/refresh",
            json={"refresh_token": old_refresh}).get_json()["refresh_token"]
        # Token lama yang sudah dicabut dipakai lagi -> reuse: semua
        # refresh token user itu dicabut, termasuk yang baru.
        r = self.client.post("/api/auth/refresh",
                             json={"refresh_token": old_refresh})
        self.assertEqual(r.status_code, 401)
        r2 = self.client.post("/api/auth/refresh",
                              json={"refresh_token": new_refresh})
        self.assertEqual(r2.status_code, 401)

    def test_logout_revokes_refresh_token(self):
        self._register()
        body = self._login_full("user@toko.local", "UserKuat123")
        refresh = body["refresh_token"]
        r = self.client.post("/api/auth/logout",
                             json={"refresh_token": refresh})
        self.assertEqual(r.status_code, 200)
        r2 = self.client.post("/api/auth/refresh",
                              json={"refresh_token": refresh})
        self.assertEqual(r2.status_code, 401)

    def test_logout_with_bad_token_401(self):
        r = self.client.post("/api/auth/logout",
                             json={"refresh_token": "bukan-token"})
        self.assertEqual(r.status_code, 401)

    def test_refresh_unknown_token_rejected(self):
        # Token yang ditandatangani secret benar tapi tanpa baris DB
        # (mis. diterbitkan sebelum deploy rotasi) -> ditolak.
        from tokoapi.auth import make_access_token  # noqa
        import jwt as _jwt
        from datetime import timedelta as _td
        with self.app.app_context():
            user = User.query.filter_by(email="admin@toko.local").first()
            forged = _jwt.encode(
                {"sub": str(user.id), "role": user.role, "type": "refresh",
                 "jti": "00000000-0000-0000-0000-000000000000",
                 "iat": datetime.now(timezone.utc),
                 "exp": datetime.now(timezone.utc) + _td(days=7)},
                "test-secret-yang-cukup-panjang-123456", algorithm="HS256")
        r = self.client.post("/api/auth/refresh",
                             json={"refresh_token": forged})
        self.assertEqual(r.status_code, 401)

    # -- T3: penyapu kedaluwarsa (M-6) -----------------------------------
    def test_sweep_expired_orders_restores_stock(self):
        from tokoapi.routes import expire_overdue_orders
        self._register()
        token = self._login("user@toko.local", "UserKuat123")
        prod = self._mk_product(stock=10)
        order = self._make_order(token, prod["id"], qty=2)
        with self.app.app_context():
            o = db.session.get(Order, order["id"])
            o.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.session.commit()
            self.assertEqual(db.session.get(Product, prod["id"]).stock, 8)
        with self.app.app_context():
            swept = expire_overdue_orders()
        self.assertEqual(swept, 1)
        with self.app.app_context():
            self.assertEqual(db.session.get(Order, order["id"]).status,
                             "kedaluwarsa")
            self.assertEqual(db.session.get(Product, prod["id"]).stock, 10)

    def test_sweep_cli_command(self):
        self._register()
        token = self._login("user@toko.local", "UserKuat123")
        prod = self._mk_product(stock=10)
        order = self._make_order(token, prod["id"], qty=2)
        with self.app.app_context():
            o = db.session.get(Order, order["id"])
            o.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.session.commit()
        runner = self.app.test_cli_runner()
        result = runner.invoke(args=["sweep-expired-orders"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("1", result.output)
        with self.app.app_context():
            self.assertEqual(db.session.get(Order, order["id"]).status,
                             "kedaluwarsa")

    def test_sweep_skips_unexpired_orders(self):
        from tokoapi.routes import expire_overdue_orders
        self._register()
        token = self._login("user@toko.local", "UserKuat123")
        prod = self._mk_product(stock=10)
        self._make_order(token, prod["id"], qty=2)
        with self.app.app_context():
            self.assertEqual(expire_overdue_orders(), 0)
            self.assertEqual(db.session.get(Product, prod["id"]).stock, 8)

    # -- T4: minor (L-12, L-13, L-14) ------------------------------------
    def test_admin_orders_pagination(self):
        self._register()
        token = self._login("user@toko.local", "UserKuat123")
        prod = self._mk_product(stock=10)
        for _ in range(3):
            self._make_order(token, prod["id"], qty=1)
        r = self.client.get("/api/admin/orders?page=1&per_page=2",
                            headers=_h(self.admin_token))
        body = r.get_json()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(body["items"]), 2)
        self.assertEqual(body["total"], 3)
        self.assertEqual(body["pages"], 2)
        r = self.client.get("/api/admin/orders?page=abc",
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 400)

    def test_register_duplicate_message_generic(self):
        self.assertEqual(self._register().status_code, 201)
        r = self._register()
        self.assertEqual(r.status_code, 409)
        self.assertNotIn("sudah terdaftar", r.get_json()["error"])

    def test_register_rate_limit_429(self):
        for i in range(10):
            r = self.client.post("/api/auth/register", json={
                "email": f"u{i}@toko.local", "password": "UserKuat123",
                "name": "U"})
            self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        r = self.client.post("/api/auth/register", json={
            "email": "u10@toko.local", "password": "UserKuat123",
            "name": "U"})
        self.assertEqual(r.status_code, 429)

    def test_refresh_rate_limit_429(self):
        for _ in range(30):
            r = self.client.post("/api/auth/refresh",
                                 json={"refresh_token": "token-palsu"})
            self.assertEqual(r.status_code, 401)
        r = self.client.post("/api/auth/refresh",
                             json={"refresh_token": "token-palsu"})
        self.assertEqual(r.status_code, 429)

    def test_webhook_rate_limit_429(self):
        # Body tak valid (tanpa signature) -> 403, tapi tetap dihitung
        # rate limit; percobaan ke-31 dalam 15 menit -> 429.
        for _ in range(30):
            r = self.client.post("/api/webhooks/tripay",
                                 json={"reference": 1, "status": "PAID"})
            self.assertEqual(r.status_code, 403)
        r = self.client.post("/api/webhooks/tripay",
                             json={"reference": 1, "status": "PAID"})
        self.assertEqual(r.status_code, 429)


if __name__ == "__main__":
    unittest.main()
