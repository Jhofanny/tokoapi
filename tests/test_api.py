"""TokoAPI — test suite (unittest, test-first / superpowers TDD).

Dijalankan: python -m unittest discover -s tests -v
Setiap tes memakai DB SQLite in-memory + secret test eksplisit.
"""
import hashlib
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


# Server key Midtrans PALSU (hanya untuk menghitung signature_key di tes;
# panggilan HTTP ke Midtrans selalu di-mock, tidak pernah ke internet).
MIDTRANS_TEST_KEY = "test-midtrans-server-key-1234567890"


def _sig_midtrans(order_id, status_code="200", gross_amount="90000.00"):
    raw = f"{order_id}{status_code}{gross_amount}{MIDTRANS_TEST_KEY}"
    return hashlib.sha512(raw.encode()).hexdigest()


class _FakeSnapResponse:
    """Respons palsu urlopen untuk Snap: mendukung with + read()."""

    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TokoAPITestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
            "SECRET_KEY": "test-secret-key-123456",
            "SIM_WEBHOOK_SECRET": "webhook-test-secret",
            "MIDTRANS_SERVER_KEY": MIDTRANS_TEST_KEY,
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

    def _midtrans_order_id(self, order_id):
        return f"TOKO-{order_id}-{int(time.time())}"

    def _midtrans_webhook(self, midtrans_order_id, tx_status,
                          gross_amount="90000.00", status_code="200"):
        return self.client.post("/api/webhooks/midtrans", json={
            "order_id": midtrans_order_id, "status_code": status_code,
            "gross_amount": gross_amount,
            "signature_key": _sig_midtrans(
                midtrans_order_id, status_code, gross_amount),
            "transaction_status": tx_status})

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
        self.assertEqual(body["payment"], "MIDTRANS")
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

    # -- 6. bayar Midtrans + webhook --------------------------------------
    def _paid_order_setup(self):
        token = self._user_token()
        p = self._mk_product(stock=10, price=45000)
        self._add_cart(token, p["id"], 2)
        order = self._checkout(token).get_json()
        return token, p, order

    def test_pay_ok_returns_snap_token(self):
        token, p, order = self._paid_order_setup()
        fake = _FakeSnapResponse({
            "token": "SNAP-TOKEN-123",
            "redirect_url": "https://app.sandbox.midtrans.com/snap/v2/vtweb/SNAP-TOKEN-123"})
        with patch("urllib.request.urlopen", return_value=fake):
            r = self.client.post(f"/api/orders/{order['id']}/pay",
                                 headers=_h(token))
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["snap_token"], "SNAP-TOKEN-123")
        self.assertEqual(
            body["redirect_url"],
            "https://app.sandbox.midtrans.com/snap/v2/vtweb/SNAP-TOKEN-123")
        with self.app.app_context():
            o = db.session.get(Order, order["id"])
            self.assertEqual(o.status, "menunggu_bayar")
            self.assertEqual(o.payment, "MIDTRANS")

    def test_pay_without_login_401(self):
        token, p, order = self._paid_order_setup()
        r = self.client.post(f"/api/orders/{order['id']}/pay")
        self.assertEqual(r.status_code, 401)

    def test_pay_other_users_order_403(self):
        token, p, order = self._paid_order_setup()
        self._register(email="lain@toko.local")
        t2 = self._login("lain@toko.local", "UserKuat123")
        r = self.client.post(f"/api/orders/{order['id']}/pay",
                             headers=_h(t2))
        self.assertEqual(r.status_code, 403)

    def test_pay_expired_order_410(self):
        token, p, order = self._paid_order_setup()
        with self.app.app_context():
            o = db.session.get(Order, order["id"])
            o.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.session.commit()
        r = self.client.post(f"/api/orders/{order['id']}/pay",
                             headers=_h(token))
        self.assertEqual(r.status_code, 410)
        self.assertEqual(r.get_json()["status"], "kedaluwarsa")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_pay_twice_allowed_retry_then_409_after_paid(self):
        # Bayar dua kali sebelum lunas = coba lagi (token baru), bukan
        # error: pengguna boleh menutup popup Snap lalu bayar ulang.
        token, p, order = self._paid_order_setup()
        fake = _FakeSnapResponse({"token": "T1",
                                  "redirect_url": "https://x/1"})
        with patch("urllib.request.urlopen", return_value=fake):
            self.assertEqual(self.client.post(
                f"/api/orders/{order['id']}/pay",
                headers=_h(token)).status_code, 200)
            self.assertEqual(self.client.post(
                f"/api/orders/{order['id']}/pay",
                headers=_h(token)).status_code, 200)
        # Setelah webhook settlement, bayar lagi -> 409.
        mid = self._midtrans_order_id(order["id"])
        self.assertEqual(
            self._midtrans_webhook(mid, "settlement").status_code, 200)
        with patch("urllib.request.urlopen", return_value=fake):
            r = self.client.post(f"/api/orders/{order['id']}/pay",
                                 headers=_h(token))
        self.assertEqual(r.status_code, 409)

    def test_pay_midtrans_error_502(self):
        token, p, order = self._paid_order_setup()
        err = urllib.error.HTTPError(
            "https://app.sandbox.midtrans.com/snap/v1/transactions",
            401, "Unauthorized", {}, None)
        with patch("urllib.request.urlopen", side_effect=err):
            r = self.client.post(f"/api/orders/{order['id']}/pay",
                                 headers=_h(token))
        self.assertEqual(r.status_code, 502)

    def test_pay_without_server_key_503(self):
        app2 = create_app({"TESTING": True,
                           "SQLALCHEMY_DATABASE_URI": "sqlite://",
                           "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
                           "SECRET_KEY": "test-secret-key-123456",
                           "MIDTRANS_SERVER_KEY": None})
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
        r = c2.post("/api/orders/1/pay", headers=_h(tok))
        self.assertEqual(r.status_code, 503)

    def test_webhook_settlement_marks_paid(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self._midtrans_webhook(mid, "settlement")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "dibayar")
        self.assertIn("Midtrans", r.get_json()["payment_note"])
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 8)

    def test_webhook_capture_marks_paid(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self._midtrans_webhook(mid, "capture")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "dibayar")

    def test_webhook_pending_keeps_waiting(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self._midtrans_webhook(mid, "pending")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "menunggu_bayar")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 8)

    def test_webhook_expire_restores_stock(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self._midtrans_webhook(mid, "expire")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "kedaluwarsa")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_webhook_cancel_restores_stock(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self._midtrans_webhook(mid, "cancel")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "gagal")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_webhook_wrong_signature_403(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self.client.post("/api/webhooks/midtrans", json={
            "order_id": mid, "status_code": "200",
            "gross_amount": "90000.00",
            "signature_key": "0" * 128,
            "transaction_status": "settlement"})
        self.assertEqual(r.status_code, 403)
        with self.app.app_context():
            self.assertEqual(db.session.get(Order, order["id"]).status,
                             "menunggu_bayar")

    def test_webhook_wrong_amount_400(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        # Signature VALID untuk jumlah yang salah — server harus menolak
        # karena jumlah tidak cocok dengan total pesanan.
        r = self._midtrans_webhook(mid, "settlement", gross_amount="1.00")
        self.assertEqual(r.status_code, 400)
        with self.app.app_context():
            self.assertEqual(db.session.get(Order, order["id"]).status,
                             "menunggu_bayar")

    def test_webhook_duplicate_ignored(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self._midtrans_webhook(mid, "cancel")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "gagal")
        # Notifikasi duplikat: tetap 200, stok TIDAK kembali dua kali.
        r = self._midtrans_webhook(mid, "cancel")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "gagal")
        with self.app.app_context():
            self.assertEqual(db.session.get(Product, p["id"]).stock, 10)

    def test_webhook_duplicate_settlement_ignored(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        self.assertEqual(
            self._midtrans_webhook(mid, "settlement").status_code, 200)
        r = self._midtrans_webhook(mid, "settlement")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "dibayar")

    def test_webhook_unknown_status_400(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        r = self._midtrans_webhook(mid, "weird")
        self.assertEqual(r.status_code, 400)

    def test_webhook_malformed_order_id_400(self):
        # Signature VALID untuk string ini — server harus menolak karena
        # format order_id bukan TOKO-<id>-<ts>.
        r = self._midtrans_webhook("bukan-format", "settlement")
        self.assertEqual(r.status_code, 400)

    def test_webhook_without_server_key_503(self):
        app2 = create_app({"TESTING": True,
                           "SQLALCHEMY_DATABASE_URI": "sqlite://",
                           "JWT_SECRET_KEY": "test-secret-yang-cukup-panjang-123456",
                           "SECRET_KEY": "test-secret-key-123456",
                           "MIDTRANS_SERVER_KEY": None})
        c2 = app2.test_client()
        with app2.app_context():
            db.create_all()
        r = c2.post("/api/webhooks/midtrans", json={
            "order_id": "TOKO-1-123", "status_code": "200",
            "gross_amount": "90000.00", "signature_key": "x" * 128,
            "transaction_status": "settlement"})
        self.assertEqual(r.status_code, 503)

    def test_list_my_orders(self):
        token, p, order = self._paid_order_setup()
        r = self.client.get("/api/orders", headers=_h(token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.get_json()["items"]), 1)

    # -- 7. admin pesanan + audit log --------------------------------------
    def test_admin_list_orders_and_change_status(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        self.assertEqual(
            self._midtrans_webhook(mid, "settlement").status_code, 200)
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

    def test_audit_log_records_admin_and_payment(self):
        token, p, order = self._paid_order_setup()
        mid = self._midtrans_order_id(order["id"])
        self.assertEqual(
            self._midtrans_webhook(mid, "settlement").status_code, 200)
        self.client.put(f"/api/admin/orders/{order['id']}",
                        json={"status": "dikirim"},
                        headers=_h(self.admin_token))
        r = self.client.get("/api/admin/audit-logs",
                            headers=_h(self.admin_token))
        self.assertEqual(r.status_code, 200)
        actions = [e["action"] for e in r.get_json()["items"]]
        self.assertIn("order.status", actions)
        self.assertIn("order.paid_midtrans", actions)

    # -- 8. docs + keamanan dasar ------------------------------------------
    def test_docs_home_200_and_mentions_midtrans(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Midtrans", r.get_data(as_text=True))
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
            "MIDTRANS_SERVER_KEY": MIDTRANS_TEST_KEY,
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

    # -- webhook Midtrans: field tak valid -------------------------------
    def test_webhook_order_id_dict_400_not_500(self):
        r = self.client.post("/api/webhooks/midtrans", json={
            "order_id": {"a": 1}, "status_code": "200",
            "gross_amount": "90000.00",
            "signature_key": "x" * 128,
            "transaction_status": "settlement"})
        self.assertEqual(r.status_code, 400)

    def test_webhook_order_id_string_400_not_500(self):
        mid = "TOKO-abc-123"
        r = self.client.post("/api/webhooks/midtrans", json={
            "order_id": mid, "status_code": "200",
            "gross_amount": "90000.00",
            "signature_key": _sig_midtrans(mid),
            "transaction_status": "settlement"})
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
        mid = f"TOKO-{order['id']}-{int(time.time())}"
        body = {"order_id": mid, "status_code": "200",
                "gross_amount": "90000.00",
                "signature_key": _sig_midtrans(mid),
                "transaction_status": "cancel"}
        r = self.client.post("/api/webhooks/midtrans", json=body)
        self.assertEqual(r.status_code, 200)
        # Notifikasi duplikat: tetap 200, stok TIDAK kembali dua kali.
        r = self.client.post("/api/webhooks/midtrans", json=body)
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
            "MIDTRANS_SERVER_KEY": MIDTRANS_TEST_KEY,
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
        # Body tak valid (order_id angka) -> 400, tapi tetap dihitung
        # rate limit; percobaan ke-31 dalam 15 menit -> 429.
        for _ in range(30):
            r = self.client.post("/api/webhooks/midtrans",
                                 json={"order_id": 1, "status": "dibayar"})
            self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/webhooks/midtrans",
                             json={"order_id": 1, "status": "dibayar"})
        self.assertEqual(r.status_code, 429)


if __name__ == "__main__":
    unittest.main()
