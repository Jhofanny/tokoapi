"""TokoAPI — semua endpoint.

Pembayaran via Tripay (milestone 2, ganti Midtrans 2026-12-01):
storefront meminta transaksi lewat POST /api/orders/<id>/pay, status
akhir pesanan datang dari webhook POST /api/webhooks/tripay
(verifikasi signature HMAC-SHA256 atas body mentah).
Endpoint pay-simulation / webhook simulasi DIHAPUS di milestone 2 —
pintasan "tandai dibayar gratis" tidak boleh ada di toko sungguhan.
"""
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import func, update

from .auth import (EMAIL_RE, MAX_PASSWORD_LEN, admin_required,
                   current_user_from_token, hash_password, login_required,
                   make_access_token, make_refresh_token,
                   revoke_all_refresh_tokens, revoke_refresh_token,
                   verify_login_password)
from .models import (AuditLog, CartItem, LoginAttempt, Order, OrderItem,
                     Product, RefreshToken, User, db)

bp = Blueprint("api", __name__)

PAYMENT_LABEL = "TRIPAY"
ORDER_EXPIRY = timedelta(minutes=30)
# Transisi status pesanan yang diizinkan admin.
TRANSITIONS = {
    "menunggu_bayar": {"dibatalkan"},
    "dibayar": {"dikirim"},
    "dikirim": {"selesai"},
}


def _now():
    return datetime.now(timezone.utc)


def _now_naive():
    """Waktu UTC tanpa tzinfo — untuk kolom DateTime SQLite yang
    menyimpan naive (perbandingan DB harus naive lawan naive)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _err(msg, code):
    return jsonify({"error": msg}), code


def _rate_limited(scope, ip, limit, window_seconds):
    """Rate limit generik in-memory per (scope, ip) — untuk register,
    refresh, webhook (review-3, L-14). Kembalikan True bila sudah
    melewati batas (pemanggil menjawab 429)."""
    now = time.time()
    key = (scope, ip)
    bucket = current_app.rate_limits.setdefault(key, [])
    bucket[:] = [t for t in bucket if now - t < window_seconds]
    if len(bucket) >= limit:
        return True
    bucket.append(now)
    # Batas memori: kunci yang tidak pernah dipakai lagi menumpuk
    # selamanya (pola yang sama seperti _login_allowed, review-2).
    if len(current_app.rate_limits) > 10000:
        for old_key in list(current_app.rate_limits):
            kept = [t for t in current_app.rate_limits[old_key]
                    if now - t < window_seconds]
            if kept:
                current_app.rate_limits[old_key] = kept
            else:
                del current_app.rate_limits[old_key]
            if len(current_app.rate_limits) <= 10000:
                break
    return False


def _json():
    if not request.is_json:
        return None
    data = request.get_json(silent=True)
    if data is None:
        return None
    # Body JSON non-dict (array/string/angka) sebelumnya lolos lalu
    # meledak AttributeError -> 500 di semua endpoint (review-2).
    # Perlakukan sebagai dict kosong agar validasi mengembalikan 400.
    return data if isinstance(data, dict) else {}


def _audit(user_id, action, entity_type=None, entity_id=None, detail=""):
    db.session.add(AuditLog(user_id=user_id, action=action,
                            entity_type=entity_type, entity_id=entity_id,
                            detail=detail[:500]))


def _restore_stock(order):
    for item in order.items:
        prod = db.session.get(Product, item.product_id)
        if prod is not None:
            prod.stock += item.qty


def _claim_order_status(order, new_status, expect="menunggu_bayar"):
    """Compare-and-swap status pesanan (atomic, satu statement SQL).

    Hanya satu request yang berhasil mengklaim transisi dari `expect`
    ke `new_status`; request lain yang bersamaan mendapat rowcount 0.
    Ini menutup race double-restore stok: dua request yang bersamaan
    meng-kedaluwarsa-kan / meng-gagal-kan / membatalkan pesanan yang
    sama tidak lagi mengembalikan stok dua kali (review-2).
    """
    result = db.session.execute(
        update(Order)
        .where(Order.id == order.id, Order.status == expect)
        .values(status=new_status))
    return result.rowcount == 1


def _expire_if_needed(order):
    """Kedaiuwarsa malas: order menunggu_bayar yang lewat batas dikembalikan
    stoknya dan status jadi kedaluwarsa, dalam transaksi yang sama."""
    if (order.status == "menunggu_bayar" and order.expires_at
            and _now() > order.expires_at.replace(tzinfo=timezone.utc)):
        if not _claim_order_status(order, "kedaluwarsa"):
            # Request lain sudah menangani pesanan ini duluan.
            db.session.refresh(order)
            return order.status == "kedaluwarsa"
        _restore_stock(order)
        order.status = "kedaluwarsa"
        _audit(None, "order.expired", "order", order.id,
               "kedaluwarsa, stok dikembalikan")
        db.session.commit()
        return True
    return False


def expire_overdue_orders():
    """Sapu semua order menunggu_bayar yang sudah lewat batas (untuk
    cron/systemd timer, review-3 M-6). Tanpa ini, stok order yang
    tidak pernah dibaca siapa pun terkunci selamanya.

    Kembalikan jumlah order yang disapu. Sekalian membersihkan baris
    refresh token / percobaan login yang sudah kedaluwarsa agar tabel
    tidak tumbuh tanpa batas."""
    now = _now_naive()
    orders = (Order.query.filter(Order.status == "menunggu_bayar",
                                 Order.expires_at.isnot(None),
                                 Order.expires_at <= now).all())
    swept = 0
    for order in orders:
        if _expire_if_needed(order):
            swept += 1
    RefreshToken.query.filter(RefreshToken.expires_at < now).delete()
    LoginAttempt.query.filter(
        LoginAttempt.created_at < now - timedelta(
            seconds=current_app.config["LOGIN_WINDOW_SECONDS"])).delete()
    db.session.commit()
    return swept


def _order_or_404(order_id):
    order = db.session.get(Order, order_id)
    if order is None:
        return None, _err("pesanan tidak ditemukan", 404)
    _expire_if_needed(order)
    return order, None


def _escape_like(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------- auth
@bp.post("/api/auth/register")
def register():
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    if _rate_limited("register", request.remote_addr or "unknown",
                     10, 3600):
        return _err("terlalu banyak percobaan, coba lagi nanti", 429)
    email = (data.get("email") or "").strip().lower()
    name = (data.get("name") or "").strip()
    password = data.get("password") or ""
    if not EMAIL_RE.match(email):
        return _err("email tidak valid", 400)
    if not name or len(name) > 120:
        return _err("nama wajib diisi (maks 120 karakter)", 400)
    if len(password) < 8:
        return _err("password minimal 8 karakter", 400)
    if len(password) > MAX_PASSWORD_LEN:
        return _err(f"password maksimal {MAX_PASSWORD_LEN} karakter", 400)
    if User.query.filter_by(email=email).first():
        # Pesan generik (review-3, L-13): jangan membocorkan bahwa
        # email ini sudah terdaftar. Status tetap 409.
        return _err("email tidak dapat digunakan", 409)
    user = User(email=email, name=name, role="user")
    user.password_hash = hash_password(password)
    db.session.add(user)
    db.session.commit()
    _audit(user.id, "auth.register", "user", user.id, email)
    db.session.commit()
    return jsonify(user.to_dict()), 201


def _login_allowed(ip, email):
    attempts = current_app.login_attempts.get((ip, email), [])
    window = current_app.config["LOGIN_WINDOW_SECONDS"]
    now = time.time()
    attempts = [t for t in attempts if now - t < window]
    current_app.login_attempts[(ip, email)] = attempts
    # Batas memori: kunci (ip, email) yang tidak pernah dipakai lagi
    # menumpuk selamanya. Bila dict membesar, buang entri kedaluwarsa.
    if len(current_app.login_attempts) > 10000:
        for key in list(current_app.login_attempts):
            kept = [t for t in current_app.login_attempts[key]
                    if now - t < window]
            if kept:
                current_app.login_attempts[key] = kept
            else:
                del current_app.login_attempts[key]
            if len(current_app.login_attempts) <= 10000:
                break
    if len(attempts) >= current_app.config["RATE_LIMIT_LOGIN"]:
        return False
    # Batas per-email lintas IP/worker (review-3, M-4): penyerang
    # ber-IP-banyak tetap kena batas karena hitungan ada di DB yang
    # dipakai bersama semua worker. Ambang lebih longgar (10) agar
    # satu penyerang tidak mudah mengunci akun korban (lockout DoS).
    cutoff = _now_naive() - timedelta(seconds=window)
    count = (LoginAttempt.query.filter(LoginAttempt.email == email,
                                       LoginAttempt.created_at >= cutoff)
             .count())
    return count < current_app.config["RATE_LIMIT_LOGIN_PER_EMAIL"]


def _login_record_fail(ip, email):
    key = (ip, email)
    current_app.login_attempts.setdefault(key, []).append(time.time())
    now = _now_naive()
    cutoff = now - timedelta(
        seconds=current_app.config["LOGIN_WINDOW_SECONDS"])
    LoginAttempt.query.filter(LoginAttempt.email == email,
                              LoginAttempt.created_at < cutoff).delete()
    db.session.add(LoginAttempt(email=email, ip=ip, created_at=now))
    db.session.commit()


@bp.post("/api/auth/login")
def login():
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    ip = request.remote_addr or "unknown"
    if not _login_allowed(ip, email):
        return _err("terlalu banyak percobaan, coba lagi 15 menit", 429)
    user = User.query.filter_by(email=email).first()
    # verify_login_password menjalankan verify dummy bila user None,
    # agar timing tidak membocorkan apakah email terdaftar (review-2).
    if not verify_login_password(user, password):
        _login_record_fail(ip, email)
        return _err("email atau password salah", 401)
    current_app.login_attempts.pop((ip, email), None)
    # Login berhasil membersihkan jejak gagal email itu (DB + memori).
    LoginAttempt.query.filter_by(email=email).delete()
    db.session.commit()
    return jsonify({"access_token": make_access_token(user),
                    "refresh_token": make_refresh_token(user),
                    "token_type": "Bearer",
                    "user": user.to_dict()})


@bp.post("/api/auth/refresh")
def refresh():
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    if _rate_limited("refresh", request.remote_addr or "unknown",
                     30, 900):
        return _err("terlalu banyak percobaan, coba lagi nanti", 429)
    token = data.get("refresh_token") or ""
    try:
        user, payload = current_user_from_token(token, "refresh")
    except Exception:
        return _err("refresh token tidak valid", 401)
    # Rotasi (review-3, M-5): refresh token hanya berlaku bila ada
    # barisnya di DB dan belum dicabut. Token lama (sebelum deploy
    # rotasi) tidak punya baris -> ditolak; pengguna login ulang.
    jti = payload.get("jti")
    record = (RefreshToken.query.filter_by(jti=jti).first()
              if jti else None)
    if record is None:
        return _err("refresh token tidak valid", 401)
    if record.revoked_at is not None:
        # Reuse: token yang sudah dicabut dipakai lagi — indikasi
        # token dicuri. Cabut semua refresh token user itu.
        revoke_all_refresh_tokens(user.id)
        return _err("refresh token tidak valid", 401)
    if not revoke_refresh_token(jti):
        # Balapan: request lain sudah merotasi token ini duluan.
        revoke_all_refresh_tokens(user.id)
        return _err("refresh token tidak valid", 401)
    return jsonify({"access_token": make_access_token(user),
                    "refresh_token": make_refresh_token(user),
                    "token_type": "Bearer"})


@bp.post("/api/auth/logout")
def logout():
    """Cabut satu refresh token (review-3, M-5). Idempotent: token
    yang sudah dicabut tetap menjawab 200."""
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    token = data.get("refresh_token") or ""
    try:
        _user, payload = current_user_from_token(token, "refresh")
    except Exception:
        return _err("refresh token tidak valid", 401)
    jti = payload.get("jti")
    record = (RefreshToken.query.filter_by(jti=jti).first()
              if jti else None)
    if record is None:
        return _err("refresh token tidak valid", 401)
    if record.revoked_at is None:
        record.revoked_at = _now_naive()
        db.session.commit()
    return jsonify({"message": "logout berhasil"})


@bp.get("/api/me")
@login_required
def me():
    return jsonify(g.user.to_dict())


# ------------------------------------------------------------- produk
@bp.get("/api/products")
def list_products():
    q = (request.args.get("q") or "").strip()
    category = (request.args.get("category") or "").strip()
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(50, max(1, int(request.args.get("per_page", 10))))
        min_price = request.args.get("min_price")
        max_price = request.args.get("max_price")
        min_price = int(min_price) if min_price not in (None, "") else None
        max_price = int(max_price) if max_price not in (None, "") else None
    except ValueError:
        return _err("page/per_page/min_price/max_price harus angka", 400)
    query = Product.query
    if q:
        query = query.filter(Product.name.ilike(f"%{_escape_like(q)}%",
                                                escape="\\"))
    if category:
        query = query.filter(Product.category == category)
    if min_price is not None:
        query = query.filter(Product.price >= min_price)
    if max_price is not None:
        query = query.filter(Product.price <= max_price)
    total = query.count()
    items = (query.order_by(Product.id)
             .offset((page - 1) * per_page).limit(per_page).all())
    return jsonify({"items": [p.to_dict() for p in items], "total": total,
                    "page": page, "per_page": per_page,
                    "pages": (total + per_page - 1) // per_page})


@bp.get("/api/products/<int:product_id>")
def get_product(product_id):
    prod = db.session.get(Product, product_id)
    if prod is None:
        return _err("produk tidak ditemukan", 404)
    return jsonify(prod.to_dict())


def _validate_product(data, partial=False):
    """Kembalikan (bersih, error). Harga/stok harus bilangan bulat."""
    # Batas kolom INTEGER SQLite (64-bit): nilai lebih besar lolos
    # validasi lalu meledak OverflowError -> 500 saat commit (review-2).
    MAX_INT64 = 2 ** 63 - 1
    out = {}
    if not partial or "sku" in data:
        sku = (data.get("sku") or "").strip()
        if not sku or len(sku) > 50:
            return None, "sku wajib diisi (maks 50 karakter)"
        out["sku"] = sku
    if not partial or "name" in data:
        name = (data.get("name") or "").strip()
        if not name or len(name) > 200:
            return None, "nama wajib diisi (maks 200 karakter)"
        out["name"] = name
    if not partial or "price" in data:
        price = data.get("price")
        if not isinstance(price, int) or isinstance(price, bool) or price <= 0:
            return None, "price harus bilangan bulat > 0 (rupiah)"
        if price > MAX_INT64:
            return None, "price terlalu besar"
        out["price"] = price
    if not partial or "stock" in data:
        stock = data.get("stock")
        if not isinstance(stock, int) or isinstance(stock, bool) or stock < 0:
            return None, "stock harus bilangan bulat >= 0"
        if stock > MAX_INT64:
            return None, "stock terlalu besar"
        out["stock"] = stock
    if "category" in data:
        out["category"] = (data.get("category") or "").strip()[:80]
    if "description" in data:
        out["description"] = (data.get("description") or "")[:2000]
    return out, None


@bp.post("/api/products")
@admin_required
def create_product():
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    clean, err = _validate_product(data)
    if err:
        return _err(err, 400)
    if Product.query.filter_by(sku=clean["sku"]).first():
        return _err("sku sudah dipakai", 409)
    prod = Product(**clean)
    db.session.add(prod)
    db.session.commit()
    _audit(g.user.id, "product.create", "product", prod.id, prod.sku)
    db.session.commit()
    return jsonify(prod.to_dict()), 201


@bp.put("/api/products/<int:product_id>")
@admin_required
def update_product(product_id):
    prod = db.session.get(Product, product_id)
    if prod is None:
        return _err("produk tidak ditemukan", 404)
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    clean, err = _validate_product(data, partial=True)
    if err:
        return _err(err, 400)
    if "sku" in clean and clean["sku"] != prod.sku and \
            Product.query.filter_by(sku=clean["sku"]).first():
        return _err("sku sudah dipakai", 409)
    for key, val in clean.items():
        setattr(prod, key, val)
    db.session.commit()
    _audit(g.user.id, "product.update", "product", prod.id, prod.sku)
    db.session.commit()
    return jsonify(prod.to_dict())


@bp.delete("/api/products/<int:product_id>")
@admin_required
def delete_product(product_id):
    prod = db.session.get(Product, product_id)
    if prod is None:
        return _err("produk tidak ditemukan", 404)
    # Hapus juga dari semua keranjang: sebelumnya produk yang dihapus
    # meninggalkan CartItem yatim dan GET /api/cart + checkout user
    # meledak 500 (review-2). Pesanan lama aman: OrderItem menyimpan
    # snapshot nama + harga, tidak butuh baris Product.
    CartItem.query.filter_by(product_id=prod.id).delete()
    db.session.delete(prod)
    _audit(g.user.id, "product.delete", "product", prod.id, prod.sku)
    db.session.commit()
    return jsonify({"message": "produk dihapus"})


# ------------------------------------------------------------ keranjang
def _cart_view(user_id):
    items = (CartItem.query.filter_by(user_id=user_id)
             .order_by(CartItem.id).all())
    out, total = [], 0
    for item in items:
        # Pertahanan lapis kedua: item yatim (produk sudah dihapus)
        # dilewati, bukan 500. delete_product juga menghapus item
        # keranjang terkait (review-2).
        if item.product is None:
            continue
        subtotal = item.product.price * item.qty
        total += subtotal
        out.append({"product_id": item.product_id,
                    "product_name": item.product.name,
                    "price": item.product.price, "qty": item.qty,
                    "subtotal": subtotal})
    return {"items": out, "total": total}


@bp.get("/api/cart")
@login_required
def get_cart():
    return jsonify(_cart_view(g.user.id))


@bp.post("/api/cart")
@login_required
def add_cart():
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    qty = data.get("qty")
    if not isinstance(qty, int) or isinstance(qty, bool) or qty < 1:
        return _err("qty harus bilangan bulat >= 1", 400)
    prod = db.session.get(Product, data.get("product_id"))
    if prod is None:
        return _err("produk tidak ditemukan", 404)
    item = CartItem.query.filter_by(user_id=g.user.id,
                                    product_id=prod.id).first()
    new_qty = qty + (item.qty if item else 0)
    if new_qty > prod.stock:
        return _err(f"stok {prod.name} hanya {prod.stock}", 400)
    if item is None:
        item = CartItem(user_id=g.user.id, product_id=prod.id, qty=qty)
        db.session.add(item)
    else:
        item.qty = new_qty
    db.session.commit()
    return jsonify(_cart_view(g.user.id)), 201


@bp.put("/api/cart/<int:product_id>")
@login_required
def update_cart(product_id):
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    qty = data.get("qty")
    if not isinstance(qty, int) or isinstance(qty, bool) or qty < 1:
        return _err("qty harus bilangan bulat >= 1", 400)
    item = CartItem.query.filter_by(user_id=g.user.id,
                                    product_id=product_id).first()
    if item is None:
        return _err("item tidak ada di keranjang", 404)
    if qty > item.product.stock:
        return _err(f"stok {item.product.name} hanya {item.product.stock}", 400)
    item.qty = qty
    db.session.commit()
    return jsonify(_cart_view(g.user.id))


@bp.delete("/api/cart/<int:product_id>")
@login_required
def delete_cart(product_id):
    item = CartItem.query.filter_by(user_id=g.user.id,
                                    product_id=product_id).first()
    if item is None:
        return _err("item tidak ada di keranjang", 404)
    db.session.delete(item)
    db.session.commit()
    return jsonify(_cart_view(g.user.id))


# -------------------------------------------------- checkout & pesanan
@bp.post("/api/checkout")
@login_required
def checkout():
    items = (CartItem.query.filter_by(user_id=g.user.id)
             .order_by(CartItem.id).all())
    if not items:
        return _err("keranjang kosong", 400)
    try:
        # Validasi dulu semua, baru ubah — satu transaksi.
        for item in items:
            if item.product is None:
                return _err("ada produk di keranjang yang sudah dihapus",
                            400)
            if item.qty > item.product.stock:
                return _err(f"stok {item.product.name} hanya "
                            f"{item.product.stock}", 400)
        order = Order(user_id=g.user.id, status="menunggu_bayar",
                      payment=PAYMENT_LABEL,
                      payment_note="Menunggu pembayaran via Tripay.",
                      expires_at=_now() + ORDER_EXPIRY)
        db.session.add(order)
        db.session.flush()
        total = 0
        for item in items:
            prod = item.product
            # Pengurangan stok ATOMIC (review-2): UPDATE ... WHERE
            # stock >= qty, bukan baca-lalu-kurangi di Python. Dua
            # checkout bersamaan untuk stok terakhir: yang kedua
            # mendapat rowcount 0 -> 400, bukan oversell (stok -1).
            # Cek awal di atas hanya jalan pintas; penjaga sebenarnya
            # adalah klausa WHERE ini.
            claimed = db.session.execute(
                update(Product)
                .where(Product.id == prod.id,
                       Product.stock >= item.qty)
                .values(stock=Product.stock - item.qty))
            if claimed.rowcount == 0:
                db.session.rollback()
                return _err(f"stok {prod.name} tidak mencukupi, "
                            "coba lagi", 400)
            total += prod.price * item.qty
            db.session.add(OrderItem(order_id=order.id,
                                     product_id=prod.id,
                                     product_name=prod.name,
                                     price=prod.price, qty=item.qty))
            db.session.delete(item)
        order.total = total
        _audit(g.user.id, "order.checkout", "order", order.id,
               f"total {total}, {len(items)} item, stok dikunci")
        db.session.commit()
    except Exception:
        db.session.rollback()
        return _err("checkout gagal, coba lagi", 500)
    return jsonify(order.to_dict()), 201


@bp.get("/api/orders")
@login_required
def my_orders():
    orders = (Order.query.filter_by(user_id=g.user.id)
              .order_by(Order.id.desc()).all())
    for order in orders:
        _expire_if_needed(order)
    try:
        page = max(1, int(request.args.get("page", 1) or 1))
        per_page = min(50, max(1, int(request.args.get("per_page", 10) or 10)))
    except (TypeError, ValueError):
        # Sebelumnya ?page=abc meledak 500 (review-2); samakan dengan
        # list_products yang mengembalikan 400.
        return _err("page/per_page harus angka", 400)
    sliced = orders[(page - 1) * per_page: page * per_page]
    return jsonify({"items": [o.to_dict() for o in sliced],
                    "total": len(orders), "page": page,
                    "per_page": per_page})


@bp.get("/api/orders/<int:order_id>")
@login_required
def get_order(order_id):
    order, err = _order_or_404(order_id)
    if err:
        return err
    if order.user_id != g.user.id and g.user.role != "admin":
        return _err("bukan pesanan Anda", 403)
    return jsonify(order.to_dict())


# ------------------------------------------------- Tripay (milestone 2)
# Ganti Midtrans 2026-12-01: email aktivasi Midtrans user tak kunjung
# masuk, user sudah punya akun Tripay. Pola sama: storefront meminta
# transaksi lewat POST /api/orders/<id>/pay, status akhir pesanan
# datang dari webhook POST /api/webhooks/tripay (verifikasi signature).
# Referensi resmi: https://tripay.co.id/developer
TRIPAY_ORDER_PREFIX = "TOKO"
TRIPAY_CALLBACK_URL = "https://tokoapi.meyzel.my.id/api/webhooks/tripay"
TRIPAY_RETURN_URL = "https://tokoapi.meyzel.my.id/toko/"
# Channel yang ditawarkan storefront (10, daftar akhir 2026-12-01).
# E-wallet bertipe REDIRECT (checkout_url); QRIS/VA/retail DIRECT.
# DUA channel DIHAPUS 2026-12-01 setelah terbukti gagal di live Sandbox:
# - OVO: Tripay menolak ("Undefined parameter customer phone") —
#   OVO mewajibkan nomor HP pelanggan, dan kami tidak menyimpan nomor
#   HP (jangan mengarang data user). Pengguna OVO tetap bisa bayar
#   lewat QRIS (scan dari aplikasi OVO). Bila nanti mau OVO kembali,
#   tambahkan pengumpulan nomor HP saat checkout.
# - GOPAY: Tripay menolak ("Payment method is not exists!") — kode
#   GOPAY memang TIDAK ADA di tabel channel docs resmi Tripay.
# min_expiry_minutes dari tabel channel docs Tripay: pesanan kita
# mengunci stok 30 menit, tapi BRIVA/MANDIRIVA/PERMATAVA/ALFAMART
# menolak expired_time di bawah 60 menit — untuk channel itu
# expired_time Tripay 60 menit (pesanan sendiri tetap kedaluwarsa
# 30 menit; bila pelanggan bayar menit ke-31..60, webhook PAID tiba
# setelah pesanan final -> diabaikan, rekonsiliasi manual).
# QRIS yang dipakai = "QRIS2" (QRIS standar di dashboard Tripay).
# Alasan 2026-12-01: kode "QRIS" = "QRIS by ShopeePay" (tombolnya mati
# di dashboard user), dan "QRISC" (Customizable) butuh pengajuan +
# volume transaksi Rp10jt — sedangkan "QRIS2" sudah aktif, tanpa syarat,
# biaya sama (Rp750 + 0,7%).
TRIPAY_METHODS = {
    "QRIS2": {"name": "QRIS", "kind": "qris", "min_amount": 1000,
              "min_expiry_minutes": 10},
    "BCAVA": {"name": "BCA Virtual Account", "kind": "va",
              "min_amount": 10000, "min_expiry_minutes": 15},
    "BRIVA": {"name": "BRI Virtual Account", "kind": "va",
              "min_amount": 10000, "min_expiry_minutes": 60},
    "BNIVA": {"name": "BNI Virtual Account", "kind": "va",
              "min_amount": 10000, "min_expiry_minutes": 15},
    "MANDIRIVA": {"name": "Mandiri Virtual Account", "kind": "va",
                  "min_amount": 10000, "min_expiry_minutes": 60},
    "PERMATAVA": {"name": "Permata Virtual Account", "kind": "va",
                  "min_amount": 10000, "min_expiry_minutes": 60},
    "DANA": {"name": "DANA", "kind": "redirect",
             "min_amount": 1000, "min_expiry_minutes": 15},
    "SHOPEEPAY": {"name": "ShopeePay", "kind": "redirect",
                  "min_amount": 1000, "min_expiry_minutes": 15},
    "ALFAMART": {"name": "Alfamart", "kind": "retail",
                 "min_amount": 10000, "min_expiry_minutes": 60},
    "INDOMARET": {"name": "Indomaret", "kind": "retail",
                  "min_amount": 10000, "min_expiry_minutes": 15},
}
TRIPAY_STATUSES = ("UNPAID", "PAID", "EXPIRED", "FAILED", "REFUND")


def _tripay_merchant_ref(order_id):
    """Referensi unik per percobaan bayar: TOKO-<id>-<unix>. Segmen
    tengah memetakan notifikasi webhook kembali ke pesanan kita."""
    return f"{TRIPAY_ORDER_PREFIX}-{order_id}-{int(time.time())}"


def _parse_tripay_merchant_ref(value):
    """Kembalikan id pesanan dari 'TOKO-<id>-<ts>', atau None bila
    formatnya tidak cocok."""
    if not isinstance(value, str):
        return None
    parts = value.split("-")
    if len(parts) != 3 or parts[0] != TRIPAY_ORDER_PREFIX:
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def _tripay_signature(merchant_code, merchant_ref, amount, private_key):
    """Signature create transaction (docs Tripay):
    HMAC-SHA256(merchant_code + merchant_ref + amount, private_key)."""
    raw = f"{merchant_code}{merchant_ref}{amount}"
    return hmac.new(private_key.encode("utf-8"), raw.encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _tripay_callback_signature(raw_body, private_key):
    """Signature webhook (docs Tripay): HMAC-SHA256(raw JSON body,
    private_key) — body MENTAH apa adanya, bukan json.dumps ulang
    (spasi/format bisa berbeda dan signature jadi tidak cocok)."""
    return hmac.new(private_key.encode("utf-8"), raw_body,
                    hashlib.sha256).hexdigest()


def _tripay_keys():
    """Kembalikan (merchant_code, api_key, private_key, host) atau
    None bila ada yang belum di-set (fail-secure per-endpoint)."""
    code = current_app.config.get("TRIPAY_MERCHANT_CODE")
    key = current_app.config.get("TRIPAY_API_KEY")
    private = current_app.config.get("TRIPAY_PRIVATE_KEY")
    if not code or not key or not private:
        return None
    return code, key, private, current_app.config["TRIPAY_API_HOST"]


def _log_tripay_error(http_error):
    """Catat status + pesan Tripay ke log (tanpa API key) agar kegagalan
    pembayaran bisa didiagnosis dari journal. Logging tidak boleh
    menggagalkan request, jadi semua dibungkus try/except."""
    try:
        body = http_error.read().decode("utf-8", "replace")
        msg = json.loads(body).get("message") if body else None
    except Exception:
        msg = None
    try:
        current_app.logger.warning("tripay HTTP %s: %s",
                                   http_error.code, msg or "?")
    except Exception:
        pass


def _tripay_request(api_key, host, path, payload=None):
    """Satu panggilan HTTP ke Tripay via stdlib urllib (tanpa dependensi
    baru). Kembalikan dict `data` dari respons. Mengangkat ValueError
    bila Tripay menolak (HTTP error / success=false) atau tidak bisa
    dihubungi. API key TIDAK PERNAH masuk pesan error / log."""
    url = host.rstrip("/") + path
    if payload is None:
        req = urllib.request.Request(
            url, method="GET",
            headers={"Authorization": "Bearer " + api_key})
    else:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json",
                     "Authorization": "Bearer " + api_key})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        _log_tripay_error(e)
        raise ValueError("tripay menolak permintaan") from e
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ValueError("tidak bisa menghubungi Tripay") from e
    if not isinstance(data, dict) or not data.get("success"):
        try:
            current_app.logger.warning("tripay menolak: %s",
                                       data.get("message") if isinstance(data, dict) else "?")
        except Exception:
            pass
        raise ValueError("tripay menolak permintaan")
    return data.get("data") or {}


def _apply_tripay_status(order, tx_status, reference=None):
    """Terapkan status Tripay ke pesanan. Atomic via klaim status:
    dua notifikasi bersamaan tidak mengembalikan stok 2x. Pemanggil
    sudah memastikan status masih menunggu_bayar; bila klaim gagal
    (balapan), muat ulang dan kembalikan apa adanya."""
    if tx_status == "PAID":
        if not _claim_order_status(order, "dibayar"):
            db.session.refresh(order)
            return order
        order.status = "dibayar"
        order.payment = "TRIPAY"
        if reference:
            order.payment_ref = reference
        order.payment_note = "Dibayar via Tripay."
        _audit(None, "order.paid_tripay", "order", order.id, tx_status)
    elif tx_status == "UNPAID":
        # Belum ada transisi — tetap menunggu_bayar, tanpa jejak audit
        # (status ini tidak dikirim webhook; hanya dari cek status).
        return order
    elif tx_status == "EXPIRED":
        if not _claim_order_status(order, "kedaluwarsa"):
            db.session.refresh(order)
            return order
        _restore_stock(order)
        order.status = "kedaluwarsa"
        if reference:
            order.payment_ref = reference
        order.payment_note = "Pembayaran kedaluwarsa (Tripay)."
        _audit(None, "order.expired_tripay", "order", order.id, tx_status)
    else:  # FAILED, REFUND
        if not _claim_order_status(order, "gagal"):
            db.session.refresh(order)
            return order
        _restore_stock(order)
        order.status = "gagal"
        if reference:
            order.payment_ref = reference
        order.payment_note = "Pembayaran gagal via Tripay."
        _audit(None, "order.payment_failed_tripay", "order", order.id,
               tx_status)
    db.session.commit()
    return order


@bp.post("/api/orders/<int:order_id>/pay")
@login_required
def pay_tripay(order_id):
    # Rate limit seperti endpoint sensitif lain (refresh/webhook).
    if _rate_limited("pay", request.remote_addr or "unknown", 30, 900):
        return _err("terlalu banyak percobaan, coba lagi nanti", 429)
    keys = _tripay_keys()
    if keys is None:
        # Fail-secure: pembayaran mati bila key belum di-set.
        return _err("pembayaran Tripay belum dikonfigurasi", 503)
    merchant_code, api_key, private_key, host = keys
    order, err = _order_or_404(order_id)
    if err:
        return err
    if order.user_id != g.user.id and g.user.role != "admin":
        return _err("bukan pesanan Anda", 403)
    if order.status == "kedaluwarsa":
        return jsonify(order.to_dict()), 410
    if order.status != "menunggu_bayar":
        return _err(f"pesanan sudah {order.status}", 409)
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    method = (data.get("method") or "").strip().upper()
    spec = TRIPAY_METHODS.get(method)
    if spec is None:
        return _err("metode pembayaran tidak dikenal", 400)
    if order.total < spec["min_amount"]:
        minimum = f"{spec['min_amount']:,}".replace(",", ".")
        return _err(f"total pesanan di bawah minimum {spec['name']} "
                    f"(Rp{minimum})", 400)
    # Batas waktu bayar Tripay: kunci stok kita 30 menit, tapi channel
    # tertentu menolak expired_time di bawah batas minimumnya.
    expiry_minutes = max(30, spec["min_expiry_minutes"])
    expired_time = int(time.time()) + expiry_minutes * 60
    merchant_ref = _tripay_merchant_ref(order.id)
    customer_name = ((g.user.name or "").strip()
                     or g.user.email.split("@")[0])
    items = []
    for it in order.items:
        prod = db.session.get(Product, it.product_id)
        items.append({
            "sku": prod.sku if prod is not None else str(it.product_id),
            "name": it.product_name, "price": it.price,
            "quantity": it.qty})
    payload = {
        "method": method,
        "merchant_ref": merchant_ref,
        "amount": order.total,
        "customer_name": customer_name,
        "customer_email": g.user.email,
        # customer_phone sengaja TIDAK dikirim: docs Tripay hanya
        # mewajibkannya untuk channel tertentu (OVO), dan user tidak
        # menyimpan nomor HP — jangan mengarang data user. OVO kini
        # ditawarkan atas instruksi 2026-12-01; bila Tripay menolak
        # transaksi OVO karena phone kosong, lihat catatan di
        # TRIPAY_METHODS (hapus OVO atau kumpulkan nomor HP).
        "order_items": items,
        "callback_url": TRIPAY_CALLBACK_URL,
        "return_url": TRIPAY_RETURN_URL,
        "expired_time": expired_time,
        "signature": _tripay_signature(merchant_code, merchant_ref,
                                       order.total, private_key),
    }
    try:
        tx = _tripay_request(api_key, host, "/transaction/create", payload)
    except ValueError:
        return _err("tidak bisa membuat pembayaran, coba lagi", 502)
    reference = tx.get("reference") if isinstance(tx, dict) else None
    if not reference:
        return _err("tidak bisa membuat pembayaran, coba lagi", 502)
    order.payment = "TRIPAY"
    order.payment_method = method
    order.payment_ref = reference
    order.payment_note = f"Menunggu pembayaran via Tripay ({spec['name']})."
    _audit(g.user.id, "order.pay_tripay", "order", order.id,
           f"{method} {reference}")
    db.session.commit()
    return jsonify({
        "reference": reference,
        "method": method,
        "payment_name": tx.get("payment_name") or spec["name"],
        "pay_code": tx.get("pay_code"),
        "pay_url": tx.get("pay_url"),
        "checkout_url": tx.get("checkout_url"),
        "qr_url": tx.get("qr_url"),
        "amount": tx.get("amount", order.total),
        "expired_at": tx.get("expired_time", expired_time),
        "instructions": tx.get("instructions") or [],
    })


@bp.get("/api/orders/<int:order_id>/payment-status")
@login_required
def payment_status(order_id):
    """Cek status transaksi Tripay untuk pesanan (dipakai tombol
    'Cek status' + polling storefront). Bila webhook terlewat,
    endpoint ini menyinkronkan status pesanan dari Tripay."""
    if _rate_limited("payment-status", request.remote_addr or "unknown",
                     60, 60):
        return _err("terlalu banyak percobaan, coba lagi nanti", 429)
    keys = _tripay_keys()
    if keys is None:
        return _err("pembayaran Tripay belum dikonfigurasi", 503)
    _, api_key, _, host = keys
    order, err = _order_or_404(order_id)
    if err:
        return err
    if order.user_id != g.user.id and g.user.role != "admin":
        return _err("bukan pesanan Anda", 403)
    if order.status != "menunggu_bayar":
        return jsonify({"order": order.to_dict(), "tripay_status": None,
                        "reference": order.payment_ref or None})
    if not order.payment_ref:
        return _err("pesanan ini belum punya transaksi Tripay", 400)
    try:
        tx = _tripay_request(
            api_key, host,
            "/transaction/detail?reference=" + order.payment_ref)
    except ValueError:
        return _err("tidak bisa memeriksa status pembayaran, coba lagi",
                    502)
    tx_status = tx.get("status") if isinstance(tx, dict) else None
    if tx_status not in TRIPAY_STATUSES:
        return _err("status Tripay tidak dikenal", 502)
    order = _apply_tripay_status(order, tx_status,
                                 reference=tx.get("reference"))
    return jsonify({"order": order.to_dict(), "tripay_status": tx_status,
                    "reference": order.payment_ref or None})


@bp.post("/api/webhooks/tripay")
def webhook_tripay():
    # Rate limit dulu: tebakan signature dibatasi sebelum diperiksa.
    if _rate_limited("webhook-tripay", request.remote_addr or "unknown",
                     30, 900):
        return _err("terlalu banyak percobaan, coba lagi nanti", 429)
    keys = _tripay_keys()
    if keys is None:
        # Fail-secure: webhook mati bila key belum di-set.
        return _err("webhook Tripay belum dikonfigurasi", 503)
    _, _, private_key, _ = keys
    # Signature dihitung dari body MENTAH (docs Tripay) — JANGAN pakai
    # json.dumps ulang (spasi/format bisa berbeda dan signature gagal).
    raw = request.get_data()
    signature = request.headers.get("X-Callback-Signature") or ""
    if not signature or not hmac.compare_digest(
            signature, _tripay_callback_signature(raw, private_key)):
        return _err("signature salah", 403)
    event = request.headers.get("X-Callback-Event") or ""
    if event != "payment_status":
        return _err("event callback tidak dikenal", 400)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return _err("body harus JSON", 400)
    if not isinstance(data, dict):
        return _err("body harus JSON", 400)
    reference = data.get("reference")
    merchant_ref = data.get("merchant_ref")
    total_amount = data.get("total_amount")
    fee_customer = data.get("fee_customer") or 0
    tx_status = data.get("status")
    if not isinstance(reference, str) or not reference:
        return _err("field webhook tidak lengkap", 400)
    if not isinstance(merchant_ref, str) or not merchant_ref:
        return _err("field webhook tidak lengkap", 400)
    if tx_status not in TRIPAY_STATUSES:
        return _err("status tidak dikenal", 400)
    try:
        amount = Decimal(str(total_amount))
        fee = Decimal(str(fee_customer))
    except (InvalidOperation, ValueError):
        return _err("total_amount tidak valid", 400)
    order_id = _parse_tripay_merchant_ref(merchant_ref)
    if order_id is None:
        return _err("merchant_ref tidak dikenal", 400)
    order, err = _order_or_404(order_id)
    if err:
        return err
    # total_amount = total pesanan + fee yang dibebankan ke pelanggan
    # (fee_customer 0 bila biaya ditanggung merchant — default kami).
    # CATATAN: reference callback TIDAK harus sama dengan payment_ref
    # yang tersimpan — pelanggan bisa membayar transaksi dari percobaan
    # bayar sebelumnya (retry membuat reference baru); yang mengikat
    # adalah merchant_ref + jumlah + signature yang valid.
    if amount != Decimal(order.total) + fee:
        return _err("total_amount tidak cocok dengan total pesanan", 400)
    # Idempotent: pesanan yang sudah final diabaikan — notifikasi
    # duplikat dari Tripay tetap dibalas sukses agar tidak di-retry
    # (Tripay mengulang callback tiap 2 menit, maks 3x, bila respons
    # kita bukan {"success": true}).
    if order.status != "menunggu_bayar":
        return jsonify({"success": True, "order": order.to_dict()})
    order = _apply_tripay_status(order, tx_status, reference=reference)
    return jsonify({"success": True, "order": order.to_dict()})

# ------------------------------------------------------------- admin
@bp.get("/api/admin/orders")
@admin_required
def admin_orders():
    status = (request.args.get("status") or "").strip()
    try:
        page = max(1, int(request.args.get("page", 1) or 1))
        per_page = min(50, max(1, int(request.args.get("per_page", 10) or 10)))
    except (TypeError, ValueError):
        return _err("page/per_page harus angka", 400)
    query = Order.query.order_by(Order.id.desc())
    if status:
        query = query.filter(Order.status == status)
    total = query.count()
    orders = query.offset((page - 1) * per_page).limit(per_page).all()
    for order in orders:
        _expire_if_needed(order)
    return jsonify({"items": [o.to_dict() for o in orders],
                    "total": total, "page": page, "per_page": per_page,
                    "pages": (total + per_page - 1) // per_page})


@bp.put("/api/admin/orders/<int:order_id>")
@admin_required
def admin_update_order(order_id):
    order, err = _order_or_404(order_id)
    if err:
        return err
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    new_status = data.get("status")
    allowed = TRANSITIONS.get(order.status, set())
    if new_status not in allowed:
        return _err(f"tidak bisa {order.status} -> {new_status}", 400)
    old_status = order.status
    # Klaim transisi secara atomik dulu: tanpa ini, pembatalan admin
    # yang bersamaan dengan kedaluwarsa malas mengembalikan stok 2x
    # (review-2). Klaim gagal -> pesanan sudah berubah, muat ulang.
    if not _claim_order_status(order, new_status, expect=old_status):
        return _err("pesanan sudah berubah, muat ulang", 409)
    if new_status == "dibatalkan":
        _restore_stock(order)
    order.status = new_status
    _audit(g.user.id, "order.status", "order", order.id,
           f"{old_status} -> {new_status}")
    db.session.commit()
    return jsonify(order.to_dict())


@bp.get("/api/admin/audit-logs")
@admin_required
def audit_logs():
    logs = (AuditLog.query.order_by(AuditLog.id.desc()).limit(100).all())
    return jsonify({"items": [l.to_dict() for l in logs],
                    "total": len(logs)})


# Status pesanan yang dihitung sebagai pendapatan (sudah dibayar).
PAID_STATUSES = ("dibayar", "dikirim", "selesai")


@bp.get("/api/admin/reports/sales")
@admin_required
def admin_sales_report():
    """Ringkasan penjualan untuk dashboard penjual (milestone 3).

    Agregasi di server supaya selalu benar tanpa paging semua pesanan:
    pendapatan hanya dari pesanan berstatus dibayar/dikirim/selesai.
    """
    paid = Order.status.in_(PAID_STATUSES)
    revenue_total = (db.session.query(func.coalesce(func.sum(Order.total), 0))
                     .filter(paid).scalar())
    by_status = dict(db.session.query(Order.status, func.count(Order.id))
                     .group_by(Order.status).all())
    top = (db.session.query(
        OrderItem.product_name,
        func.sum(OrderItem.qty).label("qty"),
        func.sum(OrderItem.price * OrderItem.qty).label("revenue"))
        .join(Order, OrderItem.order_id == Order.id)
        .filter(paid)
        .group_by(OrderItem.product_name)
        .order_by(func.sum(OrderItem.qty).desc())
        .limit(5).all())
    per_day = (db.session.query(
        func.date(Order.created_at).label("day"),
        func.sum(Order.total).label("revenue"),
        func.count(Order.id).label("orders"))
        .filter(paid)
        .group_by("day")
        .order_by(func.date(Order.created_at).desc())
        .limit(14).all())
    return jsonify({
        "revenue_total": int(revenue_total),
        "paid_orders": sum(by_status.get(s, 0) for s in PAID_STATUSES),
        "orders_by_status": by_status,
        "top_products": [{"product_name": t[0], "qty": int(t[1]),
                          "revenue": int(t[2])} for t in top],
        "revenue_by_day": [{"day": d[0], "revenue": int(d[1]),
                            "orders": int(d[2])} for d in per_day],
    })
