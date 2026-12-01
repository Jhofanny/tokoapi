"""TokoAPI — semua endpoint.

Pembayaran via Midtrans Snap (milestone 2): storefront meminta token
lewat POST /api/orders/<id>/pay, status akhir pesanan datang dari
webhook POST /api/webhooks/midtrans (verifikasi signature_key).
Endpoint pay-simulation / webhook simulasi DIHAPUS di milestone 2 —
pintasan "tandai dibayar gratis" tidak boleh ada di toko sungguhan.
"""
import base64
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import update

from .auth import (EMAIL_RE, MAX_PASSWORD_LEN, admin_required,
                   current_user_from_token, hash_password, login_required,
                   make_access_token, make_refresh_token,
                   revoke_all_refresh_tokens, revoke_refresh_token,
                   verify_login_password)
from .models import (AuditLog, CartItem, LoginAttempt, Order, OrderItem,
                     Product, RefreshToken, User, db)

bp = Blueprint("api", __name__)

PAYMENT_LABEL = "MIDTRANS"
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
                      payment_note="Menunggu pembayaran via Midtrans.",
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


# ------------------------------------------------- Midtrans (milestone 2)
MIDTRANS_ORDER_PREFIX = "TOKO"


def _midtrans_order_id(order_id):
    """ID unik per percobaan bayar: TOKO-<id>-<unix>. Segmen tengah
    memetakan notifikasi webhook kembali ke pesanan kita."""
    return f"{MIDTRANS_ORDER_PREFIX}-{order_id}-{int(time.time())}"


def _parse_midtrans_order_id(value):
    """Kembalikan id pesanan dari 'TOKO-<id>-<ts>', atau None bila
    formatnya tidak cocok."""
    if not isinstance(value, str):
        return None
    parts = value.split("-")
    if len(parts) != 3 or parts[0] != MIDTRANS_ORDER_PREFIX:
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def _midtrans_snap_token(server_key, host, payload):
    """POST ke Snap /snap/v1/transactions. Kembalikan
    (token, redirect_url). Mengangkat ValueError bila Midtrans menolak
    atau responsnya tak valid. Server key TIDAK PERNAH masuk pesan
    error / log — pemanggil hanya menjawab 502 generik."""
    body = json.dumps(payload).encode("utf-8")
    auth = base64.b64encode((server_key + ":").encode("ascii")).decode("ascii")
    req = urllib.request.Request(
        host + "/snap/v1/transactions", data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "Accept": "application/json",
                 "Authorization": "Basic " + auth})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise ValueError("midtrans menolak permintaan") from e
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ValueError("tidak bisa menghubungi Midtrans") from e
    token = data.get("token") if isinstance(data, dict) else None
    redirect = data.get("redirect_url") if isinstance(data, dict) else None
    if not token or not redirect:
        raise ValueError("respons Midtrans tidak lengkap")
    return token, redirect


def _midtrans_signature(order_id, status_code, gross_amount, server_key):
    """signature_key Midtrans: SHA512(order_id + status_code +
    gross_amount + server_key), gross_amount persis string yang
    dikirim Midtrans (mis. "90000.00")."""
    raw = f"{order_id}{status_code}{gross_amount}{server_key}"
    return hashlib.sha512(raw.encode("utf-8")).hexdigest()


def _apply_midtrans_status(order, tx_status):
    """Terapkan transaction_status Midtrans ke pesanan. Atomic via
    klaim status (pola _apply_payment_result yang lama): dua notifikasi
    bersamaan tidak mengembalikan stok 2x. Pemanggil sudah memastikan
    status masih menunggu_bayar; bila klaim gagal (balapan), muat ulang
    dan kembalikan apa adanya. Kembalikan order setelah commit."""
    if tx_status in ("settlement", "capture"):
        if not _claim_order_status(order, "dibayar"):
            db.session.refresh(order)
            return order
        order.status = "dibayar"
        order.payment = "MIDTRANS"
        order.payment_note = "Dibayar via Midtrans."
        _audit(None, "order.paid_midtrans", "order", order.id, tx_status)
    elif tx_status == "pending":
        # Belum ada transisi — tetap menunggu_bayar, tanpa jejak audit
        # (notifikasi pending bisa datang berkali-kali).
        return order
    elif tx_status == "expire":
        if not _claim_order_status(order, "kedaluwarsa"):
            db.session.refresh(order)
            return order
        _restore_stock(order)
        order.status = "kedaluwarsa"
        order.payment_note = "Pembayaran kedaluwarsa (Midtrans)."
        _audit(None, "order.expired_midtrans", "order", order.id, tx_status)
    else:  # cancel, deny, failure
        if not _claim_order_status(order, "gagal"):
            db.session.refresh(order)
            return order
        _restore_stock(order)
        order.status = "gagal"
        order.payment_note = "Pembayaran gagal via Midtrans."
        _audit(None, "order.payment_failed_midtrans", "order", order.id,
               tx_status)
    db.session.commit()
    return order


@bp.post("/api/orders/<int:order_id>/pay")
@login_required
def pay_midtrans(order_id):
    # Rate limit seperti endpoint sensitif lain (refresh/webhook).
    if _rate_limited("pay", request.remote_addr or "unknown", 30, 900):
        return _err("terlalu banyak percobaan, coba lagi nanti", 429)
    server_key = current_app.config.get("MIDTRANS_SERVER_KEY")
    if not server_key:
        # Fail-secure: pembayaran mati bila key belum di-set.
        return _err("pembayaran Midtrans belum dikonfigurasi", 503)
    order, err = _order_or_404(order_id)
    if err:
        return err
    if order.user_id != g.user.id and g.user.role != "admin":
        return _err("bukan pesanan Anda", 403)
    if order.status == "kedaluwarsa":
        return jsonify(order.to_dict()), 410
    if order.status != "menunggu_bayar":
        return _err(f"pesanan sudah {order.status}", 409)
    payload = {
        "transaction_details": {
            "order_id": _midtrans_order_id(order.id),
            "gross_amount": order.total,
        },
        # Jumlah item_details harus sama dengan gross_amount — total
        # kita memang jumlah persis price*qty tiap item.
        "item_details": [
            {"id": str(it.product_id), "price": it.price,
             "quantity": it.qty, "name": it.product_name}
            for it in order.items],
        "customer_details": {
            "first_name": g.user.name, "email": g.user.email},
    }
    try:
        token, redirect_url = _midtrans_snap_token(
            server_key, current_app.config["MIDTRANS_SNAP_HOST"], payload)
    except ValueError:
        return _err("tidak bisa membuat pembayaran, coba lagi", 502)
    order.payment = "MIDTRANS"
    order.payment_note = "Menunggu pembayaran via Midtrans."
    _audit(g.user.id, "order.pay_midtrans", "order", order.id,
           "token Snap dibuat")
    db.session.commit()
    return jsonify({"snap_token": token, "redirect_url": redirect_url})


@bp.post("/api/webhooks/midtrans")
def webhook_midtrans():
    # Rate limit dulu: tebakan signature dibatasi sebelum diperiksa.
    if _rate_limited("webhook-midtrans", request.remote_addr or "unknown",
                     30, 900):
        return _err("terlalu banyak percobaan, coba lagi nanti", 429)
    server_key = current_app.config.get("MIDTRANS_SERVER_KEY")
    if not server_key:
        # Fail-secure: webhook mati bila key belum di-set.
        return _err("webhook Midtrans belum dikonfigurasi", 503)
    data = _json()
    if data is None:
        return _err("body harus JSON", 400)
    order_id = data.get("order_id")
    status_code = data.get("status_code")
    gross_amount = data.get("gross_amount")
    signature = data.get("signature_key")
    tx_status = data.get("transaction_status")
    # Midtrans selalu mengirim keempat field ini sebagai string.
    if not all(isinstance(v, str) and v for v in
               (order_id, status_code, gross_amount, signature)):
        return _err("field webhook tidak lengkap", 400)
    if tx_status not in ("settlement", "capture", "pending", "expire",
                         "cancel", "deny", "failure"):
        return _err("transaction_status tidak dikenal", 400)
    # Verifikasi signature DULU (hanya butuh payload + server key),
    # sebelum memuat pesanan apa pun.
    expect = _midtrans_signature(order_id, status_code, gross_amount,
                                 server_key)
    if not hmac.compare_digest(signature, expect):
        return _err("signature_key salah", 403)
    our_order_id = _parse_midtrans_order_id(order_id)
    if our_order_id is None:
        return _err("order_id tidak dikenal", 400)
    order, err = _order_or_404(our_order_id)
    if err:
        return err
    # Jumlah harus cocok persis dengan total pesanan (Decimal: string
    # "90000.00" dari Midtrans sama dengan 90000).
    try:
        amount = Decimal(gross_amount)
    except InvalidOperation:
        return _err("gross_amount tidak valid", 400)
    if amount != Decimal(order.total):
        return _err("gross_amount tidak cocok dengan total pesanan", 400)
    # Idempotent: pesanan yang sudah final diabaikan — notifikasi
    # duplikat dari Midtrans tetap dibalas 200 agar tidak di-retry.
    if order.status != "menunggu_bayar":
        return jsonify(order.to_dict())
    return jsonify(_apply_midtrans_status(order, tx_status).to_dict())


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
