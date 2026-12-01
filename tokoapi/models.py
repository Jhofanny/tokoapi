"""TokoAPI — model data (Flask-SQLAlchemy).

Satu sumber kebenaran stok: `Product.stock` dikurangi saat checkout
(stok dikunci) dan dikembalikan hanya bila bayar gagal/kedaluwarsa/
dibatalkan. Tidak ada kolom `reserved` terpisah.
"""
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def _now():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")  # user/admin
    created_at = db.Column(db.DateTime, nullable=False, default=_now)

    def to_dict(self):
        return {"id": self.id, "email": self.email, "name": self.name,
                "role": self.role,
                "created_at": self.created_at.isoformat() if self.created_at else None}


class Product(db.Model):
    __tablename__ = "products"
    id = db.Column(db.Integer, primary_key=True)
    sku = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True, default="")
    price = db.Column(db.Integer, nullable=False)  # rupiah, bilangan bulat
    stock = db.Column(db.Integer, nullable=False, default=0)
    category = db.Column(db.String(80), nullable=True, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=_now)

    def to_dict(self):
        return {"id": self.id, "sku": self.sku, "name": self.name,
                "description": self.description or "",
                "price": self.price, "stock": self.stock,
                "category": self.category or "",
                "created_at": self.created_at.isoformat() if self.created_at else None}


class CartItem(db.Model):
    __tablename__ = "cart_items"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=False)
    qty = db.Column(db.Integer, nullable=False, default=1)
    __table_args__ = (db.UniqueConstraint("user_id", "product_id"),)
    product = db.relationship("Product")


class Order(db.Model):
    __tablename__ = "orders"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="menunggu_bayar")
    # menunggu_bayar | dibayar | gagal | kedaluwarsa | dibatalkan | dikirim | selesai
    total = db.Column(db.Integer, nullable=False, default=0)
    payment = db.Column(db.String(20), nullable=False, default="TRIPAY")
    payment_note = db.Column(db.String(255), nullable=True, default="")
    # Referensi + channel Tripay dari percobaan bayar terakhir
    # (reference mis. "T0001000000000000006", method mis. "QRIS").
    payment_ref = db.Column(db.String(60), nullable=True, default="")
    payment_method = db.Column(db.String(20), nullable=True, default="")
    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    items = db.relationship("OrderItem", backref="order",
                            cascade="all, delete-orphan", lazy="selectin")

    def to_dict(self):
        return {"id": self.id, "user_id": self.user_id,
                "status": self.status, "total": self.total,
                "payment": self.payment,
                "payment_note": self.payment_note or "",
                "payment_ref": self.payment_ref or "",
                "payment_method": self.payment_method or "",
                "expires_at": self.expires_at.isoformat() if self.expires_at else None,
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "items": [i.to_dict() for i in self.items]}


class OrderItem(db.Model):
    __tablename__ = "order_items"
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("orders.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=False)
    product_name = db.Column(db.String(200), nullable=False)
    price = db.Column(db.Integer, nullable=False)  # harga saat checkout
    qty = db.Column(db.Integer, nullable=False)
    product = db.relationship("Product")

    def to_dict(self):
        return {"product_id": self.product_id,
                "product_name": self.product_name,
                "price": self.price, "qty": self.qty,
                "subtotal": self.price * self.qty}


class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)  # None = sistem/webhook
    action = db.Column(db.String(80), nullable=False)
    entity_type = db.Column(db.String(40), nullable=True)
    entity_id = db.Column(db.Integer, nullable=True)
    detail = db.Column(db.String(500), nullable=True, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=_now)

    def to_dict(self):
        return {"id": self.id, "user_id": self.user_id,
                "action": self.action, "entity_type": self.entity_type,
                "entity_id": self.entity_id, "detail": self.detail or "",
                "created_at": self.created_at.isoformat() if self.created_at else None}


class RefreshToken(db.Model):
    """Satu baris per refresh token yang diterbitkan (review-3).

    Rotasi: tiap refresh mencabut token lama (revoked_at) dan
    menerbitkan yang baru. Tanpa baris di sini, refresh ditolak —
    jadi token curian bisa dicabut (logout / reuse detection).
    """
    __tablename__ = "refresh_tokens"
    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(36), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"),
                        nullable=False, index=True)
    revoked_at = db.Column(db.DateTime, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)


class LoginAttempt(db.Model):
    """Jejak login gagal (review-3): batas per-email lintas IP/worker.

    Batas per (IP, email) yang lama tetap in-memory; tabel ini yang
    menghitung gagal per email saja, jadi penyerang ber-IP-banyak
    tetap kena batas. Baris kedaluwarsa dihapus saat dicatat/disapu.
    """
    __tablename__ = "login_attempts"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), nullable=False, index=True)
    ip = db.Column(db.String(45), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
