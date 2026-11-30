"""TokoAPI — auth JWT (PyJWT langsung, tanpa Flask-JWT-Extended).

Alasan (ponytail): kebutuhan kecil — dua jenis token + satu decorator —
satu dependensi tambahan tidak sebanding. Refresh token dirotasi dan
dicatat di DB (review-3): tiap refresh mencabut token lama, token yang
sudah dicabut dipakai lagi berarti dicuri -> semua token user dicabut.
"""
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import current_app, g, jsonify, request
from sqlalchemy import update
from werkzeug.security import check_password_hash, generate_password_hash

from .models import RefreshToken, User, db

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ACCESS_MINUTES = 15
REFRESH_DAYS = 7
# Panjang password maksimum: tanpa batas, password raksasa di-register
# membebani hashing (scrypt) dan login tidak di-rate-limit di register.
MAX_PASSWORD_LEN = 128

# Hash sekali-pakai untuk login user yang tidak ada: verify palsu ini
# membuat waktu respons login gagal nyaris sama, sehingga keberadaan
# email tidak bisa ditebak dari timing (review-2: 130 ms vs 1 ms).
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32))


def hash_password(password):
    return generate_password_hash(password)


def verify_password(password_hash, password):
    return check_password_hash(password_hash, password)


def verify_login_password(user, password):
    """Verifikasi password login dengan waktu yang nyaris sama untuk
    email terdaftar maupun tidak: bila user None, jalankan verify
    terhadap hash dummy agar timing tidak membocorkan keberadaan
    email (review-2). Kembalikan False bila user None / salah."""
    if user is None:
        check_password_hash(_DUMMY_HASH, password)
        return False
    return check_password_hash(user.password_hash, password)


def _encode(user, token_type, expires, jti=None):
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user.id), "role": user.role, "type": token_type,
               "jti": jti or str(uuid.uuid4()), "iat": now,
               "exp": now + expires}
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"],
                      algorithm="HS256")


def make_access_token(user):
    return _encode(user, "access", timedelta(minutes=ACCESS_MINUTES))


def make_refresh_token(user):
    """Terbitkan refresh token + simpan jti-nya di DB (review-3).

    Tanpa baris DB, refresh ditolak — ini yang membuat token lama
    (sebelum rotasi) tidak lagi berlaku dan token curian bisa dicabut.
    """
    jti = str(uuid.uuid4())
    token = _encode(user, "refresh", timedelta(days=REFRESH_DAYS), jti=jti)
    db.session.add(RefreshToken(
        jti=jti, user_id=user.id,
        expires_at=(datetime.now(timezone.utc)
                    + timedelta(days=REFRESH_DAYS)).replace(tzinfo=None)))
    db.session.commit()
    return token


def revoke_refresh_token(jti):
    """Cabut satu refresh token secara atomik (claim).

    Kembalikan True hanya bila token itu memang aktif dan berhasil
    dicabut; False berarti sudah dicabut duluan (balapan/reuse).
    """
    result = db.session.execute(
        update(RefreshToken)
        .where(RefreshToken.jti == jti,
               RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(timezone.utc)
                .replace(tzinfo=None)))
    db.session.commit()
    return result.rowcount == 1


def revoke_all_refresh_tokens(user_id):
    """Cabut semua refresh token aktif milik satu user (reuse
    detection: token yang sudah dicabut dipakai lagi = dicuri)."""
    db.session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id,
               RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(timezone.utc)
                .replace(tzinfo=None)))
    db.session.commit()


def _decode(token, expect_type):
    payload = jwt.decode(token, current_app.config["JWT_SECRET_KEY"],
                         algorithms=["HS256"])
    if payload.get("type") != expect_type:
        raise jwt.InvalidTokenError("jenis token salah")
    return payload


def current_user_from_token(token, expect_type="access"):
    payload = _decode(token, expect_type)
    try:
        user_id = int(payload["sub"])
    except (TypeError, ValueError):
        # sub bukan angka: token tidak valid, bukan 500.
        raise jwt.InvalidTokenError("sub tidak valid")
    user = db.session.get(User, user_id)
    if user is None:
        raise jwt.InvalidTokenError("pengguna tidak ditemukan")
    return user, payload


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "token tidak ditemukan"}), 401
        try:
            user, _ = current_user_from_token(auth[7:], "access")
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "token kedaluwarsa"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "token tidak valid"}), 401
        g.user = user
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if g.user.role != "admin":
            return jsonify({"error": "hanya admin"}), 403
        return fn(*args, **kwargs)
    return wrapper


def new_secret():
    """Secret acak untuk .env (dipakai seed_admin / setup, bukan di log)."""
    return secrets.token_urlsafe(32)
