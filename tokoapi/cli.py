"""Seed admin awal TokoAPI — fail-secure.

Pakai:  ADMIN_EMAIL=admin@toko.local ADMIN_PASSWORD='YangKuat123' \
         flask --app wsgi seed-admin
Tanpa env di atas perintah gagal (tidak ada akun/password default).
"""
import os
import sys

import click
from flask.cli import with_appcontext

from . import db
from .auth import hash_password
from .models import User


@click.command("sweep-expired-orders")
@with_appcontext
def sweep_expired_orders():
    """Sapu order menunggu_bayar yang kedaluwarsa (review-3, M-6).

    Dipanggil systemd timer tiap 15 menit. Juga membuat tabel baru
    (refresh_tokens, login_attempts) bila DB live belum memilikinya.
    """
    from . import db
    from .routes import expire_overdue_orders
    db.create_all()
    count = expire_overdue_orders()
    click.echo(f"{count} pesanan kedaluwarsa disapu.")


@click.command("seed-admin")
@with_appcontext
def seed_admin():
    email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
    password = os.environ.get("ADMIN_PASSWORD") or ""
    if not email or len(password) < 8 or len(password) > 128:
        click.echo("ADMIN_EMAIL dan ADMIN_PASSWORD (8-128 karakter) "
                   "wajib di-set.", err=True)
        sys.exit(1)
    db.create_all()
    if User.query.filter_by(email=email).first():
        click.echo(f"Admin {email} sudah ada, tidak dibuat ulang.")
        return
    user = User(email=email, name="Admin", role="admin")
    user.password_hash = hash_password(password)
    db.session.add(user)
    db.session.commit()
    click.echo(f"Admin {email} dibuat.")
