"""TokoAPI — app factory (fail-secure, pola KasirKu).

Secret wajib dari env di production: tanpa JWT_SECRET_KEY/SECRET_KEY
aplikasi gagal start (RuntimeError), tanpa fallback yang diketahui.
"""
import os

from flask import Flask, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from .models import db


def create_app(config=None):
    app = Flask(__name__, template_folder="templates",
                static_folder="static")
    testing = bool((config or {}).get("TESTING"))

    jwt_secret = (config or {}).get("JWT_SECRET_KEY") or os.environ.get("JWT_SECRET_KEY")
    secret_key = (config or {}).get("SECRET_KEY") or os.environ.get("SECRET_KEY")
    if not testing and (not jwt_secret or not secret_key):
        raise RuntimeError(
            "JWT_SECRET_KEY dan SECRET_KEY wajib di-set di environment "
            "(tanpa fallback). Isi .env dari .env.example.")
    if not testing:
        # Panjang minimum sesuai .env.example (32 karakter acak):
        # secret HS256 yang pendek bisa di-brute-force offline.
        for _name, _val in (("JWT_SECRET_KEY", jwt_secret),
                            ("SECRET_KEY", secret_key)):
            if len(_val) < 32:
                raise RuntimeError(
                    f"{_name} minimal 32 karakter acak "
                    "(lihat .env.example).")
    app.config["JWT_SECRET_KEY"] = jwt_secret or "test-only-bukan-production"
    app.config["SECRET_KEY"] = secret_key or "test-only-bukan-production"
    app.config["SQLALCHEMY_DATABASE_URI"] = (
        (config or {}).get("SQLALCHEMY_DATABASE_URI")
        or os.environ.get("DATABASE_URL", "sqlite:///tokoapi.db"))
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    # Tripay (milestone 2, ganti Midtrans 2026-12-01): merchant code +
    # API key + private key dari dashboard Tripay (Sandbox: API &
    # Integrasi > Simulator > Merchant > Detail). API key + private
    # key RAHASIA; merchant code bukan rahasia tapi tetap di .env.
    # Sengaja TIDAK wajib di start (fail-secure per-endpoint: pay dan
    # webhook menjawab 503 bila key belum di-set) — deploy lama tanpa
    # Tripay tetap jalan, pembayaran mati dengan jujur.
    # TRIPAY_API_HOST bisa di-override env (untuk mock lokal di
    # test-local/tripay_mock.py); default ikut IS_PRODUCTION.
    for _key in ("TRIPAY_MERCHANT_CODE", "TRIPAY_API_KEY",
                 "TRIPAY_PRIVATE_KEY"):
        app.config[_key] = (
            (config or {}).get(_key)
            if config and _key in config
            else os.environ.get(_key))
    if config and "TRIPAY_IS_PRODUCTION" in config:
        app.config["TRIPAY_IS_PRODUCTION"] = bool(
            config["TRIPAY_IS_PRODUCTION"])
    else:
        app.config["TRIPAY_IS_PRODUCTION"] = (
            os.environ.get("TRIPAY_IS_PRODUCTION", "").strip().lower()
            in ("1", "true", "yes"))
    app.config["TRIPAY_API_HOST"] = (
        (config or {}).get("TRIPAY_API_HOST")
        if config and "TRIPAY_API_HOST" in config
        else os.environ.get(
            "TRIPAY_API_HOST",
            "https://tripay.co.id/api"
            if app.config["TRIPAY_IS_PRODUCTION"]
            else "https://tripay.co.id/api-sandbox"))
    app.config["RATE_LIMIT_LOGIN"] = int(
        (config or {}).get("RATE_LIMIT_LOGIN")
        or os.environ.get("RATE_LIMIT_LOGIN", "5"))
    # Batas gagal login per email lintas IP (review-3): penyerang
    # ber-IP-banyak tetap kena batas. Dihitung di DB (lihat routes).
    app.config["RATE_LIMIT_LOGIN_PER_EMAIL"] = int(
        (config or {}).get("RATE_LIMIT_LOGIN_PER_EMAIL")
        or os.environ.get("RATE_LIMIT_LOGIN_PER_EMAIL", "10"))
    app.config["LOGIN_WINDOW_SECONDS"] = 15 * 60
    app.config["ORDER_EXPIRY_MINUTES"] = 30
    app.config["TESTING"] = testing

    # Rate limit login: (ip, email) -> [timestamp, ...], in-memory.
    app.login_attempts = {}
    # Rate limit generik per (scope, ip): register/refresh/webhook.
    app.rate_limits = {}

    db.init_app(app)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    from .routes import bp
    app.register_blueprint(bp)

    from .cli import seed_admin, sweep_expired_orders
    app.cli.add_command(seed_admin)
    app.cli.add_command(sweep_expired_orders)

    @app.route("/")
    def docs():
        return render_template("docs.html")

    @app.route("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "tokoapi"})

    @app.after_request
    def _security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
            "form-action 'self'")
        # HSTS hanya bila request memang HTTPS (di belakang Nginx,
        # ProxyFix meneruskan X-Forwarded-Proto). Review-2: header ini
        # belum ada di respons live.
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains")
        return resp

    @app.errorhandler(404)
    def _not_found(e):
        return jsonify({"error": "tidak ditemukan"}), 404

    @app.errorhandler(405)
    def _not_allowed(e):
        return jsonify({"error": "metode tidak diizinkan"}), 405

    @app.errorhandler(500)
    def _server_error(e):
        return jsonify({"error": "kesalahan server"}), 500

    return app
