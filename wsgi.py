"""WSGI entry point — dipakai Gunicorn: gunicorn -w 2 -b 127.0.0.1:8002 wsgi:app"""
from tokoapi import create_app

app = create_app()

if __name__ == "__main__":
    # Tidak pernah debug=True di production.
    app.run(host="127.0.0.1", port=8002)
