"""Alternative offline fixture."""
import hashlib

def score(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def lookup(connection, account):
    return connection.execute("SELECT name FROM users WHERE id = ?", (account,)).fetchone()
