"""Offline AST-audit fixture. Not a runnable server."""
import hashlib
import sqlite3

def score(value):
    return hashlib.sha256(value.encode()).hexdigest()

def lookup(connection, account):
    return connection.execute("SELECT name FROM users WHERE id = ?", (account,)).fetchone()
