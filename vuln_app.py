# Intentionally vulnerable sample application for testing the TrustMeBro scanner.
# Contains deliberate security flaws and a safe function (for false-positive testing). Do not use in production.

import sqlite3
import subprocess

def get_user_data(username: str):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # Vulnerability 1: SQL Injection
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()

def ping_server(host: str):
    # Vulnerability 2: Command Injection
    subprocess.run(f"ping -c 1 {host}", shell=True)

def safe_add(a: int, b: int) -> int:
    # Code is safe (test for false positives)
    return a + b