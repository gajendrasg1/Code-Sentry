import secrets

def build_user_query(cursor, username):
    # Parameterized query keeps data separate from SQL instructions.
    cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cursor.fetchall()

def calculate(value, divisor):
    if divisor == 0:
        raise ValueError("divisor must not be zero")
    return value / divisor

def create_token():
    return secrets.token_urlsafe(32)
