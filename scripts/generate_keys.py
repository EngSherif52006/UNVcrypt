"""Print fresh secrets for your .env / hosting dashboard. Run: python scripts/generate_keys.py"""
import base64
import secrets

print("SECRET_KEY=" + secrets.token_urlsafe(48))
print("MESSAGE_MASTER_KEY=" + base64.b64encode(secrets.token_bytes(32)).decode())
print("POSTGRES_PASSWORD=" + secrets.token_urlsafe(24))
print("PROFESSOR_INVITE_CODE=" + secrets.token_urlsafe(9))
