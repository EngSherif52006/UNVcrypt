"""Demo users for local development and the university presentation.

Run:  python -m app.seed      (never enabled automatically in production)
"""
import os

from .authentication import hash_password
from .database import SessionLocal, init_db
from .models import User

DEMO = [
    ("dr_ahmed", "professor", "Dr. Ahmed Hassan", "Cyber Security"),
    ("dr_sara", "professor", "Dr. Sara Mahmoud", "Information Systems"),
    ("student_ali", "student", "Ali Mostafa", "Business Information Systems"),
    ("student_mona", "student", "Mona Ibrahim", "Computer Science"),
    ("student_omar", "student", "Omar Khaled", "Management Technology"),
]


def seed_demo() -> int:
    password = os.getenv("DEMO_PASSWORD", "Demo@12345")
    created = 0
    with SessionLocal() as db:
        for username, role, name, dept in DEMO:
            if db.query(User).filter(User.username == username).first():
                continue
            db.add(User(username=username, password_hash=hash_password(password), role=role,
                        full_name=name, department=dept, bio="Demo account"))
            created += 1
        db.commit()
    return created


if __name__ == "__main__":
    init_db()
    n = seed_demo()
    print(f"Created {n} demo users. Password: {os.getenv('DEMO_PASSWORD', 'Demo@12345')}")
