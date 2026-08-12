import sqlite3
from werkzeug.security import generate_password_hash
from config import DB_PATH

def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection

def init_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            endpoint TEXT,
            method TEXT,
            input_value TEXT,
            detection_type TEXT,
            severity TEXT,
            risk_score REAL,
            action TEXT,
            ml_probability REAL,
            anomaly_score REAL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            success INTEGER,
            ip_address TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            title TEXT,
            severity TEXT,
            description TEXT,
            status TEXT DEFAULT 'OPEN'
        )
    """)

    users = [
        ("admin", generate_password_hash("Admin@123"), "admin"),
        ("student", generate_password_hash("Student@123"), "user"),
    ]

    for username, password_hash, role in users:
        try:
            cursor.execute(
                "INSERT INTO users(username, password_hash, role) VALUES (?, ?, ?)",
                (username, password_hash, role),
            )
        except sqlite3.IntegrityError:
            pass

    connection.commit()
    connection.close()

def log_event(event):
    connection = get_connection()
    connection.execute("""
        INSERT INTO security_events (
            ip_address, endpoint, method, input_value,
            detection_type, severity, risk_score, action,
            ml_probability, anomaly_score
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event.get("ip_address"),
        event.get("endpoint"),
        event.get("method"),
        str(event.get("input_value", ""))[:2000],
        event.get("detection_type"),
        event.get("severity"),
        event.get("risk_score"),
        event.get("action"),
        event.get("ml_probability"),
        event.get("anomaly_score"),
    ))
    connection.commit()
    connection.close()
