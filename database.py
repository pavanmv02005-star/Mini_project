import sqlite3
from datetime import datetime

DATABASE_NAME = "phishguard.db"


def create_table():
    conn = sqlite3.connect(DATABASE_NAME)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            score INTEGER NOT NULL,
            result TEXT NOT NULL,
            reasons TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def save_scan(scan):
    conn = sqlite3.connect(DATABASE_NAME)

    reasons = " | ".join(scan["reasons"])
    scanned_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.execute("""
        INSERT INTO scan_history
        (url, score, result, reasons, scanned_at)
        VALUES (?, ?, ?, ?, ?)
    """, (
        scan["url"],
        scan["score"],
        scan["result"],
        reasons,
        scanned_at
    ))

    conn.commit()
    conn.close()


def get_history():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row

    rows = conn.execute("""
        SELECT *
        FROM scan_history
        ORDER BY id DESC
    """).fetchall()

    history = [dict(row) for row in rows]

    conn.close()
    return history

def get_statistics():
    conn = sqlite3.connect(DATABASE_NAME)

    total_scans = conn.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

    suspicious_scans = conn.execute(
        "SELECT COUNT(*) FROM scan_history WHERE result = 'Suspicious'"
    ).fetchone()[0]

    high_risk_scans = conn.execute(
        "SELECT COUNT(*) FROM scan_history WHERE result = 'High Risk'"
    ).fetchone()[0]

    conn.close()

    return {
        "total_scans": total_scans,
        "suspicious_scans": suspicious_scans,
        "high_risk_scans": high_risk_scans
    }

def get_statistics():
    conn = sqlite3.connect(DATABASE_NAME)

    row = conn.execute("""
        SELECT
            COUNT(*),
            SUM(CASE WHEN result = 'Low Risk' THEN 1 ELSE 0 END),
            SUM(CASE WHEN result = 'Suspicious' THEN 1 ELSE 0 END),
            SUM(CASE WHEN result = 'High Risk' THEN 1 ELSE 0 END)
        FROM scan_history
    """).fetchone()

    conn.close()

    return {
        "total": row[0] or 0,
        "low_risk": row[1] or 0,
        "suspicious": row[2] or 0,
        "high_risk": row[3] or 0
    }