"""
Database connection and query helpers.
Supports MySQL as the primary database with an automatic local fallback (SQLite)
to ensure continuous development and testing even if MySQL is currently stopped.
"""

import sys
import sqlite3
import pymysql
import pymysql.cursors
import config

# Global flag to track which database engine is currently active
ACTIVE_DB = None  # 'mysql' or 'sqlite'


def _test_mysql_connection():
    """Attempts to connect to MySQL server. Returns True if successful, False otherwise."""
    try:
        conn = pymysql.connect(
            host=config.DB_HOST,
            port=config.DB_PORT,
            user=config.DB_USER,
            password=config.DB_PASSWORD,
            charset='utf8mb4',
            cursorclass=pymysql.cursors.DictCursor,
            connect_timeout=3
        )
        conn.close()
        return True
    except Exception:
        return False


def get_active_engine():
    """Determines and caches whether to use MySQL or SQLite."""
    global ACTIVE_DB
    if ACTIVE_DB is not None:
        return ACTIVE_DB

    if _test_mysql_connection():
        ACTIVE_DB = 'mysql'
        print(f"[Database] Successfully connected to MySQL at {config.DB_HOST}:{config.DB_PORT}")
    else:
        ACTIVE_DB = 'sqlite'
        print(f"[Database] MySQL not reachable at {config.DB_HOST}:{config.DB_PORT}. Using SQLite fallback: {config.SQLITE_DB_PATH}")
    return ACTIVE_DB


def get_connection():
    """Returns an active database connection for the selected engine."""
    engine = get_active_engine()
    if engine == 'mysql':
        return pymysql.connect(
            host=config.DB_HOST,
            port=config.DB_PORT,
            user=config.DB_USER,
            password=config.DB_PASSWORD,
            database=config.DB_NAME,
            charset='utf8mb4',
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=False
        )
    else:
        conn = sqlite3.connect(config.SQLITE_DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn


def _adapt_query(query, engine):
    """Adapts standard query syntax if using SQLite (%s placeholder to ?)."""
    if engine == 'sqlite':
        return query.replace("%s", "?")
    return query


def execute_query(query, params=None, commit=True):
    """Executes an INSERT, UPDATE, or DELETE query."""
    engine = get_active_engine()
    conn = get_connection()
    try:
        cursor = conn.cursor()
        adapted_query = _adapt_query(query, engine)
        cursor.execute(adapted_query, params or ())
        if commit:
            conn.commit()
        return cursor.rowcount
    finally:
        conn.close()


def insert_and_get_id(query, params=None):
    """Executes an INSERT query and returns the auto-generated primary key ID."""
    engine = get_active_engine()
    conn = get_connection()
    try:
        cursor = conn.cursor()
        adapted_query = _adapt_query(query, engine)
        cursor.execute(adapted_query, params or ())
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def fetch_all(query, params=None):
    """Executes a SELECT query and returns all matching rows as dictionaries."""
    engine = get_active_engine()
    conn = get_connection()
    try:
        cursor = conn.cursor()
        adapted_query = _adapt_query(query, engine)
        cursor.execute(adapted_query, params or ())
        rows = cursor.fetchall()
        if engine == 'sqlite':
            return [dict(row) for row in rows]
        return rows
    finally:
        conn.close()


def fetch_one(query, params=None):
    """Executes a SELECT query and returns a single row as a dictionary."""
    engine = get_active_engine()
    conn = get_connection()
    try:
        cursor = conn.cursor()
        adapted_query = _adapt_query(query, engine)
        cursor.execute(adapted_query, params or ())
        row = cursor.fetchone()
        if row is None:
            return None
        if engine == 'sqlite':
            return dict(row)
        return row
    finally:
        conn.close()


def init_db():
    """
    Initializes tables and default seed data.
    Works for both MySQL and SQLite seamlessly.
    """
    engine = get_active_engine()

    if engine == 'mysql':
        # Connect to MySQL server first to create the database if needed
        conn = pymysql.connect(
            host=config.DB_HOST,
            port=config.DB_PORT,
            user=config.DB_USER,
            password=config.DB_PASSWORD,
            charset='utf8mb4'
        )
        with conn.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{config.DB_NAME}`;")
        conn.commit()
        conn.close()

        # Connect directly to the database and create tables
        conn = get_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS devices (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        name VARCHAR(100) NOT NULL,
                        ip_address VARCHAR(45) NOT NULL UNIQUE,
                        hostname VARCHAR(255) NULL DEFAULT NULL,
                        mac_address VARCHAR(17) NULL DEFAULT NULL,
                        device_type VARCHAR(50) DEFAULT 'Workstation',
                        location VARCHAR(100) DEFAULT 'Institutional Lab',
                        status VARCHAR(20) DEFAULT 'UNKNOWN',
                        last_checked TIMESTAMP NULL DEFAULT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS metrics (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        device_id INT NOT NULL,
                        latency_ms FLOAT NULL,
                        packet_loss FLOAT DEFAULT 0.0,
                        status VARCHAR(20) DEFAULT 'ONLINE',
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
                        INDEX idx_device_time (device_id, timestamp)
                    );
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        device_id INT NOT NULL,
                        alert_type VARCHAR(50) NOT NULL,
                        severity VARCHAR(20) DEFAULT 'WARNING',
                        message TEXT NOT NULL,
                        metric_value FLOAT NULL,
                        threshold_value FLOAT NULL,
                        is_resolved BOOLEAN DEFAULT FALSE,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE,
                        INDEX idx_created (created_at)
                    );
                """)
                conn.commit()
                _ensure_device_columns()
                _seed_devices()
        finally:
            conn.close()
    else:
        # SQLite initialization
        conn = get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    ip_address TEXT NOT NULL UNIQUE,
                    hostname TEXT NULL,
                    mac_address TEXT NULL,
                    device_type TEXT DEFAULT 'Workstation',
                    location TEXT DEFAULT 'Institutional Lab',
                    status TEXT DEFAULT 'UNKNOWN',
                    last_checked TIMESTAMP NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id INTEGER NOT NULL,
                    latency_ms REAL NULL,
                    packet_loss REAL DEFAULT 0.0,
                    status TEXT DEFAULT 'ONLINE',
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id INTEGER NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT DEFAULT 'WARNING',
                    message TEXT NOT NULL,
                    metric_value REAL NULL,
                    threshold_value REAL NULL,
                    is_resolved INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
                );
            """)
            conn.commit()
            _ensure_device_columns()
            _seed_devices()
        finally:
            conn.close()


def _ensure_device_columns():
    """Adds hostname and mac_address columns to existing databases without data loss."""
    engine = get_active_engine()
    if engine == 'sqlite':
        cols = {row['name'] for row in fetch_all("PRAGMA table_info(devices)")}
        if 'hostname' not in cols:
            execute_query("ALTER TABLE devices ADD COLUMN hostname TEXT NULL")
        if 'mac_address' not in cols:
            execute_query("ALTER TABLE devices ADD COLUMN mac_address TEXT NULL")
    else:
        cols = {row['Field'] for row in fetch_all("SHOW COLUMNS FROM devices")}
        if 'hostname' not in cols:
            execute_query("ALTER TABLE devices ADD COLUMN hostname VARCHAR(255) NULL DEFAULT NULL")
        if 'mac_address' not in cols:
            execute_query("ALTER TABLE devices ADD COLUMN mac_address VARCHAR(17) NULL DEFAULT NULL")


def _seed_devices():
    """Seeds default monitored institutional devices if the table is empty."""
    devices = fetch_all("SELECT COUNT(*) as count FROM devices")
    count = devices[0]['count'] if devices else 0
    if count == 0:
        default_devices = [
            ('Local Host Server', '127.0.0.1', 'Server', 'Server Room A', 'ONLINE'),
            ('Campus Gateway Router', '192.168.1.1', 'Router', 'Main Telecom Rack', 'UNKNOWN'),
            ('Institutional Core DNS', '8.8.8.8', 'Server', 'External Network Hub', 'UNKNOWN'),
            ('Backup Cloud DNS', '1.1.1.1', 'Server', 'External Network Hub', 'UNKNOWN')
        ]
        for name, ip, dev_type, loc, status in default_devices:
            execute_query(
                "INSERT INTO devices (name, ip_address, device_type, location, status) VALUES (%s, %s, %s, %s, %s)",
                (name, ip, dev_type, loc, status)
            )
        print("[Database] Seeded initial institutional network devices.")


if __name__ == "__main__":
    print("[Database] Initializing database...")
    init_db()
    print("[Database] Devices currently registered:")
    for d in fetch_all("SELECT id, name, ip_address, device_type, status FROM devices"):
        print(f" - [{d['id']}] {d['name']} ({d['ip_address']}) - Type: {d['device_type']}, Status: {d['status']}")
