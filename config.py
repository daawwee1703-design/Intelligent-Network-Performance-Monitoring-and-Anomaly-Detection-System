"""
Configuration settings for the Network Performance Monitoring and Anomaly Detection System.
Provides sensible defaults for small institutional networks (e.g. university computer labs).
"""

import os

# Base directory of the project
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# -------------------------------------------------------------------
# Database Configuration
# -------------------------------------------------------------------
# Primary: MySQL (e.g., via XAMPP, WAMP, or standalone MySQL server)
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", 3306))
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")  # Default for XAMPP is empty
DB_NAME = os.getenv("DB_NAME", "network_monitor")

# SQLite fallback file path (used automatically if MySQL server is offline)
SQLITE_DB_PATH = os.path.join(BASE_DIR, "network_monitor.db")

# -------------------------------------------------------------------
# Network Monitoring Settings
# -------------------------------------------------------------------
# How frequently (in seconds) the background monitor pings all active devices
MONITOR_INTERVAL_SECONDS = int(os.getenv("MONITOR_INTERVAL_SECONDS", 10))

# Number of ping packets sent per device probe
PING_PACKET_COUNT = int(os.getenv("PING_PACKET_COUNT", 3))

# Timeout for individual ping packets in seconds
PING_TIMEOUT_SECONDS = int(os.getenv("PING_TIMEOUT_SECONDS", 2))

# Simulation / Demo Mode (Generates realistic network telemetry if network sockets/driver are restricted)
SIMULATION_MODE = os.getenv("SIMULATION_MODE", "False").lower() in ("true", "1", "yes")

# -------------------------------------------------------------------
# Intelligent Anomaly Detection Engine Settings
# -------------------------------------------------------------------
# Static Rule Thresholds
LATENCY_WARNING_MS = float(os.getenv("LATENCY_WARNING_MS", 80.0))       # Latency > 80ms is high
LATENCY_CRITICAL_MS = float(os.getenv("LATENCY_CRITICAL_MS", 180.0))    # Latency > 180ms is severe
PACKET_LOSS_WARNING_PCT = float(os.getenv("PACKET_LOSS_WARNING_PCT", 20.0))  # Packet loss > 20%
PACKET_LOSS_CRITICAL_PCT = float(os.getenv("PACKET_LOSS_CRITICAL_PCT", 50.0)) # Packet loss > 50%

# Statistical Anomaly Detection (Dynamic Baseline)
# Number of past readings used to compute moving average and standard deviation
BASELINE_WINDOW_SIZE = int(os.getenv("BASELINE_WINDOW_SIZE", 10))

# Z-score threshold: How many standard deviations above average triggers an anomaly
# Z = (Current Latency - Moving Average) / Standard Deviation
# A Z-score > 2.5 means the latency is statistically abnormal (99th percentile)
ZSCORE_ANOMALY_THRESHOLD = float(os.getenv("ZSCORE_ANOMALY_THRESHOLD", 2.5))

# -------------------------------------------------------------------
# Flask Web Server Settings
# -------------------------------------------------------------------
SECRET_KEY = os.getenv("SECRET_KEY", "network-monitor-secret-key-institution-2026")
FLASK_HOST = os.getenv("FLASK_HOST", "127.0.0.1")
FLASK_PORT = int(os.getenv("FLASK_PORT", 5000))
DEBUG = os.getenv("FLASK_DEBUG", "True").lower() in ("true", "1", "yes")
