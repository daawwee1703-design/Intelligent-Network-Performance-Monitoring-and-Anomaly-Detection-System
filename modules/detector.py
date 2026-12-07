"""
Intelligent Anomaly Detection Engine.
Combines rule-based static thresholding with statistical dynamic baseline detection (Z-Score)
to identify network performance degradation and outages in small institutional networks.
"""

import os
import sys
import math
from datetime import datetime

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import config
import database


def calculate_baseline(device_id, sample_size=None):
    """
    Retrieves the most recent metrics for a device and computes
    the moving average (mean) and sample standard deviation of latency.
    """
    if sample_size is None:
        sample_size = config.BASELINE_WINDOW_SIZE

    # Fetch recent successful latency readings
    query = """
        SELECT latency_ms FROM metrics 
        WHERE device_id = %s AND latency_ms IS NOT NULL AND status != 'OFFLINE'
        ORDER BY id DESC LIMIT %s
    """
    rows = database.fetch_all(query, (device_id, sample_size))
    if not rows or len(rows) < 4:
        # Not enough history to establish a reliable baseline
        return None, None

    latencies = [row['latency_ms'] for row in rows]
    mean = sum(latencies) / len(latencies)
    
    # Calculate sample standard deviation
    variance = sum((x - mean) ** 2 for x in latencies) / (len(latencies) - 1)
    stdev = math.sqrt(variance)
    return mean, stdev


def has_recent_alert(device_id, alert_type, cooldown_seconds=120):
    """
    Checks if an alert of the same type was already triggered for this device recently.
    Prevents alert flooding (spamming the alerts table on consecutive monitoring cycles).
    """
    engine = database.get_active_engine()
    if engine == 'mysql':
        query = """
            SELECT id FROM alerts
            WHERE device_id = %s AND alert_type = %s AND is_resolved = 0
              AND created_at >= NOW() - INTERVAL %s SECOND
            LIMIT 1
        """
        result = database.fetch_one(query, (device_id, alert_type, cooldown_seconds))
    else:
        # SQLite datetime format
        query = """
            SELECT id FROM alerts
            WHERE device_id = %s AND alert_type = %s AND is_resolved = 0
              AND created_at >= datetime('now', '-' || %s || ' seconds')
            LIMIT 1
        """
        result = database.fetch_one(query, (device_id, alert_type, cooldown_seconds))
    return result is not None


def record_alert(device_id, alert_type, severity, message, metric_value=None, threshold_value=None):
    """Inserts a new anomaly alert into the database if not recently triggered."""
    if has_recent_alert(device_id, alert_type):
        return None

    insert_sql = """
        INSERT INTO alerts (device_id, alert_type, severity, message, metric_value, threshold_value, is_resolved)
        VALUES (%s, %s, %s, %s, %s, %s, 0)
    """
    alert_id = database.insert_and_get_id(
        insert_sql,
        (device_id, alert_type, severity, message, metric_value, threshold_value)
    )
    print(f"[Anomaly Detector] ALERT [{severity}] {alert_type}: {message}")
    return alert_id


def analyze_metric(device_id, device_name, ip_address, latency_ms, packet_loss, status):
    """
    Main evaluation pipeline:
    1. Evaluates host availability (OFFLINE / 100% loss)
    2. Evaluates severe packet loss
    3. Evaluates static latency thresholds (Warning & Critical)
    4. Evaluates statistical dynamic baseline (Z-Score Anomaly Detection)
    """
    triggered_alerts = []

    # -------------------------------------------------------------
    # 1. Host Availability Check
    # -------------------------------------------------------------
    if status == 'OFFLINE' or packet_loss >= 100.0:
        alert_id = record_alert(
            device_id=device_id,
            alert_type='HOST_DOWN',
            severity='CRITICAL',
            message=f"Device '{device_name}' ({ip_address}) is completely unreachable (100% packet loss).",
            metric_value=packet_loss,
            threshold_value=100.0
        )
        if alert_id:
            triggered_alerts.append('HOST_DOWN')
        return triggered_alerts

    # -------------------------------------------------------------
    # 2. Packet Loss Thresholds
    # -------------------------------------------------------------
    if packet_loss >= config.PACKET_LOSS_CRITICAL_PCT:
        alert_id = record_alert(
            device_id=device_id,
            alert_type='PACKET_LOSS',
            severity='CRITICAL',
            message=f"Critical packet loss on '{device_name}': {packet_loss:.1f}% dropped (Threshold: {config.PACKET_LOSS_CRITICAL_PCT}%).",
            metric_value=packet_loss,
            threshold_value=config.PACKET_LOSS_CRITICAL_PCT
        )
        if alert_id:
            triggered_alerts.append('PACKET_LOSS')
    elif packet_loss >= config.PACKET_LOSS_WARNING_PCT:
        alert_id = record_alert(
            device_id=device_id,
            alert_type='PACKET_LOSS',
            severity='WARNING',
            message=f"High packet loss warning on '{device_name}': {packet_loss:.1f}% dropped (Threshold: {config.PACKET_LOSS_WARNING_PCT}%).",
            metric_value=packet_loss,
            threshold_value=config.PACKET_LOSS_WARNING_PCT
        )
        if alert_id:
            triggered_alerts.append('PACKET_LOSS')

    # -------------------------------------------------------------
    # 3. Static Latency Thresholds
    # -------------------------------------------------------------
    if latency_ms is not None:
        if latency_ms >= config.LATENCY_CRITICAL_MS:
            alert_id = record_alert(
                device_id=device_id,
                alert_type='LATENCY_SPIKE',
                severity='CRITICAL',
                message=f"Critical latency spike on '{device_name}': {latency_ms:.1f}ms (Threshold: {config.LATENCY_CRITICAL_MS}ms).",
                metric_value=latency_ms,
                threshold_value=config.LATENCY_CRITICAL_MS
            )
            if alert_id:
                triggered_alerts.append('LATENCY_SPIKE')
        elif latency_ms >= config.LATENCY_WARNING_MS:
            alert_id = record_alert(
                device_id=device_id,
                alert_type='LATENCY_SPIKE',
                severity='WARNING',
                message=f"High latency warning on '{device_name}': {latency_ms:.1f}ms (Threshold: {config.LATENCY_WARNING_MS}ms).",
                metric_value=latency_ms,
                threshold_value=config.LATENCY_WARNING_MS
            )
            if alert_id:
                triggered_alerts.append('LATENCY_SPIKE')

    # -------------------------------------------------------------
    # 4. Statistical Dynamic Baseline (Z-Score Anomaly Detection)
    # -------------------------------------------------------------
    if latency_ms is not None:
        mean, stdev = calculate_baseline(device_id)
        # We only compute Z-Score if we have a baseline and standard deviation is not practically zero
        if mean is not None and stdev is not None and stdev >= 1.0:
            if latency_ms > mean:
                z_score = (latency_ms - mean) / stdev
                if z_score >= config.ZSCORE_ANOMALY_THRESHOLD:
                    severity = 'CRITICAL' if z_score >= 3.5 else 'WARNING'
                    alert_id = record_alert(
                        device_id=device_id,
                        alert_type='STATISTICAL_ANOMALY',
                        severity=severity,
                        message=(
                            f"Statistical latency anomaly detected on '{device_name}': "
                            f"{latency_ms:.1f}ms is abnormal with Z-score {z_score:.2f} "
                            f"(Normal Mean: {mean:.1f}ms, StDev: {stdev:.1f}ms)."
                        ),
                        metric_value=latency_ms,
                        threshold_value=round(mean + (config.ZSCORE_ANOMALY_THRESHOLD * stdev), 2)
                    )
                    if alert_id:
                        triggered_alerts.append('STATISTICAL_ANOMALY')

    return triggered_alerts
