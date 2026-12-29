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


import statistics

def calculate_mad_baseline(device_id, sample_size=None):
    """
    Computes Median and Median Absolute Deviation (MAD) for latency.
    More robust than Z-Score for networks with diurnal traffic patterns.
    """
    if sample_size is None:
        sample_size = config.BASELINE_WINDOW_SIZE

    query = """
        SELECT latency_ms FROM metrics 
        WHERE device_id = %s AND latency_ms IS NOT NULL AND status != 'OFFLINE'
        ORDER BY id DESC LIMIT %s
    """
    rows = database.fetch_all(query, (device_id, sample_size))
    if not rows or len(rows) < 4:
        return None, None

    latencies = [row['latency_ms'] for row in rows]
    median = statistics.median(latencies)
    
    # MAD = median(|x_i - median(x)|)
    deviations = [abs(x - median) for x in latencies]
    mad = statistics.median(deviations)
    
    # Scale factor for normal distribution consistency (1.4826)
    # Using 3 as a typical threshold factor for MAD anomaly detection
    return median, mad * 1.4826


def has_recent_alert(device_id, alert_type, cooldown_seconds=86400):
    """
    Checks if an unresolved alert of the same type already exists for this device.
    Prevents repetitive alert flooding indefinitely until the device resolves or recovers.
    """
    query = """
        SELECT id FROM alerts
        WHERE device_id = %s AND alert_type = %s AND is_resolved = 0
        LIMIT 1
    """
    result = database.fetch_one(query, (device_id, alert_type))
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
    4. Evaluates statistical dynamic baseline (MAD)
    5. Automatically resolves/clears active alerts if the device returns to normal.
    """
    triggered_alerts = []

    # Check if device is healthy (ONLINE, no severe packet loss, normal latency)
    is_healthy = (status == 'ONLINE' and packet_loss < config.PACKET_LOSS_WARNING_PCT and (latency_ms is None or latency_ms < config.LATENCY_WARNING_MS))
    if is_healthy:
        # Automatically resolve/remove active alerts for this device when it becomes normal
        database.execute_query(
            "UPDATE alerts SET is_resolved = 1 WHERE device_id = %s AND is_resolved = 0",
            (device_id,)
        )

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
    # 4. Statistical Dynamic Baseline (Absolute Median Deviation / MAD)
    if latency_ms is not None:
        median, mad = calculate_mad_baseline(device_id)
        if median is not None and mad is not None and mad > 0.5:
            # Absolute deviation threshold: latency deviates from median by more than 3.5 * MAD
            deviation = abs(latency_ms - median)
            threshold_deviation = 3.5 * mad
            
            if deviation >= threshold_deviation:
                severity = 'CRITICAL'
                alert_id = record_alert(
                    device_id=device_id,
                    alert_type='STATISTICAL_ANOMALY',
                    severity=severity,
                    message=(
                        f"Statistical latency anomaly detected (MAD-based): "
                        f"{latency_ms:.1f}ms deviates significantly (Median: {median:.1f}ms, MAD: {mad:.1f}ms)."
                    ),
                    metric_value=latency_ms,
                    threshold_value=round(median + threshold_deviation, 2)
                )
                if alert_id:
                    triggered_alerts.append('STATISTICAL_ANOMALY')

    return triggered_alerts
