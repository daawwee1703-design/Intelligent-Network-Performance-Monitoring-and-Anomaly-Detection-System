/**
 * Dashboard Real-Time Visualizations and Polling Engine
 * Uses Chart.js to render multi-line latency metrics and the Fetch API
 * to dynamically update statistics and anomaly alerts.
 */

let latencyChart = null;

document.addEventListener("DOMContentLoaded", function () {
    initChart();
    updateDashboardData();

    // Poll for real-time telemetry every 5 seconds
    setInterval(updateDashboardData, 5000);
});

function initChart() {
    const ctx = document.getElementById("latencyChart");
    if (!ctx) return;

    latencyChart = new Chart(ctx, {
        type: "line",
        data: {
            labels: [],
            datasets: []
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: {
                duration: 400
            },
            interaction: {
                mode: "index",
                intersect: false
            },
            plugins: {
                legend: {
                    position: "top",
                    labels: {
                        boxWidth: 14,
                        font: { size: 12 }
                    }
                },
                tooltip: {
                    callbacks: {
                        label: function (context) {
                            return ` ${context.dataset.label}: ${context.parsed.y} ms`;
                        }
                    }
                }
            },
            scales: {
                x: {
                    grid: { display: false },
                    title: {
                        display: true,
                        text: "Timestamp (HH:MM:SS)",
                        font: { size: 11 }
                    }
                },
                y: {
                    beginAtZero: true,
                    suggestedMax: 50,
                    title: {
                        display: true,
                        text: "Latency (ms)",
                        font: { size: 11 }
                    },
                    grid: {
                        color: "rgba(0, 0, 0, 0.05)"
                    }
                }
            }
        }
    });
}

function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function renderSeverityBadge(severity) {
    if (severity === "CRITICAL") {
        return '<span class="badge bg-danger">CRITICAL</span>';
    }
    if (severity === "WARNING") {
        return '<span class="badge bg-warning text-dark">WARNING</span>';
    }
    return '<span class="badge bg-info">INFO</span>';
}

function renderStatusBadge(status) {
    if (status === "ONLINE") {
        return '<span class="badge bg-success-subtle text-success border border-success">ONLINE</span>';
    }
    if (status === "DEGRADED") {
        return '<span class="badge bg-warning-subtle text-warning border border-warning">DEGRADED</span>';
    }
    if (status === "OFFLINE") {
        return '<span class="badge bg-danger-subtle text-danger border border-danger">OFFLINE</span>';
    }
    return '<span class="badge bg-secondary-subtle text-secondary border border-secondary">UNKNOWN</span>';
}

function updateActiveAlertsTable(alerts) {
    const tbody = document.getElementById("active-alerts-tbody");
    if (!tbody) return;

    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="5" class="text-center text-muted py-4">
                    <i class="bi bi-shield-check text-success fs-3 d-block mb-1"></i>
                    All systems operating within baseline parameters. No active anomalies.
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = alerts.map(a => `
        <tr id="alert-row-${Number(a.id)}">
            <td>${renderSeverityBadge(a.severity)}</td>
            <td>
                <div class="fw-semibold">${escapeHtml(a.device_name)}</div>
                <small class="text-muted">${escapeHtml(a.ip_address)}</small>
            </td>
            <td>
                <code class="text-dark fw-bold">${escapeHtml(a.alert_type)}</code>
                <div class="small text-muted text-truncate" style="max-width: 200px;" title="${escapeHtml(a.message)}">${escapeHtml(a.message)}</div>
            </td>
            <td class="small text-muted">${escapeHtml(a.created_at)}</td>
            <td>
                <button class="btn btn-sm btn-outline-success" onclick="resolveAlert(${Number(a.id)})">
                    <i class="bi bi-check-lg"></i> Resolve
                </button>
            </td>
        </tr>
    `).join("");
}

function updateMonitoredHostsList(devices) {
    const container = document.getElementById("monitored-hosts-list");
    if (!container || !Array.isArray(devices)) return;

    if (devices.length === 0) {
        container.innerHTML = `
            <div class="text-center text-muted py-4 px-3">
                <i class="bi bi-hdd-network fs-3 d-block mb-1"></i>
                No devices registered yet. <a href="/devices">Scan or register real devices</a>.
            </div>
        `;
        return;
    }

    container.innerHTML = devices.map(d => `
        <div class="list-group-item d-flex justify-content-between align-items-center py-3">
            <div>
                <div class="fw-semibold">${escapeHtml(d.name)}</div>
                <small class="text-muted">${escapeHtml(d.ip_address)} &bull; ${escapeHtml(d.device_type)}</small>
            </div>
            <div>${renderStatusBadge(d.status)}</div>
        </div>
    `).join("");
}

async function updateDashboardData() {
    try {
        // 1. Fetch summary, chart metrics, active alerts, and device statuses in parallel
        const [summaryRes, metricsRes, alertsRes, devicesRes] = await Promise.all([
            fetch("/api/summary"),
            fetch("/api/metrics/recent"),
            fetch("/api/alerts/active"),
            fetch("/api/devices")
        ]);

        if (summaryRes.ok) {
            const summary = await summaryRes.json();

            const totalEl = document.getElementById("stat-total-devices");
            const onlineEl = document.getElementById("stat-online-devices");
            const offlineSubEl = document.getElementById("stat-offline-sub");
            const alertsEl = document.getElementById("stat-active-alerts");
            const latencyEl = document.getElementById("stat-avg-latency");
            const dbEngineEl = document.getElementById("nav-db-engine");

            if (totalEl) totalEl.textContent = summary.total_devices;
            if (onlineEl) onlineEl.textContent = `${summary.online_count} / ${summary.total_devices}`;
            if (offlineSubEl) {
                offlineSubEl.textContent = `${summary.offline_count} Offline, ${summary.degraded_count} Degraded`;
            }
            if (alertsEl) alertsEl.textContent = summary.active_alerts;
            if (latencyEl) latencyEl.textContent = summary.avg_latency_ms;
            if (dbEngineEl) dbEngineEl.textContent = summary.db_engine;
        }

        if (metricsRes.ok && latencyChart) {
            const chartData = await metricsRes.json();
            latencyChart.data.labels = chartData.labels;
            latencyChart.data.datasets = chartData.datasets;
            latencyChart.update();
        }

        if (alertsRes.ok) {
            const alerts = await alertsRes.json();
            updateActiveAlertsTable(alerts);
        }

        if (devicesRes.ok) {
            const devices = await devicesRes.json();
            updateMonitoredHostsList(devices);
        }
    } catch (e) {
        console.warn("[Dashboard] Polling update error:", e);
    }
}

async function resolveAlert(alertId) {
    try {
        const response = await fetch(`/api/alerts/${alertId}/resolve`, { method: "POST" });
        const data = await response.json();
        if (data.status === "success") {
            const row = document.getElementById(`alert-row-${alertId}`);
            if (row) {
                row.classList.add("table-success");
                setTimeout(() => row.remove(), 400);
            }
            // Decrement active alerts counter
            const alertsEl = document.getElementById("stat-active-alerts");
            if (alertsEl) {
                const cur = parseInt(alertsEl.textContent, 10);
                if (cur > 0) alertsEl.textContent = cur - 1;
            }
        }
    } catch (e) {
        alert("Failed to resolve alert: " + e.message);
    }
}

async function triggerSimulation(action) {
    const select = document.getElementById("sim-target-device");
    const feedback = document.getElementById("sim-feedback");
    if (!select || !feedback) return;

    const deviceId = select.value;
    if (!deviceId) {
        feedback.style.display = "block";
        feedback.className = "mt-3 alert alert-warning py-2 small";
        feedback.textContent = "Please register at least one real device first on the Devices page.";
        return;
    }
    const deviceName = select.options[select.selectedIndex].text;

    feedback.style.display = "block";
    feedback.className = "mt-3 alert alert-info py-2 small";
    feedback.innerHTML = `<span class="spinner-border spinner-border-sm me-1"></span> Injecting ${action} simulation into ${deviceName}...`;

    try {
        const res = await fetch(`/api/simulate/${deviceId}/${action}`, { method: "POST" });
        const data = await res.json();
        if (data.status === "success") {
            feedback.className = "mt-3 alert alert-warning py-2 small fw-semibold";
            const alertTriggered = data.probe_result.triggered_alerts.length > 0;
            const alertText = alertTriggered ? `[Triggered Alert: ${data.probe_result.triggered_alerts.join(', ')}]` : '';
            feedback.innerHTML = `&check; ${data.message} ${alertText} Watch the chart & alert table update!`;

            // Immediately trigger dashboard refresh
            setTimeout(updateDashboardData, 800);
        } else {
            feedback.className = "mt-3 alert alert-danger py-2 small";
            feedback.textContent = data.message || "Simulation failed.";
        }
    } catch (e) {
        feedback.className = "mt-3 alert alert-danger py-2 small";
        feedback.textContent = "Error: " + e.message;
    }
}
