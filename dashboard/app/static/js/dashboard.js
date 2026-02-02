/**
 * Snort IDS Dashboard JavaScript
 * Real-time alert visualization and WebSocket handling
 */

class SnortDashboard {
    constructor() {
        this.alerts = [];
        this.categoryStats = {};
        this.sourceStats = {};
        this.ws = null;
        this.categoryChart = null;
        this.timelineChart = null;
        this.reconnectAttempts = 0;
        this.maxReconnectAttempts = 10;
        this.reconnectDelay = 3000;

        this.init();
    }

    init() {
        this.initCharts();
        this.connectWebSocket();
        this.setupEventListeners();
    }

    initCharts() {
        // Category Chart (Doughnut)
        const categoryCtx = document.getElementById('categoryChart');
        if (categoryCtx) {
            this.categoryChart = new Chart(categoryCtx.getContext('2d'), {
                type: 'doughnut',
                data: {
                    labels: [],
                    datasets: [{
                        data: [],
                        backgroundColor: [
                            '#ef4444', '#f97316', '#eab308', '#22c55e',
                            '#3b82f6', '#8b5cf6', '#ec4899'
                        ],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'right',
                            labels: { color: '#94a3b8', padding: 10 }
                        }
                    }
                }
            });
        }

        // Timeline Chart (Line)
        const timelineCtx = document.getElementById('timelineChart');
        if (timelineCtx) {
            this.timelineChart = new Chart(timelineCtx.getContext('2d'), {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Alerts per Minute',
                        data: [],
                        borderColor: '#3b82f6',
                        backgroundColor: 'rgba(59, 130, 246, 0.1)',
                        fill: true,
                        tension: 0.4,
                        pointRadius: 3,
                        pointBackgroundColor: '#3b82f6'
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        x: {
                            grid: { color: '#334155' },
                            ticks: { color: '#94a3b8', maxRotation: 45 }
                        },
                        y: {
                            beginAtZero: true,
                            grid: { color: '#334155' },
                            ticks: { color: '#94a3b8', stepSize: 1 }
                        }
                    }
                }
            });
        }
    }

    connectWebSocket() {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/ws`;

        try {
            this.ws = new WebSocket(wsUrl);

            this.ws.onopen = () => {
                console.log('WebSocket connected');
                this.reconnectAttempts = 0;
                this.updateConnectionStatus(true);
            };

            this.ws.onclose = () => {
                console.log('WebSocket disconnected');
                this.updateConnectionStatus(false);
                this.attemptReconnect();
            };

            this.ws.onerror = (error) => {
                console.error('WebSocket error:', error);
            };

            this.ws.onmessage = (event) => {
                this.handleMessage(JSON.parse(event.data));
            };

            // Keep-alive ping
            setInterval(() => {
                if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                    this.ws.send('ping');
                }
            }, 30000);

        } catch (error) {
            console.error('Failed to connect WebSocket:', error);
            this.attemptReconnect();
        }
    }

    attemptReconnect() {
        if (this.reconnectAttempts < this.maxReconnectAttempts) {
            this.reconnectAttempts++;
            console.log(`Reconnecting... Attempt ${this.reconnectAttempts}`);
            setTimeout(() => this.connectWebSocket(), this.reconnectDelay);
        }
    }

    updateConnectionStatus(connected) {
        const statusEl = document.getElementById('status');
        if (statusEl) {
            statusEl.textContent = connected ? 'Connected' : 'Disconnected';
            statusEl.className = connected
                ? 'text-green-400 text-sm font-medium'
                : 'text-red-400 text-sm font-medium';
        }
    }

    handleMessage(data) {
        switch (data.type) {
            case 'init':
                this.handleInit(data);
                break;
            case 'new_alert':
                this.handleNewAlert(data.alert);
                break;
            case 'pong':
                // Keep-alive response
                break;
            default:
                console.log('Unknown message type:', data.type);
        }
    }

    handleInit(data) {
        this.categoryStats = data.stats?.by_category || {};
        this.updateCategoryChart();

        if (data.recent_alerts) {
            data.recent_alerts.forEach(alert => this.addAlertToUI(alert, false));
        }

        this.updateStats();
    }

    handleNewAlert(alert) {
        this.addAlertToUI(alert, true);
        this.updateStats();
    }

    addAlertToUI(alert, animate = true) {
        // Add to internal store
        this.alerts.unshift(alert);

        // Update statistics
        const category = alert.category || 'Other';
        this.categoryStats[category] = (this.categoryStats[category] || 0) + 1;
        this.sourceStats[alert.src_addr] = (this.sourceStats[alert.src_addr] || 0) + 1;

        // Update table
        this.addAlertRow(alert, animate);

        // Update charts
        this.updateCharts();

        // Keep alerts limited
        if (this.alerts.length > 1000) {
            this.alerts = this.alerts.slice(0, 1000);
        }
    }

    addAlertRow(alert, animate) {
        const table = document.getElementById('alerts-table');
        if (!table) return;

        // Remove "waiting" message
        const waitingRow = table.querySelector('td[colspan]');
        if (waitingRow) {
            waitingRow.parentElement.remove();
        }

        const row = document.createElement('tr');
        row.className = `border-b border-slate-700 hover:bg-slate-800 alert-${alert.severity_class}`;
        if (animate) {
            row.classList.add('alert-enter');
        }

        row.innerHTML = `
            <td class="py-3 pr-4 text-slate-300 font-mono text-xs">${this.formatTimestamp(alert.timestamp)}</td>
            <td class="py-3 pr-4">${this.getSeverityBadge(alert.priority)}</td>
            <td class="py-3 pr-4 text-slate-300">${alert.category || 'Other'}</td>
            <td class="py-3 pr-4 text-white font-medium">${this.escapeHtml(alert.msg)}</td>
            <td class="py-3 pr-4 text-slate-300 font-mono text-xs">${alert.src_addr}:${alert.src_port}</td>
            <td class="py-3 pr-4 text-slate-300 font-mono text-xs">${alert.dst_addr}:${alert.dst_port}</td>
            <td class="py-3 text-slate-300">${alert.proto}</td>
        `;

        table.insertBefore(row, table.firstChild);

        // Limit table rows
        while (table.children.length > 100) {
            table.removeChild(table.lastChild);
        }

        // Auto-scroll
        const autoScroll = document.getElementById('auto-scroll');
        if (autoScroll && autoScroll.checked) {
            table.parentElement.scrollTop = 0;
        }
    }

    formatTimestamp(timestamp) {
        if (!timestamp) return 'N/A';
        return timestamp;
    }

    getSeverityBadge(priority) {
        const badges = {
            1: '<span class="px-2 py-1 rounded text-xs font-medium bg-red-500 text-white">CRITICAL</span>',
            2: '<span class="px-2 py-1 rounded text-xs font-medium bg-yellow-500 text-black">WARNING</span>',
            3: '<span class="px-2 py-1 rounded text-xs font-medium bg-blue-500 text-white">INFO</span>'
        };
        return badges[priority] || badges[3];
    }

    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    updateStats() {
        const setTextContent = (id, value) => {
            const el = document.getElementById(id);
            if (el) el.textContent = value;
        };

        setTextContent('total-alerts', this.alerts.length);

        let critical = 0, warning = 0, info = 0;
        this.alerts.forEach(a => {
            if (a.priority === 1) critical++;
            else if (a.priority === 2) warning++;
            else info++;
        });

        setTextContent('critical-count', critical);
        setTextContent('warning-count', warning);
        setTextContent('info-count', info);
        setTextContent('unique-sources', Object.keys(this.sourceStats).length);

        this.updateTopSources();
    }

    updateTopSources() {
        const container = document.getElementById('top-sources');
        if (!container) return;

        const sorted = Object.entries(this.sourceStats)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 10);

        if (sorted.length === 0) {
            container.innerHTML = '<p class="text-slate-400 text-sm">No data yet...</p>';
            return;
        }

        const maxCount = sorted[0][1];

        container.innerHTML = sorted.map(([ip, count]) => {
            const width = (count / maxCount) * 100;
            return `
                <div class="flex items-center justify-between py-1">
                    <span class="text-slate-300 font-mono text-sm">${ip}</span>
                    <div class="flex items-center space-x-2">
                        <div class="w-20 h-2 bg-slate-700 rounded overflow-hidden">
                            <div class="h-2 bg-red-500 rounded" style="width: ${width}%"></div>
                        </div>
                        <span class="text-slate-400 text-sm w-8 text-right">${count}</span>
                    </div>
                </div>
            `;
        }).join('');
    }

    updateCharts() {
        this.updateCategoryChart();
        this.updateTimelineChart();
    }

    updateCategoryChart() {
        if (!this.categoryChart) return;

        const labels = Object.keys(this.categoryStats);
        const data = Object.values(this.categoryStats);

        this.categoryChart.data.labels = labels;
        this.categoryChart.data.datasets[0].data = data;
        this.categoryChart.update('none');
    }

    updateTimelineChart() {
        if (!this.timelineChart) return;

        const timeline = {};
        this.alerts.forEach(alert => {
            const match = (alert.timestamp || '').match(/(\d{2}:\d{2})/);
            if (match) {
                timeline[match[1]] = (timeline[match[1]] || 0) + 1;
            }
        });

        const sorted = Object.entries(timeline)
            .sort((a, b) => a[0].localeCompare(b[0]))
            .slice(-20);

        this.timelineChart.data.labels = sorted.map(([time]) => time);
        this.timelineChart.data.datasets[0].data = sorted.map(([, count]) => count);
        this.timelineChart.update('none');
    }

    setupEventListeners() {
        // Generate demo alerts button
        const demoBtn = document.querySelector('[onclick="generateDemoAlerts()"]');
        if (demoBtn) {
            demoBtn.onclick = () => this.generateDemoAlerts();
        }

        // Clear alerts button
        const clearBtn = document.querySelector('[onclick="clearAlerts()"]');
        if (clearBtn) {
            clearBtn.onclick = () => this.clearAlerts();
        }

        // Load more button
        const loadMoreBtn = document.querySelector('[onclick="loadMoreAlerts()"]');
        if (loadMoreBtn) {
            loadMoreBtn.onclick = () => this.loadMoreAlerts();
        }
    }

    async generateDemoAlerts() {
        try {
            const response = await fetch('/api/demo/generate', { method: 'POST' });
            const data = await response.json();
            console.log(data.message);
        } catch (error) {
            console.error('Error generating demo alerts:', error);
        }
    }

    clearAlerts() {
        this.alerts = [];
        this.categoryStats = {};
        this.sourceStats = {};

        const table = document.getElementById('alerts-table');
        if (table) {
            table.innerHTML = `
                <tr>
                    <td colspan="7" class="py-8 text-center text-slate-400">
                        Waiting for alerts...
                    </td>
                </tr>
            `;
        }

        this.updateStats();
        this.updateCharts();
    }

    async loadMoreAlerts() {
        try {
            const response = await fetch(`/api/alerts?limit=50&offset=${this.alerts.length}`);
            const data = await response.json();

            data.alerts.forEach(alert => {
                this.addAlertToUI(alert, false);
            });
        } catch (error) {
            console.error('Error loading alerts:', error);
        }
    }
}

// Global functions for onclick handlers
function generateDemoAlerts() {
    if (window.dashboard) {
        window.dashboard.generateDemoAlerts();
    }
}

function clearAlerts() {
    if (window.dashboard) {
        window.dashboard.clearAlerts();
    }
}

function loadMoreAlerts() {
    if (window.dashboard) {
        window.dashboard.loadMoreAlerts();
    }
}

// Initialize on DOM ready
document.addEventListener('DOMContentLoaded', () => {
    window.dashboard = new SnortDashboard();
});
