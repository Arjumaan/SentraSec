/**
 * API Service for Threat Detection System
 */

const API_BASE = '/api/v1';

class ApiService {
    constructor() {
        this.baseUrl = API_BASE;
    }

    async request(endpoint, options = {}) {
        const url = `${this.baseUrl}${endpoint}`;
        const response = await fetch(url, {
            headers: {
                'Content-Type': 'application/json',
                ...options.headers,
            },
            ...options,
        });

        if (!response.ok) {
            throw new Error(`API Error: ${response.status}`);
        }

        return response.json();
    }

    // Events
    async getEvents(params = {}) {
        const queryString = new URLSearchParams(params).toString();
        return this.request(`/events?${queryString}`);
    }

    async ingestEvent(event) {
        return this.request('/events', {
            method: 'POST',
            body: JSON.stringify(event),
        });
    }

    // Threats
    async getThreats(params = {}) {
        const queryString = new URLSearchParams(params).toString();
        return this.request(`/threats?${queryString}`);
    }

    async getThreat(threatId) {
        return this.request(`/threats/${threatId}`);
    }

    async updateThreatStatus(threatId, status) {
        return this.request(`/threats/${threatId}/status?status=${status}`, {
            method: 'PATCH',
        });
    }

    // Alerts
    async getAlerts(params = {}) {
        const queryString = new URLSearchParams(params).toString();
        return this.request(`/alerts?${queryString}`);
    }

    async acknowledgeAlert(alertId, userId = 'analyst') {
        return this.request(`/alerts/${alertId}/acknowledge?user_id=${userId}`, {
            method: 'POST',
        });
    }

    async updateAlert(alertId, data) {
        return this.request(`/alerts/${alertId}`, {
            method: 'PATCH',
            body: JSON.stringify(data),
        });
    }

    // Dashboard
    async getDashboardStats() {
        return this.request('/dashboard/stats');
    }

    async getTimeline(hours = 24) {
        return this.request(`/dashboard/timeline?hours=${hours}`);
    }

    async getRiskHeatmap() {
        return this.request('/dashboard/risk-heatmap');
    }

    // Assets
    async getAssets(params = {}) {
        const queryString = new URLSearchParams(params).toString();
        return this.request(`/assets?${queryString}`);
    }

    async createAsset(asset) {
        return this.request('/assets', {
            method: 'POST',
            body: JSON.stringify(asset),
        });
    }
}

export const api = new ApiService();

/**
 * WebSocket Service for Real-time Updates
 */
class WebSocketService {
    constructor() {
        this.ws = null;
        this.listeners = new Map();
        this.reconnectAttempts = 0;
        this.maxReconnectAttempts = 5;
    }

    connect(channel = 'dashboard') {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/ws/${channel}`;

        this.ws = new WebSocket(wsUrl);

        this.ws.onopen = () => {
            console.log('WebSocket connected');
            this.reconnectAttempts = 0;
            this.emit('connected', { channel });
        };

        this.ws.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                this.emit(data.type, data);
            } catch (e) {
                console.error('WebSocket message parse error:', e);
            }
        };

        this.ws.onclose = () => {
            console.log('WebSocket disconnected');
            this.emit('disconnected', {});
            this.attemptReconnect(channel);
        };

        this.ws.onerror = (error) => {
            console.error('WebSocket error:', error);
            this.emit('error', { error });
        };
    }

    attemptReconnect(channel) {
        if (this.reconnectAttempts < this.maxReconnectAttempts) {
            this.reconnectAttempts++;
            const delay = Math.min(1000 * Math.pow(2, this.reconnectAttempts), 30000);
            setTimeout(() => this.connect(channel), delay);
        }
    }

    subscribe(channel) {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this.ws.send(JSON.stringify({ action: 'subscribe', channel }));
        }
    }

    unsubscribe(channel) {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this.ws.send(JSON.stringify({ action: 'unsubscribe', channel }));
        }
    }

    on(event, callback) {
        if (!this.listeners.has(event)) {
            this.listeners.set(event, []);
        }
        this.listeners.get(event).push(callback);
    }

    off(event, callback) {
        if (this.listeners.has(event)) {
            const callbacks = this.listeners.get(event);
            const index = callbacks.indexOf(callback);
            if (index > -1) {
                callbacks.splice(index, 1);
            }
        }
    }

    emit(event, data) {
        if (this.listeners.has(event)) {
            this.listeners.get(event).forEach(callback => callback(data));
        }
    }

    disconnect() {
        if (this.ws) {
            this.ws.close();
            this.ws = null;
        }
    }
}

export const wsService = new WebSocketService();
export default api;
