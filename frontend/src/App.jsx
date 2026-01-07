import React, { useState, useEffect } from 'react';
import {
    Shield, AlertTriangle, Activity, Server, Users,
    Eye, Settings, Bell, Search, Clock, TrendingUp,
    TrendingDown, AlertCircle, CheckCircle, XCircle,
    Zap, Target, Globe, Lock, FileWarning, BarChart3,
    PieChart, LineChart, Layers, Database, Wifi
} from 'lucide-react';
import {
    LineChart as RechartsLineChart, Line, AreaChart, Area,
    BarChart, Bar, PieChart as RechartsPieChart, Pie, Cell,
    XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from 'recharts';

// Sample data for demo
const sampleThreats = [
    { id: 'th-1a2b3c', timestamp: new Date(Date.now() - 300000), type: 'Port Scan', category: 'network', severity: 'high', confidence: 0.92, status: 'active', sourceIp: '185.220.101.42', destIp: '192.168.1.100' },
    { id: 'th-4d5e6f', timestamp: new Date(Date.now() - 900000), type: 'Brute Force', category: 'identity', severity: 'critical', confidence: 0.98, status: 'investigating', sourceIp: '103.45.67.89', destIp: '192.168.1.50' },
    { id: 'th-7g8h9i', timestamp: new Date(Date.now() - 1800000), type: 'C2 Beaconing', category: 'network', severity: 'critical', confidence: 0.87, status: 'active', sourceIp: '192.168.1.25', destIp: '45.33.32.156' },
    { id: 'th-0j1k2l', timestamp: new Date(Date.now() - 3600000), type: 'Privilege Escalation', category: 'endpoint', severity: 'high', confidence: 0.79, status: 'contained', sourceIp: '192.168.1.150', destIp: '-' },
    { id: 'th-3m4n5o', timestamp: new Date(Date.now() - 7200000), type: 'Lateral Movement', category: 'identity', severity: 'high', confidence: 0.85, status: 'investigating', sourceIp: '192.168.1.75', destIp: '192.168.1.200' },
    { id: 'th-6p7q8r', timestamp: new Date(Date.now() - 10800000), type: 'Data Exfiltration', category: 'network', severity: 'critical', confidence: 0.91, status: 'active', sourceIp: '192.168.1.30', destIp: '198.51.100.1' },
    { id: 'th-9s0t1u', timestamp: new Date(Date.now() - 14400000), type: 'Malware Activity', category: 'endpoint', severity: 'medium', confidence: 0.72, status: 'resolved', sourceIp: '192.168.1.85', destIp: '-' },
    { id: 'th-2v3w4x', timestamp: new Date(Date.now() - 18000000), type: 'DNS Tunneling', category: 'network', severity: 'medium', confidence: 0.68, status: 'contained', sourceIp: '192.168.1.120', destIp: '8.8.8.8' },
];

const timelineData = [
    { time: '00:00', threats: 12, events: 450 },
    { time: '04:00', threats: 8, events: 320 },
    { time: '08:00', threats: 25, events: 890 },
    { time: '12:00', threats: 42, events: 1200 },
    { time: '16:00', threats: 38, events: 1050 },
    { time: '20:00', threats: 28, events: 780 },
    { time: 'Now', threats: 15, events: 520 },
];

const categoryData = [
    { name: 'Network', value: 45, color: '#00e5cc' },
    { name: 'Endpoint', value: 28, color: '#0080ff' },
    { name: 'Identity', value: 18, color: '#ff6d00' },
    { name: 'APT', value: 9, color: '#ff1744' },
];

const severityData = [
    { severity: 'Critical', count: 8, color: '#ff1744' },
    { severity: 'High', count: 15, color: '#ff6d00' },
    { severity: 'Medium', count: 22, color: '#ffab00' },
    { severity: 'Low', count: 12, color: '#00e676' },
];

function App() {
    const [activeNav, setActiveNav] = useState('dashboard');
    const [currentTime, setCurrentTime] = useState(new Date());
    const [stats, setStats] = useState({
        totalEvents: 24567,
        activeThreats: 12,
        criticalAlerts: 3,
        systemHealth: 98.5
    });

    useEffect(() => {
        const timer = setInterval(() => {
            setCurrentTime(new Date());
        }, 1000);
        return () => clearInterval(timer);
    }, []);

    const formatTime = (date) => {
        return date.toLocaleTimeString('en-US', {
            hour12: false,
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    };

    const formatTimestamp = (date) => {
        const diff = (Date.now() - date.getTime()) / 1000;
        if (diff < 60) return 'Just now';
        if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
        if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
        return date.toLocaleDateString();
    };

    return (
        <div className="app">
            {/* Sidebar */}
            <aside className="sidebar">
                <div className="sidebar-header">
                    <div className="sidebar-logo">
                        <Shield size={24} color="white" />
                    </div>
                    <div>
                        <div className="sidebar-title">SentraSec</div>
                        <div className="sidebar-subtitle">Behavioral Intelligence for Modern Defense</div>
                    </div>
                </div>

                <nav className="sidebar-nav">
                    <div className="nav-section">
                        <div className="nav-section-title">Overview</div>
                        <div
                            className={`nav-item ${activeNav === 'dashboard' ? 'active' : ''}`}
                            onClick={() => setActiveNav('dashboard')}
                        >
                            <Activity className="nav-item-icon" size={18} />
                            <span>Dashboard</span>
                        </div>
                        <div
                            className={`nav-item ${activeNav === 'threats' ? 'active' : ''}`}
                            onClick={() => setActiveNav('threats')}
                        >
                            <AlertTriangle className="nav-item-icon" size={18} />
                            <span>Threats</span>
                            <span className="nav-item-badge">{stats.activeThreats}</span>
                        </div>
                        <div
                            className={`nav-item ${activeNav === 'alerts' ? 'active' : ''}`}
                            onClick={() => setActiveNav('alerts')}
                        >
                            <Bell className="nav-item-icon" size={18} />
                            <span>Alerts</span>
                            <span className="nav-item-badge">{stats.criticalAlerts}</span>
                        </div>
                    </div>

                    <div className="nav-section">
                        <div className="nav-section-title">Analysis</div>
                        <div
                            className={`nav-item ${activeNav === 'timeline' ? 'active' : ''}`}
                            onClick={() => setActiveNav('timeline')}
                        >
                            <Clock className="nav-item-icon" size={18} />
                            <span>Timeline</span>
                        </div>
                        <div
                            className={`nav-item ${activeNav === 'behavior' ? 'active' : ''}`}
                            onClick={() => setActiveNav('behavior')}
                        >
                            <Users className="nav-item-icon" size={18} />
                            <span>User Behavior</span>
                        </div>
                        <div
                            className={`nav-item ${activeNav === 'network' ? 'active' : ''}`}
                            onClick={() => setActiveNav('network')}
                        >
                            <Globe className="nav-item-icon" size={18} />
                            <span>Network Map</span>
                        </div>
                    </div>

                    <div className="nav-section">
                        <div className="nav-section-title">System</div>
                        <div
                            className={`nav-item ${activeNav === 'assets' ? 'active' : ''}`}
                            onClick={() => setActiveNav('assets')}
                        >
                            <Server className="nav-item-icon" size={18} />
                            <span>Assets</span>
                        </div>
                        <div
                            className={`nav-item ${activeNav === 'rules' ? 'active' : ''}`}
                            onClick={() => setActiveNav('rules')}
                        >
                            <Layers className="nav-item-icon" size={18} />
                            <span>Detection Rules</span>
                        </div>
                        <div
                            className={`nav-item ${activeNav === 'settings' ? 'active' : ''}`}
                            onClick={() => setActiveNav('settings')}
                        >
                            <Settings className="nav-item-icon" size={18} />
                            <span>Settings</span>
                        </div>
                    </div>
                </nav>
            </aside>

            {/* Main Content */}
            <main className="main-content">
                {/* Header */}
                <header className="header">
                    <div className="header-left">
                        <h1 className="header-title">Security Operations Center</h1>
                        <div className="header-time">
                            <Clock size={14} style={{ marginRight: '6px', opacity: 0.7 }} />
                            {formatTime(currentTime)}
                        </div>
                    </div>
                    <div className="header-right">
                        <div className="header-status">
                            <span className={`status-dot ${stats.criticalAlerts > 0 ? 'critical' : ''}`}></span>
                            <span>{stats.criticalAlerts > 0 ? 'Active Incidents' : 'All Systems Normal'}</span>
                        </div>
                        <button className="btn btn-secondary">
                            <Search size={16} />
                            Search
                        </button>
                    </div>
                </header>

                {/* Dashboard Content */}
                <div className="dashboard-content">
                    {/* Stats Grid */}
                    <div className="stats-grid">
                        <div className="stat-card fade-in">
                            <div className="stat-header">
                                <span className="stat-title">Events (24h)</span>
                                <div className="stat-icon">
                                    <Database size={20} />
                                </div>
                            </div>
                            <div className="stat-value">{stats.totalEvents.toLocaleString()}</div>
                            <div className="stat-change positive">
                                <TrendingUp size={14} />
                                +12.5% from yesterday
                            </div>
                        </div>

                        <div className="stat-card fade-in" style={{ animationDelay: '0.1s' }}>
                            <div className="stat-header">
                                <span className="stat-title">Active Threats</span>
                                <div className="stat-icon">
                                    <AlertTriangle size={20} />
                                </div>
                            </div>
                            <div className="stat-value">{stats.activeThreats}</div>
                            <div className="stat-change negative">
                                <TrendingUp size={14} />
                                +3 in last hour
                            </div>
                        </div>

                        <div className="stat-card critical fade-in" style={{ animationDelay: '0.2s' }}>
                            <div className="stat-header">
                                <span className="stat-title">Critical Alerts</span>
                                <div className="stat-icon critical">
                                    <Zap size={20} />
                                </div>
                            </div>
                            <div className="stat-value">{stats.criticalAlerts}</div>
                            <div className="stat-change negative">
                                <AlertCircle size={14} />
                                Requires immediate attention
                            </div>
                        </div>

                        <div className="stat-card fade-in" style={{ animationDelay: '0.3s' }}>
                            <div className="stat-header">
                                <span className="stat-title">System Health</span>
                                <div className="stat-icon">
                                    <Activity size={20} />
                                </div>
                            </div>
                            <div className="stat-value">{stats.systemHealth}%</div>
                            <div className="stat-change positive">
                                <CheckCircle size={14} />
                                All systems operational
                            </div>
                        </div>
                    </div>

                    {/* Charts Grid */}
                    <div className="charts-grid">
                        {/* Threat Timeline Chart */}
                        <div className="chart-card fade-in">
                            <div className="chart-header">
                                <h3 className="chart-title">
                                    <LineChart size={18} className="chart-title-icon" />
                                    Threat Activity Timeline
                                </h3>
                                <div className="chart-actions">
                                    <button className="chart-action-btn active">24h</button>
                                    <button className="chart-action-btn">7d</button>
                                    <button className="chart-action-btn">30d</button>
                                </div>
                            </div>
                            <ResponsiveContainer width="100%" height={280}>
                                <AreaChart data={timelineData}>
                                    <defs>
                                        <linearGradient id="threatGradient" x1="0" y1="0" x2="0" y2="1">
                                            <stop offset="5%" stopColor="#ff1744" stopOpacity={0.3} />
                                            <stop offset="95%" stopColor="#ff1744" stopOpacity={0} />
                                        </linearGradient>
                                        <linearGradient id="eventGradient" x1="0" y1="0" x2="0" y2="1">
                                            <stop offset="5%" stopColor="#00e5cc" stopOpacity={0.3} />
                                            <stop offset="95%" stopColor="#00e5cc" stopOpacity={0} />
                                        </linearGradient>
                                    </defs>
                                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.1)" />
                                    <XAxis dataKey="time" stroke="#64748b" fontSize={12} />
                                    <YAxis stroke="#64748b" fontSize={12} />
                                    <Tooltip
                                        contentStyle={{
                                            background: '#1a222d',
                                            border: '1px solid rgba(148, 163, 184, 0.1)',
                                            borderRadius: '8px'
                                        }}
                                    />
                                    <Area type="monotone" dataKey="events" stroke="#00e5cc" fillOpacity={1} fill="url(#eventGradient)" />
                                    <Area type="monotone" dataKey="threats" stroke="#ff1744" fillOpacity={1} fill="url(#threatGradient)" />
                                </AreaChart>
                            </ResponsiveContainer>
                        </div>

                        {/* Threat Distribution */}
                        <div className="chart-card fade-in" style={{ animationDelay: '0.1s' }}>
                            <div className="chart-header">
                                <h3 className="chart-title">
                                    <PieChart size={18} className="chart-title-icon" />
                                    Threat Categories
                                </h3>
                            </div>
                            <ResponsiveContainer width="100%" height={280}>
                                <RechartsPieChart>
                                    <Pie
                                        data={categoryData}
                                        cx="50%"
                                        cy="50%"
                                        innerRadius={60}
                                        outerRadius={100}
                                        paddingAngle={5}
                                        dataKey="value"
                                    >
                                        {categoryData.map((entry, index) => (
                                            <Cell key={`cell-${index}`} fill={entry.color} />
                                        ))}
                                    </Pie>
                                    <Tooltip
                                        contentStyle={{
                                            background: '#1a222d',
                                            border: '1px solid rgba(148, 163, 184, 0.1)',
                                            borderRadius: '8px'
                                        }}
                                    />
                                    <Legend
                                        verticalAlign="bottom"
                                        iconType="circle"
                                        formatter={(value) => <span style={{ color: '#94a3b8' }}>{value}</span>}
                                    />
                                </RechartsPieChart>
                            </ResponsiveContainer>
                        </div>
                    </div>

                    {/* Severity Distribution Bar Chart */}
                    <div className="chart-card fade-in" style={{ marginBottom: 'var(--space-xl)' }}>
                        <div className="chart-header">
                            <h3 className="chart-title">
                                <BarChart3 size={18} className="chart-title-icon" />
                                Threat Severity Distribution
                            </h3>
                        </div>
                        <ResponsiveContainer width="100%" height={200}>
                            <BarChart data={severityData} layout="vertical">
                                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.1)" />
                                <XAxis type="number" stroke="#64748b" fontSize={12} />
                                <YAxis type="category" dataKey="severity" stroke="#64748b" fontSize={12} width={80} />
                                <Tooltip
                                    contentStyle={{
                                        background: '#1a222d',
                                        border: '1px solid rgba(148, 163, 184, 0.1)',
                                        borderRadius: '8px'
                                    }}
                                />
                                <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                                    {severityData.map((entry, index) => (
                                        <Cell key={`cell-${index}`} fill={entry.color} />
                                    ))}
                                </Bar>
                            </BarChart>
                        </ResponsiveContainer>
                    </div>

                    {/* Threat Table */}
                    <div className="threat-table-container fade-in">
                        <div className="threat-table-header">
                            <h3 className="threat-table-title">
                                <FileWarning size={18} className="chart-title-icon" />
                                Recent Threats
                            </h3>
                            <button className="btn btn-secondary">
                                View All
                            </button>
                        </div>
                        <table className="threat-table">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Time</th>
                                    <th>Type</th>
                                    <th>Severity</th>
                                    <th>Confidence</th>
                                    <th>Source IP</th>
                                    <th>Status</th>
                                    <th>Action</th>
                                </tr>
                            </thead>
                            <tbody>
                                {sampleThreats.map((threat) => (
                                    <tr key={threat.id}>
                                        <td>
                                            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}>
                                                {threat.id}
                                            </span>
                                        </td>
                                        <td>
                                            <span className="timeline-meta">{formatTimestamp(threat.timestamp)}</span>
                                        </td>
                                        <td>
                                            <span style={{ fontWeight: 500 }}>{threat.type}</span>
                                        </td>
                                        <td>
                                            <span className={`severity-badge ${threat.severity}`}>
                                                {threat.severity}
                                            </span>
                                        </td>
                                        <td>
                                            <div className="confidence-score">
                                                <div className="confidence-bar">
                                                    <div
                                                        className={`confidence-fill ${threat.confidence > 0.8 ? 'high' : threat.confidence > 0.6 ? 'medium' : 'low'}`}
                                                        style={{ width: `${threat.confidence * 100}%` }}
                                                    ></div>
                                                </div>
                                                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                                    {(threat.confidence * 100).toFixed(0)}%
                                                </span>
                                            </div>
                                        </td>
                                        <td>
                                            <span className="ip-address">{threat.sourceIp}</span>
                                        </td>
                                        <td>
                                            <span className={`status-badge ${threat.status}`}>
                                                {threat.status}
                                            </span>
                                        </td>
                                        <td>
                                            <button className="action-btn">Investigate</button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </div>
            </main>
        </div>
    );
}

export default App;
