#!/usr/bin/env python3
"""
Snort-based WAF System
A comprehensive Web Application Firewall with real-time monitoring
"""

import asyncio
import aiohttp
from aiohttp import web, WSMsgType
import json
import time
import subprocess
import threading
import xml.etree.ElementTree as ET
from datetime import datetime
import os
import re
import socket
from pathlib import Path
import logging
import uuid

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class SnortWAF:
    def __init__(self):
        self.alerts = []
        self.stats = {
            'total_requests': 0,
            'blocked_requests': 0,
            'allowed_requests': 0,
            'start_time': time.time()
        }
        self.websockets = set()
        self.log_dir = Path('./logs')
        self.log_dir.mkdir(exist_ok=True)
        self.snort_process = None
        self.target_host = '127.0.0.1'
        self.target_port = 3232
        self.rules_patterns = self._load_rules()
        
    def _load_rules(self):
        """Load and parse Snort rules for pattern matching"""
        patterns = []
        rules_file = Path('./rules/snort.rules')
        
        if rules_file.exists():
            with open(rules_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Extract content patterns from Snort rules
                        content_matches = re.findall(r'content:"([^"]+)"', line)
                        for content in content_matches:
                            patterns.append({
                                'pattern': content,
                                'rule': line,
                                'severity': 'high' if 'SQL' in line.upper() else 'medium'
                            })
        
        return patterns
    
    def _analyze_request(self, method, path, headers, body):
        """Analyze HTTP request for malicious patterns"""
        threats = []
        
        # Combine all request data for analysis
        request_data = f"{method} {path} {str(headers)} {body}"
        
        for rule in self.rules_patterns:
            if rule['pattern'].lower() in request_data.lower():
                threats.append({
                    'pattern': rule['pattern'],
                    'severity': rule['severity'],
                    'rule': rule['rule']
                })
        
        return threats
    
    def _log_alert(self, alert_data):
        """Log alert to XML file"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        log_file = self.log_dir / f"waf_alerts_{datetime.now().strftime('%Y%m%d')}.xml"
        
        # Create or append to XML log
        if log_file.exists():
            tree = ET.parse(log_file)
            root = tree.getroot()
        else:
            root = ET.Element('waf_alerts')
            tree = ET.ElementTree(root)
        
        # Add new alert
        alert_elem = ET.SubElement(root, 'alert')
        for key, value in alert_data.items():
            elem = ET.SubElement(alert_elem, key)
            elem.text = str(value)
        
        tree.write(log_file, xml_declaration=True, encoding='utf-8')
    
    async def _broadcast_alert(self, alert):
        """Broadcast alert to all connected WebSocket clients"""
        if self.websockets:
            message = json.dumps({
                'type': 'alert',
                'data': alert
            })
            disconnected = set()
            for ws in self.websockets:
                try:
                    await ws.send_str(message)
                except Exception:
                    disconnected.add(ws)
            
            # Remove disconnected clients
            self.websockets -= disconnected
    
    async def proxy_request(self, request):
        """Main proxy handler with WAF functionality"""
        start_time = time.time()
        self.stats['total_requests'] += 1
        
        # Extract request data
        method = request.method
        path = request.path_qs
        headers = dict(request.headers)
        body = await request.read()
        
        # Analyze request for threats
        threats = self._analyze_request(method, path, headers, body.decode('utf-8', errors='ignore'))
        
        if threats:
            # Block malicious request
            self.stats['blocked_requests'] += 1
            
            alert_data = {
                'id': str(uuid.uuid4()),
                'timestamp': datetime.now().isoformat(),
                'source_ip': request.remote,
                'method': method,
                'path': path,
                'threats': threats,
                'action': 'BLOCKED',
                'response_time': time.time() - start_time
            }
            
            self.alerts.append(alert_data)
            self._log_alert(alert_data)
            await self._broadcast_alert(alert_data)
            
            return web.Response(
                text="Request blocked by WAF",
                status=403,
                headers={'Content-Type': 'text/plain'}
            )
        
        # Forward request to target server
        try:
            timeout = aiohttp.ClientTimeout(total=30)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                url = f"http://{self.target_host}:{self.target_port}{path}"
                
                async with session.request(
                    method=method,
                    url=url,
                    headers=headers,
                    data=body
                ) as response:
                    self.stats['allowed_requests'] += 1
                    
                    # Log successful request
                    alert_data = {
                        'id': str(uuid.uuid4()),
                        'timestamp': datetime.now().isoformat(),
                        'source_ip': request.remote,
                        'method': method,
                        'path': path,
                        'threats': [],
                        'action': 'ALLOWED',
                        'response_time': time.time() - start_time,
                        'status_code': response.status
                    }
                    
                    self.alerts.append(alert_data)
                    self._log_alert(alert_data)
                    
                    # Forward response
                    response_body = await response.read()
                    return web.Response(
                        body=response_body,
                        status=response.status,
                        headers=response.headers
                    )
                    
        except Exception as e:
            logger.error(f"Error proxying request: {e}")
            return web.Response(text="Service temporarily unavailable", status=503)

class WAFDashboard:
    def __init__(self, waf):
        self.waf = waf
        
    async def dashboard_handler(self, request):
        """Serve the WAF dashboard"""
        html = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Snort WAF Dashboard</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0f0f23 0%, #1a1a2e 100%);
            color: #ffffff;
            min-height: 100vh;
            overflow-x: hidden;
        }
        
        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 20px;
        }
        
        .header {
            text-align: center;
            margin-bottom: 30px;
            position: relative;
        }
        
        .header::before {
            content: '';
            position: absolute;
            top: 0;
            left: 50%;
            transform: translateX(-50%);
            width: 100px;
            height: 4px;
            background: linear-gradient(90deg, #00ff88, #00ccff);
            border-radius: 2px;
        }
        
        h1 {
            font-size: 2.5em;
            margin-top: 20px;
            text-shadow: 0 0 20px rgba(0, 255, 136, 0.5);
            animation: glow 2s ease-in-out infinite alternate;
        }
        
        @keyframes glow {
            from { text-shadow: 0 0 20px rgba(0, 255, 136, 0.5); }
            to { text-shadow: 0 0 30px rgba(0, 255, 136, 0.8); }
        }
        
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .stat-card {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 15px;
            padding: 25px;
            text-align: center;
            transition: all 0.3s ease;
            position: relative;
            overflow: hidden;
        }
        
        .stat-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: linear-gradient(90deg, #00ff88, #00ccff);
        }
        
        .stat-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 10px 30px rgba(0, 255, 136, 0.3);
        }
        
        .stat-number {
            font-size: 2.5em;
            font-weight: bold;
            margin-bottom: 10px;
            color: #00ff88;
        }
        
        .stat-label {
            font-size: 1.1em;
            color: #cccccc;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        .alerts-section {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 30px;
        }
        
        .section-title {
            font-size: 1.5em;
            margin-bottom: 20px;
            color: #00ff88;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        .alert-item {
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 10px;
            padding: 15px;
            margin-bottom: 10px;
            transition: all 0.3s ease;
            animation: slideIn 0.5s ease-out;
        }
        
        @keyframes slideIn {
            from { opacity: 0; transform: translateX(-20px); }
            to { opacity: 1; transform: translateX(0); }
        }
        
        .alert-item:hover {
            border-color: #00ff88;
            box-shadow: 0 5px 15px rgba(0, 255, 136, 0.2);
        }
        
        .alert-blocked {
            border-left: 4px solid #ff4444;
        }
        
        .alert-allowed {
            border-left: 4px solid #00ff88;
        }
        
        .alert-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 8px;
        }
        
        .alert-time {
            color: #888;
            font-size: 0.9em;
        }
        
        .alert-status {
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.8em;
            font-weight: bold;
            text-transform: uppercase;
        }
        
        .status-blocked {
            background: rgba(255, 68, 68, 0.2);
            color: #ff4444;
        }
        
        .status-allowed {
            background: rgba(0, 255, 136, 0.2);
            color: #00ff88;
        }
        
        .alert-details {
            font-size: 0.9em;
            color: #ccc;
        }
        
        .threat-list {
            margin-top: 10px;
        }
        
        .threat-item {
            background: rgba(255, 68, 68, 0.1);
            border: 1px solid rgba(255, 68, 68, 0.3);
            border-radius: 5px;
            padding: 5px 10px;
            margin: 5px 0;
            font-size: 0.8em;
        }
        
        .connection-status {
            position: fixed;
            top: 20px;
            right: 20px;
            padding: 10px 20px;
            border-radius: 20px;
            font-size: 0.9em;
            font-weight: bold;
            z-index: 1000;
        }
        
        .connected {
            background: rgba(0, 255, 136, 0.2);
            color: #00ff88;
            border: 1px solid #00ff88;
        }
        
        .disconnected {
            background: rgba(255, 68, 68, 0.2);
            color: #ff4444;
            border: 1px solid #ff4444;
        }
        
        .pulse {
            animation: pulse 2s infinite;
        }
        
        @keyframes pulse {
            0% { opacity: 1; }
            50% { opacity: 0.5; }
            100% { opacity: 1; }
        }
        
        .no-alerts {
            text-align: center;
            color: #888;
            font-style: italic;
            padding: 40px;
        }
        
        .loading {
            text-align: center;
            padding: 20px;
        }
        
        .spinner {
            border: 3px solid rgba(0, 255, 136, 0.3);
            border-top: 3px solid #00ff88;
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
            margin: 0 auto 20px;
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Snort WAF Dashboard</h1>
            <p>Real-time Web Application Firewall Monitoring</p>
        </div>
        
        <div class="connection-status" id="connectionStatus">
            <span class="pulse">🔴 Connecting...</span>
        </div>
        
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-number" id="totalRequests">0</div>
                <div class="stat-label">Total Requests</div>
            </div>
            <div class="stat-card">
                <div class="stat-number" id="blockedRequests">0</div>
                <div class="stat-label">Blocked Requests</div>
            </div>
            <div class="stat-card">
                <div class="stat-number" id="allowedRequests">0</div>
                <div class="stat-label">Allowed Requests</div>
            </div>
            <div class="stat-card">
                <div class="stat-number" id="uptime">0s</div>
                <div class="stat-label">Uptime</div>
            </div>
        </div>
        
        <div class="alerts-section">
            <div class="section-title">
                🚨 Real-time Alerts
            </div>
            <div id="alertsList">
                <div class="loading">
                    <div class="spinner"></div>
                    <p>Loading alerts...</p>
                </div>
            </div>
        </div>
    </div>
    
    <script>
        let socket = null;
        let reconnectTimeout = null;
        
        function connect() {
            const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            const wsUrl = `${protocol}//${window.location.host}/ws`;
            
            socket = new WebSocket(wsUrl);
            
            socket.onopen = function() {
                console.log('Connected to WAF');
                document.getElementById('connectionStatus').innerHTML = '<span class="connected">🟢 Connected</span>';
                document.getElementById('connectionStatus').className = 'connection-status connected';
                
                if (reconnectTimeout) {
                    clearTimeout(reconnectTimeout);
                    reconnectTimeout = null;
                }
            };
            
            socket.onmessage = function(event) {
                const data = JSON.parse(event.data);
                
                if (data.type === 'stats') {
                    updateStats(data.data);
                } else if (data.type === 'alert') {
                    addAlert(data.data);
                } else if (data.type === 'alerts') {
                    updateAlerts(data.data);
                }
            };
            
            socket.onclose = function() {
                console.log('Disconnected from WAF');
                document.getElementById('connectionStatus').innerHTML = '<span class="disconnected pulse">🔴 Disconnected</span>';
                document.getElementById('connectionStatus').className = 'connection-status disconnected';
                
                // Attempt to reconnect
                reconnectTimeout = setTimeout(connect, 3000);
            };
            
            socket.onerror = function(error) {
                console.error('WebSocket error:', error);
            };
        }
        
        function updateStats(stats) {
            document.getElementById('totalRequests').textContent = stats.total_requests;
            document.getElementById('blockedRequests').textContent = stats.blocked_requests;
            document.getElementById('allowedRequests').textContent = stats.allowed_requests;
            
            const uptime = Math.floor(Date.now() / 1000 - stats.start_time);
            document.getElementById('uptime').textContent = formatUptime(uptime);
        }
        
        function formatUptime(seconds) {
            const hours = Math.floor(seconds / 3600);
            const minutes = Math.floor((seconds % 3600) / 60);
            const secs = seconds % 60;
            
            if (hours > 0) {
                return `${hours}h ${minutes}m ${secs}s`;
            } else if (minutes > 0) {
                return `${minutes}m ${secs}s`;
            } else {
                return `${secs}s`;
            }
        }
        
        function addAlert(alert) {
            const alertsList = document.getElementById('alertsList');
            const alertElement = createAlertElement(alert);
            
            if (alertsList.firstChild && alertsList.firstChild.className === 'loading') {
                alertsList.innerHTML = '';
            }
            
            alertsList.insertBefore(alertElement, alertsList.firstChild);
            
            // Keep only the last 50 alerts
            while (alertsList.children.length > 50) {
                alertsList.removeChild(alertsList.lastChild);
            }
        }
        
        function updateAlerts(alerts) {
            const alertsList = document.getElementById('alertsList');
            alertsList.innerHTML = '';
            
            if (alerts.length === 0) {
                alertsList.innerHTML = '<div class="no-alerts">No alerts yet. System is monitoring...</div>';
                return;
            }
            
            alerts.slice(-50).reverse().forEach(alert => {
                alertsList.appendChild(createAlertElement(alert));
            });
        }
        
        function createAlertElement(alert) {
            const alertDiv = document.createElement('div');
            alertDiv.className = `alert-item ${alert.action === 'BLOCKED' ? 'alert-blocked' : 'alert-allowed'}`;
            
            const threatsList = alert.threats && alert.threats.length > 0 ? 
                alert.threats.map(threat => `<div class="threat-item">⚠️ ${threat.pattern} (${threat.severity})</div>`).join('') : 
                '';
            
            alertDiv.innerHTML = `
                <div class="alert-header">
                    <span class="alert-time">${new Date(alert.timestamp).toLocaleString()}</span>
                    <span class="alert-status ${alert.action === 'BLOCKED' ? 'status-blocked' : 'status-allowed'}">
                        ${alert.action}
                    </span>
                </div>
                <div class="alert-details">
                    <strong>${alert.method}</strong> ${alert.path} from ${alert.source_ip}
                    ${alert.status_code ? `(${alert.status_code})` : ''}
                    <span style="float: right;">${(alert.response_time * 1000).toFixed(2)}ms</span>
                </div>
                ${threatsList ? `<div class="threat-list">${threatsList}</div>` : ''}
            `;
            
            return alertDiv;
        }
        
        // Initialize connection
        connect();
        
        // Request initial data
        setTimeout(() => {
            if (socket && socket.readyState === WebSocket.OPEN) {
                socket.send(JSON.stringify({type: 'get_stats'}));
                socket.send(JSON.stringify({type: 'get_alerts'}));
            }
        }, 1000);
    </script>
</body>
</html>
        '''
        return web.Response(text=html, content_type='text/html')
    
    async def websocket_handler(self, request):
        """Handle WebSocket connections for real-time updates"""
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        
        self.waf.websockets.add(ws)
        
        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    data = json.loads(msg.data)
                    
                    if data.get('type') == 'get_stats':
                        await ws.send_str(json.dumps({
                            'type': 'stats',
                            'data': self.waf.stats
                        }))
                    elif data.get('type') == 'get_alerts':
                        await ws.send_str(json.dumps({
                            'type': 'alerts',
                            'data': self.waf.alerts[-50:]  # Last 50 alerts
                        }))
                elif msg.type == WSMsgType.ERROR:
                    logger.error(f'WebSocket error: {ws.exception()}')
        except Exception as e:
            logger.error(f'WebSocket handler error: {e}')
        finally:
            self.waf.websockets.discard(ws)
        
        return ws

async def create_waf_app():
    """Create the WAF application"""
    waf = SnortWAF()
    dashboard = WAFDashboard(waf)
    
    app = web.Application()
    
    # Dashboard routes
    app.router.add_get('/dashboard', dashboard.dashboard_handler)
    app.router.add_get('/ws', dashboard.websocket_handler)
    
    # Proxy all other requests
    app.router.add_route('*', '/{path:.*}', waf.proxy_request)
    
    return app

async def create_client_app():
    """Create the client application (simple login page)"""
    async def login_page(request):
        html = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Login</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
        }
        
        .login-container {
            background: white;
            padding: 40px;
            border-radius: 20px;
            box-shadow: 0 15px 35px rgba(0, 0, 0, 0.1);
            width: 100%;
            max-width: 400px;
        }
        
        h1 {
            text-align: center;
            margin-bottom: 30px;
            color: #333;
            font-size: 2em;
        }
        
        .form-group {
            margin-bottom: 20px;
        }
        
        label {
            display: block;
            margin-bottom: 5px;
            color: #555;
            font-weight: 500;
        }
        
        input[type="text"], input[type="password"] {
            width: 100%;
            padding: 12px;
            border: 2px solid #ddd;
            border-radius: 8px;
            font-size: 16px;
            transition: border-color 0.3s;
        }
        
        input[type="text"]:focus, input[type="password"]:focus {
            outline: none;
            border-color: #667eea;
        }
        
        .login-btn {
            width: 100%;
            padding: 12px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            border-radius: 8px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            transition: transform 0.3s;
        }
        
        .login-btn:hover {
            transform: translateY(-2px);
        }
        
        .test-section {
            margin-top: 30px;
            padding-top: 30px;
            border-top: 2px solid #eee;
        }
        
        .test-btn {
            width: 100%;
            padding: 10px;
            margin: 5px 0;
            border: 2px solid #ff6b6b;
            background: white;
            color: #ff6b6b;
            border-radius: 8px;
            cursor: pointer;
            font-size: 14px;
            transition: all 0.3s;
        }
        
        .test-btn:hover {
            background: #ff6b6b;
            color: white;
        }
        
        .test-title {
            text-align: center;
            color: #888;
            margin-bottom: 15px;
            font-size: 14px;
        }
        
        .info {
            background: #e3f2fd;
            border: 1px solid #2196f3;
            border-radius: 8px;
            padding: 15px;
            margin-top: 20px;
            font-size: 14px;
            color: #1976d2;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <h1>🔐 Secure Login</h1>
        
        <form id="loginForm" action="/login" method="POST">
            <div class="form-group">
                <label for="username">Username:</label>
                <input type="text" id="username" name="username" required>
            </div>
            
            <div class="form-group">
                <label for="password">Password:</label>
                <input type="password" id="password" name="password" required>
            </div>
            
            <button type="submit" class="login-btn">Login</button>
        </form>
        
        <div class="test-section">
            <div class="test-title">Test WAF Detection (These will be blocked)</div>
            <button class="test-btn" onclick="testSQLInjection()">Test SQL Injection</button>
            <button class="test-btn" onclick="testXSS()">Test XSS Attack</button>
            <button class="test-btn" onclick="testCommandInjection()">Test Command Injection</button>
        </div>
        
        <div class="info">
            <strong>ℹ️ Info:</strong> This page is protected by Snort WAF. 
            Monitor the dashboard at <a href="/dashboard" target="_blank">localhost:6464/dashboard</a>
        </div>
    </div>
    
    <script>
        document.getElementById('loginForm').addEventListener('submit', function(e) {
            e.preventDefault();
            
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            
            fetch('/login', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                },
                body: `username=${encodeURIComponent(username)}&password=${encodeURIComponent(password)}`
            })
            .then(response => response.text())
            .then(data => {
                alert(data);
            })
            .catch(error => {
                alert('Login failed: ' + error);
            });
        });
        
        function testSQLInjection() {
            document.getElementById('username').value = "admin' OR '1'='1";
            document.getElementById('password').value = "password";
            alert('SQL Injection payload inserted. Click Login to test WAF.');
        }
        
        function testXSS() {
            document.getElementById('username').value = '<script>alert("XSS")</script>';
            document.getElementById('password').value = 'password';
            alert('XSS payload inserted. Click Login to test WAF.');
        }
        
        function testCommandInjection() {
            document.getElementById('username').value = 'admin; rm -rf /';
            document.getElementById('password').value = 'password';
            alert('Command Injection payload inserted. Click Login to test WAF.');
        }
    </script>
</body>
</html>
        '''
        return web.Response(text=html, content_type='text/html')
    
    async def login_handler(request):
        """Handle login POST requests"""
        data = await request.post()
        username = data.get('username', '')
        password = data.get('password', '')
        
        # Simple authentication (in real app, use proper auth)
        if username == 'admin' and password == 'password':
            return web.Response(text='Login successful! Welcome, admin.', content_type='text/plain')
        else:
            return web.Response(text='Invalid credentials. Please try again.', content_type='text/plain', status=401)
    
    app = web.Application()
    app.router.add_get('/', login_page)
    app.router.add_get('/login', login_page)
    app.router.add_post('/login', login_handler)
    
    return app

async def main():
    """Main function to run both applications"""
    
    # Create applications
    waf_app = await create_waf_app()
    client_app = await create_client_app()
    
    # Create runners
    waf_runner = web.AppRunner(waf_app)
    client_runner = web.AppRunner(client_app)
    
    await waf_runner.setup()
    await client_runner.setup()
    
    # Create sites
    waf_site = web.TCPSite(waf_runner, 'localhost', 6464)
    client_site = web.TCPSite(client_runner, 'localhost', 3232)
    
    # Start servers
    await waf_site.start()
    await client_site.start()
    
    print("🚀 Snort WAF System Started!")
    print("=" * 50)
    print(f"📊 WAF Dashboard: http://localhost:6464/dashboard")
    print(f"🔐 Client Website: http://localhost:3232")
    print(f"🛡️  WAF Proxy: http://localhost:6464 (proxies to :3232)")
    print("=" * 50)
    print("📝 Features:")
    print("  • Real-time threat detection")
    print("  • WebSocket-based live dashboard")
    print("  • XML logging in ./logs/ directory")
    print("  • SQL Injection detection")
    print("  • XSS protection")
    print("  • Command injection prevention")
    print("=" * 50)
    print("🔍 Testing:")
    print("  1. Access the client site directly: http://localhost:3232")
    print("  2. Access via WAF proxy: http://localhost:6464")
    print("  3. Monitor dashboard: http://localhost:6464/dashboard")
    print("  4. Try malicious payloads to test detection")
    print("=" * 50)
    print("Press Ctrl+C to stop the servers")
    
    try:
        # Keep the servers running
        await asyncio.Event().wait()
    except KeyboardInterrupt:
        print("\n🛑 Shutting down servers...")
        await waf_runner.cleanup()
        await client_runner.cleanup()

if __name__ == '__main__':
    # Create logs directory
    os.makedirs('./logs', exist_ok=True)
    
    # Run the application
    asyncio.run(main())
