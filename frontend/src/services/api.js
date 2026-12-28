const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api';
export const TOKEN_STORAGE_KEY = 'siem_access_token';

function getAuthHeaders(extra = {}) {
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  return {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...extra,
  };
}

function handleUnauthorized(status, path) {
  if (status === 401 && path !== '/auth/login') {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    window.dispatchEvent(new Event('siem-unauthorized'));
  }
}

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: getAuthHeaders({
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    }),
  });
  if (!res.ok) {
    handleUnauthorized(res.status, path);
    let errText = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      errText = data.detail || errText;
    } catch {
      // ignore
    }
    throw new Error(errText);
  }
  return res.json();
}

export async function downloadFile(path, filename) {
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'GET',
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    handleUnauthorized(res.status, path);
    let errText = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      errText = data.detail || errText;
    } catch {
      // ignore
    }
    throw new Error(errText);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export const siemApi = {
  login: (username, password) =>
    request('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  getMe: () => request('/auth/me'),
  getHealth: () => request('/system/health'),
  getOverview: (excludeNoise = true, timeRange = 'all') => {
    const params = new URLSearchParams({
      exclude_filebeat_noise: String(excludeNoise),
      time_range: timeRange || 'all',
    });
    return request(`/dashboard/overview?${params.toString()}`);
  },
  getEvents: ({ page = 1, pageSize = 20, q = '', logFile = '', excludeNoise = true, timeRange = 'all' }) => {
    const params = new URLSearchParams({
      page: String(page),
      page_size: String(pageSize),
      exclude_filebeat_noise: String(excludeNoise),
      time_range: timeRange || 'all',
    });
    if (q) params.set('q', q);
    if (logFile) params.set('log_file', logFile);
    return request(`/events?${params.toString()}`);
  },
  getEventDetail: (id) => request(`/events/${encodeURIComponent(id)}`),
  getAlerts: ({ severity = '', status = '', timeRange = 'all' } = {}) => {
    const params = new URLSearchParams({ time_range: timeRange || 'all' });
    if (severity) params.set('severity', severity);
    if (status) params.set('status', status);
    return request(`/alerts?${params.toString()}`);
  },
  updateAlertStatus: (alertId, status) =>
    request(`/alerts/${encodeURIComponent(alertId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  addAlertNote: (alertId, note) =>
    request(`/alerts/${encodeURIComponent(alertId)}/notes`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  exportAlerts: ({ format = 'csv', severity = '', status = '', timeRange = 'all' } = {}) => {
    const params = new URLSearchParams({ format, time_range: timeRange || 'all' });
    if (severity) params.set('severity', severity);
    if (status) params.set('status', status);
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    return downloadFile(`/alerts/export?${params.toString()}`, `siem_alerts_${stamp}.${format}`);
  },
  exportSingleAlert: (alertId, format = 'json') => {
    const safeId = String(alertId || 'incident').replace(/[^a-zA-Z0-9_-]/g, '_');
    return downloadFile(
      `/alerts/${encodeURIComponent(alertId)}/export?format=${format}`,
      `incident_${safeId}.${format}`
    );
  },
  getRules: () => request('/rules'),
  createRule: (payload) =>
    request('/rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateRule: (ruleId, payload) =>
    request(`/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  toggleRule: (ruleId, enabled) =>
    request(`/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  deleteRule: (ruleId) =>
    request(`/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    }),
  getNetworkAnalytics: (timeRange = 'all') => {
    const params = new URLSearchParams({ time_range: timeRange || 'all' });
    return request(`/analytics/network?${params.toString()}`);
  },
  downloadFile,
};
