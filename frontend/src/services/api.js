const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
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

export const siemApi = {
  getHealth: () => request('/system/health'),
  getOverview: (excludeNoise = true) =>
    request(`/dashboard/overview?exclude_filebeat_noise=${excludeNoise}`),
  getEvents: ({ page = 1, pageSize = 20, q = '', logFile = '', excludeNoise = true }) => {
    const params = new URLSearchParams({
      page: String(page),
      page_size: String(pageSize),
      exclude_filebeat_noise: String(excludeNoise),
    });
    if (q) params.set('q', q);
    if (logFile) params.set('log_file', logFile);
    return request(`/events?${params.toString()}`);
  },
  getEventDetail: (id) => request(`/events/${encodeURIComponent(id)}`),
  getAlerts: ({ severity = '', status = '' } = {}) => {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (status) params.set('status', status);
    return request(`/alerts?${params.toString()}`);
  },
  updateAlertStatus: (alertId, status) =>
    request(`/alerts/${encodeURIComponent(alertId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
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
  getNetworkAnalytics: () => request('/analytics/network'),
};
