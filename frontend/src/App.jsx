import React, { useState, useEffect, useCallback } from 'react';
import {
  ConfigProvider,
  Layout,
  Menu,
  Card,
  Row,
  Col,
  Statistic,
  Table,
  Tag,
  Input,
  Select,
  Switch,
  Button,
  Drawer,
  Tabs,
  Badge,
  Space,
  Typography,
  Alert,
  Descriptions,
  Timeline,
  Popconfirm,
  List,
  Spin,
  message,
  theme,
} from 'antd';
import {
  DashboardOutlined,
  FileSearchOutlined,
  AlertOutlined,
  GlobalOutlined,
  SafetyCertificateOutlined,
  CloudServerOutlined,
  ReloadOutlined,
  EyeOutlined,
  PlusOutlined,
  EditOutlined,
  DeleteOutlined,
  DownloadOutlined,
  LogoutOutlined,
  UserOutlined,
  ClockCircleOutlined,
} from '@ant-design/icons';
import { siemApi, TOKEN_STORAGE_KEY } from './services/api';
import RuleModal from './components/RuleModal';
import LoginScreen from './components/LoginScreen';
import { HorizontalBarList, ResourceGauge, TimeSeriesBarChart } from './components/Charts';

const { Header, Sider, Content } = Layout;
const { Title, Text } = Typography;

const SEVERITY_COLORS = {
  Critical: 'magenta',
  High: 'red',
  Medium: 'orange',
  Low: 'blue',
};

const STATUS_COLORS = {
  New: 'red',
  Investigating: 'gold',
  Resolved: 'green',
  'False Positive': 'default',
};

const RULE_TYPE_COLORS = {
  single: 'blue',
  threshold: 'orange',
  sequence: 'purple',
};

const TIME_RANGE_OPTIONS = [
  { value: 'all', label: 'Tất cả thời gian' },
  { value: '15m', label: '15 phút qua' },
  { value: '1h', label: '1 giờ qua' },
  { value: '6h', label: '6 giờ qua' },
  { value: '24h', label: '24 giờ qua' },
  { value: '7d', label: '7 ngày qua' },
];

function formatUptime(seconds) {
  const s = Number(seconds || 0);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

export default function App() {
  const [authUser, setAuthUser] = useState(null);
  const [authChecking, setAuthChecking] = useState(true);

  const [activeTab, setActiveTab] = useState('overview');
  const [timeRange, setTimeRange] = useState('all');
  const [autoRefresh, setAutoRefresh] = useState(false);

  const [health, setHealth] = useState(null);
  const [overview, setOverview] = useState(null);
  const [eventsData, setEventsData] = useState({ total: 0, items: [], page: 1, pageSize: 15 });
  const [eventFilter, setEventFilter] = useState({ q: '', logFile: '', excludeNoise: true });
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [selectedAlertTimeline, setSelectedAlertTimeline] = useState(null);
  const [noteInput, setNoteInput] = useState('');
  const [noteSubmitting, setNoteSubmitting] = useState(false);

  const [alertsData, setAlertsData] = useState({ total: 0, items: [] });
  const [alertFilter, setAlertFilter] = useState({ severity: '', status: '' });
  const [rulesData, setRulesData] = useState([]);
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState(null);
  const [ruleSubmitting, setRuleSubmitting] = useState(false);
  const [networkData, setNetworkData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);

  useEffect(() => {
    const onUnauthorized = () => {
      setAuthUser(null);
      message.warning('Phiên đăng nhập đã hết hạn hoặc không hợp lệ. Vui lòng đăng nhập lại.');
    };
    window.addEventListener('siem-unauthorized', onUnauthorized);
    return () => window.removeEventListener('siem-unauthorized', onUnauthorized);
  }, []);

  useEffect(() => {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (!token) {
      setAuthChecking(false);
      return;
    }
    siemApi
      .getMe()
      .then((res) => setAuthUser(res.user))
      .catch(() => {
        localStorage.removeItem(TOKEN_STORAGE_KEY);
        setAuthUser(null);
      })
      .finally(() => setAuthChecking(false));
  }, []);

  const handleLogin = async (username, password) => {
    const res = await siemApi.login(username, password);
    localStorage.setItem(TOKEN_STORAGE_KEY, res.access_token);
    setAuthUser(res.user);
    message.success(`Đăng nhập thành công (${res.user.username} - ${res.user.role.toUpperCase()})`);
  };

  const handleLogout = () => {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    setAuthUser(null);
    setAutoRefresh(false);
    setSelectedEvent(null);
    setSelectedAlert(null);
    setSelectedAlertTimeline(null);
    message.info('Đã đăng xuất khỏi SOC Console.');
  };

  const loadHealthAndOverview = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setErrorMsg(null);
      try {
        const [h, ov] = await Promise.all([
          siemApi.getHealth(),
          siemApi.getOverview(eventFilter.excludeNoise, timeRange),
        ]);
        setHealth(h);
        setOverview(ov);
      } catch (err) {
        setErrorMsg(err.message);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [eventFilter.excludeNoise, timeRange]
  );

  const loadEvents = useCallback(
    async (page = 1, pageSize = 15, silent = false) => {
      if (!silent) setLoading(true);
      setErrorMsg(null);
      try {
        const res = await siemApi.getEvents({
          page,
          pageSize,
          q: eventFilter.q,
          logFile: eventFilter.logFile,
          excludeNoise: eventFilter.excludeNoise,
          timeRange,
        });
        setEventsData({ total: res.total, items: res.items, page: res.page, pageSize: res.page_size });
      } catch (err) {
        setErrorMsg(err.message);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [eventFilter, timeRange]
  );

  const loadAlerts = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setErrorMsg(null);
      try {
        const res = await siemApi.getAlerts({ ...alertFilter, timeRange });
        setAlertsData(res);
      } catch (err) {
        setErrorMsg(err.message);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [alertFilter, timeRange]
  );

  const loadRules = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setErrorMsg(null);
    try {
      const res = await siemApi.getRules();
      setRulesData(res.items || []);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  const loadNetwork = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setErrorMsg(null);
      try {
        const res = await siemApi.getNetworkAnalytics(timeRange);
        setNetworkData(res);
      } catch (err) {
        setErrorMsg(err.message);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [timeRange]
  );

  useEffect(() => {
    if (!authUser) return;
    loadHealthAndOverview();
  }, [authUser, loadHealthAndOverview]);

  useEffect(() => {
    if (!authUser) return;
    if (activeTab === 'events') loadEvents(1, eventsData.pageSize);
    if (activeTab === 'alerts') loadAlerts();
    if (activeTab === 'rules') loadRules();
    if (activeTab === 'network') loadNetwork();
    if (activeTab === 'monitoring') loadHealthAndOverview();
  }, [authUser, activeTab, timeRange]);

  useEffect(() => {
    if (!authUser || !autoRefresh) return undefined;
    const timer = setInterval(() => {
      loadHealthAndOverview(true);
      if (activeTab === 'events') loadEvents(eventsData.page, eventsData.pageSize, true);
      if (activeTab === 'alerts') loadAlerts(true);
      if (activeTab === 'rules') loadRules(true);
      if (activeTab === 'network') loadNetwork(true);
    }, 10000);
    return () => clearInterval(timer);
  }, [
    authUser,
    autoRefresh,
    activeTab,
    eventsData.page,
    eventsData.pageSize,
    loadHealthAndOverview,
    loadEvents,
    loadAlerts,
    loadRules,
    loadNetwork,
  ]);

  const handleStatusChange = async (alertId, newStatus) => {
    try {
      await siemApi.updateAlertStatus(alertId, newStatus);
      message.success(`Đã cập nhật trạng thái cảnh báo thành: ${newStatus}`);
      if (selectedAlert && selectedAlert.id === alertId) {
        setSelectedAlert({ ...selectedAlert, status: newStatus });
      }
      loadAlerts(true);
    } catch (err) {
      message.error(err.message);
    }
  };

  const handleAddNote = async () => {
    if (!selectedAlert) return;
    const trimmed = noteInput.trim();
    if (!trimmed) {
      message.warning('Vui lòng nhập nội dung ghi chú điều tra.');
      return;
    }
    setNoteSubmitting(true);
    try {
      const res = await siemApi.addAlertNote(selectedAlert.id, trimmed);
      const updatedNotes = res.analyst_notes || [];
      setSelectedAlert({ ...selectedAlert, analyst_notes: updatedNotes, updated_at: res.updated_at });
      setAlertsData((prev) => ({
        ...prev,
        items: prev.items.map((item) =>
          item.id === selectedAlert.id
            ? { ...item, analyst_notes: updatedNotes, updated_at: res.updated_at }
            : item
        ),
      }));
      setNoteInput('');
      message.success('Đã lưu ghi chú điều tra vào siem-alerts.');
    } catch (err) {
      message.error(err.message);
    } finally {
      setNoteSubmitting(false);
    }
  };

  const handleExportAlerts = async (format) => {
    try {
      await siemApi.exportAlerts({ format, ...alertFilter, timeRange });
      message.success(`Đã xuất báo cáo cảnh báo (${format.toUpperCase()})`);
    } catch (err) {
      message.error(err.message);
    }
  };

  const handleExportSingleAlert = async (alertId, format) => {
    try {
      await siemApi.exportSingleAlert(alertId, format);
      message.success(`Đã xuất hồ sơ sự cố ${alertId} (${format.toUpperCase()})`);
    } catch (err) {
      message.error(err.message);
    }
  };

  const handleRuleToggle = async (ruleId, enabled) => {
    try {
      await siemApi.toggleRule(ruleId, enabled);
      message.success(`Đã ${enabled ? 'bật' : 'tắt'} luật ${ruleId}`);
      loadRules();
    } catch (err) {
      message.error(err.message);
    }
  };

  const handleRuleSubmit = async (payload) => {
    setRuleSubmitting(true);
    try {
      if (editingRule) {
        await siemApi.updateRule(editingRule.id, payload);
        message.success(`Đã cập nhật luật ${editingRule.id}`);
      } else {
        const created = await siemApi.createRule(payload);
        message.success(`Đã tạo luật mới: ${created.id}`);
      }
      setRuleModalOpen(false);
      setEditingRule(null);
      loadRules();
    } catch (err) {
      message.error(err.message);
    } finally {
      setRuleSubmitting(false);
    }
  };

  const handleRuleDelete = async (ruleId) => {
    try {
      await siemApi.deleteRule(ruleId);
      message.success(`Đã xóa luật ${ruleId}`);
      loadRules();
    } catch (err) {
      message.error(err.message);
    }
  };

  const openEventDetail = async (eventId, fallbackEvent = null, timeline = null, alertObj = null) => {
    setSelectedAlertTimeline(timeline);
    setSelectedAlert(alertObj);
    setNoteInput('');
    if (!eventId) {
      setSelectedEvent(fallbackEvent || null);
      return;
    }
    try {
      const detail = await siemApi.getEventDetail(eventId);
      setSelectedEvent(detail);
    } catch (err) {
      if (fallbackEvent) {
        setSelectedEvent(fallbackEvent);
      } else if (alertObj) {
        setSelectedEvent(null);
      } else {
        message.error(err.message);
      }
    }
  };

  const closeDrawer = () => {
    setSelectedEvent(null);
    setSelectedAlert(null);
    setSelectedAlertTimeline(null);
    setNoteInput('');
  };

  const eventColumns = [
    {
      title: 'Thời gian sự kiện (UTC)',
      dataIndex: 'timestamp',
      key: 'timestamp',
      width: 215,
      render: (v) => <Text code>{v}</Text>,
    },
    {
      title: 'Host',
      dataIndex: 'host_name',
      key: 'host_name',
      width: 120,
      render: (v, r) => (
        <span>
          <Tag color="cyan">{v}</Tag>
          <div style={{ fontSize: 11, color: '#94a3b8' }}>{r.host_ip}</div>
        </span>
      ),
    },
    {
      title: 'Nguồn Log',
      dataIndex: 'log_group',
      key: 'log_group',
      width: 100,
      render: (v) => {
        const color =
          v === 'ufw' ? 'volcano' : v === 'suricata' ? 'magenta' : v === 'auth' ? 'gold' : 'geekblue';
        return <Tag color={color}>{(v || 'other').toUpperCase()}</Tag>;
      },
    },
    {
      title: 'Tiến trình',
      dataIndex: 'process_name',
      key: 'process_name',
      width: 130,
      render: (v, r) => (v ? <Tag color="purple">{`${v}${r.process_pid ? `[${r.process_pid}]` : ''}`}</Tag> : '-'),
    },
    {
      title: 'User / IP Nguồn',
      key: 'actor',
      width: 190,
      render: (_, r) => (
        <div>
          {r.user_name && <Tag color="green">user: {r.user_name}</Tag>}
          {r.source_ip && <Tag color="volcano">src: {r.source_ip}</Tag>}
          {r.log_group === 'ufw' && r.dest_port && (
            <Tag color="blue">{`${r.firewall_action || ''} -> :${r.dest_port}/${r.network_protocol || ''}`}</Tag>
          )}
          {r.log_group === 'suricata' && r.ids_signature_id && (
            <Tag color="magenta">{`SID:${r.ids_signature_id}`}</Tag>
          )}
          {!r.user_name && !r.source_ip && <Text type="secondary">-</Text>}
        </div>
      ),
    },
    {
      title: 'Nội dung sự kiện (Message)',
      dataIndex: 'message_content',
      key: 'message_content',
      ellipsis: true,
    },
    {
      title: 'Chi tiết',
      key: 'action',
      width: 95,
      render: (_, r) => (
        <Button size="small" icon={<EyeOutlined />} onClick={() => openEventDetail(r.id, r)}>
          JSON
        </Button>
      ),
    },
  ];

  const isAdmin = authUser?.role === 'admin';
  const drawerOpen = Boolean(selectedEvent || selectedAlert);

  const drawerTabItems = [];
  if (selectedAlert) {
    const notes = selectedAlert.analyst_notes || [];
    drawerTabItems.push({
      key: 'investigation',
      label: `Điều tra & Ghi chú (${notes.length})`,
      children: (
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
          <Descriptions column={2} bordered size="small">
            <Descriptions.Item label="Alert ID" span={2}>
              <Text code>{selectedAlert.id}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="Luật phát hiện" span={2}>
              {`${selectedAlert.rule_id} — ${selectedAlert.rule_name}`}
            </Descriptions.Item>
            <Descriptions.Item label="Severity">
              <Tag color={SEVERITY_COLORS[selectedAlert.severity]}>{selectedAlert.severity}</Tag>
            </Descriptions.Item>
            <Descriptions.Item label="Trạng thái">
              <Tag color={STATUS_COLORS[selectedAlert.status]}>{selectedAlert.status}</Tag>
            </Descriptions.Item>
            <Descriptions.Item label="IP Nguồn">
              {selectedAlert.source_ip || '-'}
            </Descriptions.Item>
            <Descriptions.Item label="Tài khoản">
              {selectedAlert.user_name || '-'}
            </Descriptions.Item>
            <Descriptions.Item label="Số sự kiện gộp">
              {selectedAlert.matched_count || 1}
            </Descriptions.Item>
            <Descriptions.Item label="Detection Lag">
              {selectedAlert.detection_lag_ms != null ? `${selectedAlert.detection_lag_ms} ms` : '-'}
            </Descriptions.Item>
            <Descriptions.Item label="Bằng chứng tóm tắt" span={2}>
              {selectedAlert.message_content}
            </Descriptions.Item>
          </Descriptions>

          <Space wrap>
            <Button
              icon={<DownloadOutlined />}
              onClick={() => handleExportSingleAlert(selectedAlert.id, 'json')}
            >
              Xuất Incident JSON
            </Button>
            <Button
              icon={<DownloadOutlined />}
              onClick={() => handleExportSingleAlert(selectedAlert.id, 'csv')}
            >
              Xuất Incident CSV
            </Button>
          </Space>

          <Card size="small" title={`Nhật ký Ghi chú Điều tra (${notes.length})`}>
            <List
              size="small"
              locale={{ emptyText: 'Chưa có ghi chú điều tra nào cho sự cố này.' }}
              dataSource={notes}
              renderItem={(item) => (
                <List.Item>
                  <div style={{ width: '100%' }}>
                    <Space size={6} style={{ marginBottom: 4 }}>
                      <Tag color="cyan">{item.author || 'analyst'}</Tag>
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        {item.created_at}
                      </Text>
                      <Text type="secondary" style={{ fontSize: 11 }}>
                        ({item.note_id})
                      </Text>
                    </Space>
                    <div style={{ whiteSpace: 'pre-wrap' }}>{item.note}</div>
                  </div>
                </List.Item>
              )}
            />
            <div style={{ marginTop: 12 }}>
              <Input.TextArea
                rows={3}
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Ghi nhận kết quả xác minh, phạm vi ảnh hưởng hoặc hướng xử lý..."
                maxLength={2000}
              />
              <Button
                type="primary"
                loading={noteSubmitting}
                onClick={handleAddNote}
                style={{ marginTop: 8 }}
              >
                Lưu ghi chú
              </Button>
            </div>
          </Card>
        </Space>
      ),
    });
  }

  if (selectedAlertTimeline && selectedAlertTimeline.length > 0) {
    drawerTabItems.push({
      key: 'timeline',
      label: `Chuỗi Tương quan (${selectedAlertTimeline.length} bước)`,
      children: (
        <Timeline
          style={{ marginTop: 12 }}
          items={selectedAlertTimeline.map((step) => ({
            color: step.outcome === 'failure' ? 'red' : 'green',
            children: (
              <div>
                <Space size={6}>
                  <Text code>{step.timestamp}</Text>
                  <Tag color={step.outcome === 'failure' ? 'red' : 'green'}>
                    {step.stage}
                  </Tag>
                  <Text type="secondary">({step.event_id})</Text>
                </Space>
                <div style={{ marginTop: 4 }}>{step.summary}</div>
              </div>
            ),
          }))}
        />
      ),
    });
  }

  if (selectedEvent) {
    drawerTabItems.push({
      key: 'normalized',
      label: 'Dữ liệu đã chuẩn hóa (Normalized / ECS)',
      children: (
        <Descriptions column={1} bordered size="small">
          <Descriptions.Item label="Event ID">{selectedEvent.id}</Descriptions.Item>
          <Descriptions.Item label="Index">{selectedEvent.index}</Descriptions.Item>
          <Descriptions.Item label="Thời gian sự kiện (Event Time)">
            <Text code>{selectedEvent.timestamp}</Text>
          </Descriptions.Item>
          <Descriptions.Item label="Thời điểm tiếp nhận (Ingested At)">
            <Text code>{selectedEvent.ingested_at}</Text>
          </Descriptions.Item>
          <Descriptions.Item label="Độ trễ tiếp nhận (Ingestion Lag)">
            {selectedEvent.ingestion_lag_ms != null ? (
              <Tag color="blue">{selectedEvent.ingestion_lag_ms} ms</Tag>
            ) : (
              '-'
            )}
          </Descriptions.Item>
          <Descriptions.Item label="Host">{`${selectedEvent.host_hostname} (${selectedEvent.host_ip})`}</Descriptions.Item>
          <Descriptions.Item label="File nguồn">{selectedEvent.log_file}</Descriptions.Item>
          <Descriptions.Item label="Process">
            {selectedEvent.process_name
              ? `${selectedEvent.process_name} (PID: ${selectedEvent.process_pid || 'N/A'})`
              : '-'}
          </Descriptions.Item>
          <Descriptions.Item label="User">{selectedEvent.user_name || '-'}</Descriptions.Item>
          <Descriptions.Item label="Source IP / Port">
            {selectedEvent.source_ip
              ? `${selectedEvent.source_ip}:${selectedEvent.source_port || ''}`
              : '-'}
          </Descriptions.Item>
          {selectedEvent.dest_port && (
            <Descriptions.Item label="Dest IP / Port / Protocol">
              {`${selectedEvent.dest_ip || selectedEvent.host_ip || '-'}:${selectedEvent.dest_port} (${selectedEvent.network_protocol || 'TCP'})`}
            </Descriptions.Item>
          )}
          {selectedEvent.firewall_action && (
            <Descriptions.Item label="Firewall Action">
              <Tag color={selectedEvent.firewall_action === 'BLOCK' ? 'red' : 'green'}>
                {selectedEvent.firewall_action}
              </Tag>
            </Descriptions.Item>
          )}
          {selectedEvent.ids_signature && (
            <Descriptions.Item label="Suricata IDS Signature">
              <Tag color="magenta">{`[SID:${selectedEvent.ids_signature_id || '?'}] ${selectedEvent.ids_signature}`}</Tag>
              {selectedEvent.ids_category && (
                <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 4 }}>
                  {`${selectedEvent.ids_category} (Severity ${selectedEvent.ids_severity ?? '-'})`}
                </div>
              )}
            </Descriptions.Item>
          )}
          <Descriptions.Item label="Event Category / Action / Outcome">
            {`${selectedEvent.event_category || '-'} / ${selectedEvent.event_action || '-'} / ${
              selectedEvent.event_outcome || '-'
            }`}
          </Descriptions.Item>
          <Descriptions.Item label="Message gốc">{selectedEvent.raw_message}</Descriptions.Item>
        </Descriptions>
      ),
    });
    drawerTabItems.push({
      key: 'raw',
      label: 'Raw JSON từ Elasticsearch (_source)',
      children: (
        <pre
          style={{
            background: '#090d16',
            padding: 12,
            borderRadius: 6,
            overflowX: 'auto',
            fontSize: 12,
          }}
        >
          {JSON.stringify(selectedEvent.raw_document, null, 2)}
        </pre>
      ),
    });
  }

  return (
    <ConfigProvider
      theme={{
        algorithm: theme.darkAlgorithm,
        token: {
          colorPrimary: '#3b82f6',
          colorBgContainer: '#111827',
          colorBgElevated: '#1f2937',
        },
      }}
    >
      {authChecking ? (
        <div
          style={{
            minHeight: '100vh',
            background: '#0b1120',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <Spin size="large" tip="Đang xác thực phiên SOC..." />
        </div>
      ) : !authUser ? (
        <LoginScreen onLogin={handleLogin} />
      ) : (
        <Layout style={{ minHeight: '100vh' }}>
          <Sider width={245} style={{ background: '#0f172a', borderRight: '1px solid #1e293b' }}>
            <div style={{ padding: '18px 16px', borderBottom: '1px solid #1e293b' }}>
              <Title level={4} style={{ margin: 0, color: '#60a5fa' }}>
                🛡️ ELASTIC SIEM
              </Title>
              <Text type="secondary" style={{ fontSize: 12 }}>
                Network Security Monitoring
              </Text>
            </div>
            <Menu
              mode="inline"
              selectedKeys={[activeTab]}
              onClick={(e) => setActiveTab(e.key)}
              style={{ background: 'transparent', borderRight: 0, marginTop: 8 }}
              items={[
                { key: 'overview', icon: <DashboardOutlined />, label: '1. Overview Dashboard' },
                { key: 'events', icon: <FileSearchOutlined />, label: '2. Security Events' },
                { key: 'alerts', icon: <AlertOutlined />, label: '3. Security Alerts' },
                { key: 'network', icon: <GlobalOutlined />, label: '4. Network Analytics' },
                { key: 'rules', icon: <SafetyCertificateOutlined />, label: '5. Detection Rules' },
                { key: 'monitoring', icon: <CloudServerOutlined />, label: '6. System Monitoring' },
              ]}
            />
          </Sider>

          <Layout style={{ background: '#0b1120' }}>
            <Header
              style={{
                background: '#0f172a',
                padding: '0 20px',
                borderBottom: '1px solid #1e293b',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 12,
                flexWrap: 'wrap',
                height: 'auto',
                minHeight: 64,
                lineHeight: 'normal',
                paddingTop: 10,
                paddingBottom: 10,
              }}
            >
              <Space size="middle" wrap>
                <Badge
                  status={health?.elasticsearch?.reachable ? 'processing' : 'error'}
                  text={
                    <Text strong>
                      ES 8.17.0 ({health?.elasticsearch?.cluster_status?.toUpperCase() || 'OFFLINE'})
                    </Text>
                  }
                />
                <Tag color="blue">Endpoint: {health?.collector?.host || 'network-lab'} (.56.20)</Tag>
                <Tag color="cyan">SIEM: .56.10</Tag>
              </Space>

              <Space size="middle" wrap>
                <Space size={6}>
                  <ClockCircleOutlined style={{ color: '#94a3b8' }} />
                  <Select
                    size="small"
                    value={timeRange}
                    onChange={setTimeRange}
                    style={{ width: 145 }}
                    options={TIME_RANGE_OPTIONS}
                  />
                </Space>
                <Space size={6}>
                  <Switch size="small" checked={autoRefresh} onChange={setAutoRefresh} />
                  <Text style={{ fontSize: 12 }}>Auto-refresh 10s</Text>
                </Space>
                <Button
                  size="small"
                  icon={<ReloadOutlined />}
                  loading={loading}
                  onClick={() => {
                    loadHealthAndOverview();
                    if (activeTab === 'events') loadEvents(eventsData.page, eventsData.pageSize);
                    if (activeTab === 'alerts') loadAlerts();
                    if (activeTab === 'rules') loadRules();
                    if (activeTab === 'network') loadNetwork();
                  }}
                >
                  Làm mới
                </Button>
                <Space size={6}>
                  <UserOutlined style={{ color: '#60a5fa' }} />
                  <Text strong style={{ fontSize: 12 }}>{authUser.username}</Text>
                  <Tag color={isAdmin ? 'gold' : 'cyan'} style={{ margin: 0 }}>
                    {authUser.role.toUpperCase()}
                  </Tag>
                </Space>
                <Button size="small" icon={<LogoutOutlined />} onClick={handleLogout}>
                  Đăng xuất
                </Button>
              </Space>
            </Header>

            <Content style={{ padding: 24 }}>
              {errorMsg && (
                <Alert
                  type="error"
                  showIcon
                  closable
                  onClose={() => setErrorMsg(null)}
                  style={{ marginBottom: 16 }}
                  message="Lỗi kết nối Backend / Elasticsearch"
                  description={errorMsg}
                />
              )}

              {activeTab === 'overview' && overview && (
                <Space direction="vertical" size="large" style={{ width: '100%' }}>
                  <Row gutter={16}>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Tổng số Events (Đã lọc nhiễu)"
                          value={overview.total_events}
                          valueStyle={{ color: '#60a5fa' }}
                        />
                      </Card>
                    </Col>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Tổng số Security Alerts"
                          value={overview.security_highlights?.active_alerts_count || 0}
                          valueStyle={{ color: '#f87171' }}
                        />
                      </Card>
                    </Col>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Phiên đăng nhập SSH thành công"
                          value={overview.security_highlights?.ssh_accepted_count || 0}
                          valueStyle={{ color: '#34d399' }}
                        />
                      </Card>
                    </Col>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Lệnh thực thi quyền Root (Sudo)"
                          value={overview.security_highlights?.sudo_usage_count || 0}
                          valueStyle={{ color: '#fbbf24' }}
                        />
                      </Card>
                    </Col>
                  </Row>

                  <Row gutter={16}>
                    <Col span={12}>
                      <Card title="Xu hướng Sự kiện theo Thời gian (Events Over Time)">
                        <TimeSeriesBarChart
                          data={overview.timeline || []}
                          color="#3b82f6"
                          emptyText="Không có sự kiện trong khung thời gian này"
                        />
                      </Card>
                    </Col>
                    <Col span={12}>
                      <Card title="Xu hướng Cảnh báo theo Thời gian (Alerts Over Time)">
                        <TimeSeriesBarChart
                          data={overview.alerts_timeline || []}
                          color="#ef4444"
                          emptyText="Không có cảnh báo trong khung thời gian này"
                        />
                      </Card>
                    </Col>
                  </Row>

                  <Row gutter={16}>
                    <Col span={12}>
                      <Card title="Phân bố Alerts theo mức độ nghiêm trọng (Severity)">
                        <Row gutter={12}>
                          {Object.entries(overview.alerts_by_severity || {}).map(([sev, count]) => (
                            <Col span={6} key={sev}>
                              <Card size="small" style={{ textAlign: 'center' }}>
                                <Tag color={SEVERITY_COLORS[sev]}>{sev}</Tag>
                                <Title level={3} style={{ margin: '8px 0 0' }}>
                                  {count}
                                </Title>
                              </Card>
                            </Col>
                          ))}
                        </Row>
                      </Card>
                    </Col>
                    <Col span={12}>
                      <Card title="Phân bố Log theo Nguồn thu thập trên network-lab">
                        <HorizontalBarList
                          items={overview.by_log_file || []}
                          labelKey="key"
                          valueKey="doc_count"
                          color="#06b6d4"
                          suffix="docs"
                          renderLabel={(b) => <Text code>{b.key}</Text>}
                        />
                      </Card>
                    </Col>
                  </Row>

                  <Card title="Sự kiện bảo mật mới nhất (Real-time từ Elasticsearch)">
                    <Table
                      rowKey="id"
                      columns={eventColumns}
                      dataSource={overview.recent_events || []}
                      pagination={false}
                      size="small"
                    />
                  </Card>
                </Space>
              )}

              {activeTab === 'events' && (
                <Card title="Khám phá & Tìm kiếm Security Events (Dữ liệu chuẩn hóa ECS từ siem-events-*)">
                  <Space wrap style={{ marginBottom: 16 }}>
                    <Input.Search
                      placeholder="Tìm kiếm trong message (vd: sshd, sudo, root, Accepted)..."
                      allowClear
                      style={{ width: 360 }}
                      value={eventFilter.q}
                      onChange={(e) => setEventFilter({ ...eventFilter, q: e.target.value })}
                      onSearch={() => loadEvents(1, eventsData.pageSize)}
                    />
                    <Select
                      style={{ width: 275 }}
                      value={eventFilter.logFile}
                      onChange={(v) => setEventFilter({ ...eventFilter, logFile: v })}
                      options={[
                        { value: '', label: 'Tất cả nguồn log' },
                        { value: '/var/log/auth.log', label: 'Auth Log (/var/log/auth.log)' },
                        { value: '/var/log/syslog', label: 'System Log (/var/log/syslog)' },
                        { value: '/var/log/ufw.log', label: 'UFW Firewall (/var/log/ufw.log)' },
                        { value: '/var/log/suricata/eve.json', label: 'Suricata IDS (/var/log/suricata/eve.json)' },
                      ]}
                    />
                    <Space>
                      <Switch
                        checked={eventFilter.excludeNoise}
                        onChange={(c) => setEventFilter({ ...eventFilter, excludeNoise: c })}
                      />
                      <Text>Ẩn nhiễu Filebeat tự sinh</Text>
                    </Space>
                    <Button type="primary" onClick={() => loadEvents(1, eventsData.pageSize)}>
                      Áp dụng bộ lọc
                    </Button>
                  </Space>

                  <Table
                    rowKey="id"
                    loading={loading}
                    columns={eventColumns}
                    dataSource={eventsData.items}
                    size="small"
                    pagination={{
                      current: eventsData.page,
                      pageSize: eventsData.pageSize,
                      total: eventsData.total,
                      showSizeChanger: true,
                      onChange: (p, ps) => loadEvents(p, ps),
                    }}
                  />
                </Card>
              )}

              {activeTab === 'alerts' && (
                <Card
                  title="Quản lý Cảnh báo Bảo mật (Security Alerts)"
                  extra={
                    <Space>
                      <Button icon={<DownloadOutlined />} onClick={() => handleExportAlerts('csv')}>
                        Xuất CSV
                      </Button>
                      <Button icon={<DownloadOutlined />} onClick={() => handleExportAlerts('json')}>
                        Xuất JSON
                      </Button>
                    </Space>
                  }
                >
                  <Space style={{ marginBottom: 16 }} wrap>
                    <Select
                      style={{ width: 180 }}
                      value={alertFilter.severity}
                      onChange={(v) => setAlertFilter({ ...alertFilter, severity: v })}
                      options={[
                        { value: '', label: 'Mọi mức Severity' },
                        { value: 'Critical', label: 'Critical' },
                        { value: 'High', label: 'High' },
                        { value: 'Medium', label: 'Medium' },
                        { value: 'Low', label: 'Low' },
                      ]}
                    />
                    <Select
                      style={{ width: 180 }}
                      value={alertFilter.status}
                      onChange={(v) => setAlertFilter({ ...alertFilter, status: v })}
                      options={[
                        { value: '', label: 'Mọi trạng thái' },
                        { value: 'New', label: 'New' },
                        { value: 'Investigating', label: 'Investigating' },
                        { value: 'Resolved', label: 'Resolved' },
                        { value: 'False Positive', label: 'False Positive' },
                      ]}
                    />
                    <Button type="primary" onClick={() => loadAlerts()}>
                      Lọc Cảnh báo
                    </Button>
                  </Space>

                  <Table
                    rowKey="id"
                    loading={loading}
                    dataSource={alertsData.items}
                    size="small"
                    columns={[
                      {
                        title: 'Thời điểm',
                        dataIndex: 'timestamp',
                        width: 210,
                        render: (v) => <Text code>{v}</Text>,
                      },
                      {
                        title: 'Severity',
                        dataIndex: 'severity',
                        width: 100,
                        render: (v) => <Tag color={SEVERITY_COLORS[v]}>{v}</Tag>,
                      },
                      {
                        title: 'Tên Luật phát hiện',
                        dataIndex: 'rule_name',
                        width: 260,
                        render: (v, r) => (
                          <div>
                            <div>{v}</div>
                            <Space size={4} style={{ marginTop: 4 }} wrap>
                              <Tag color={RULE_TYPE_COLORS[r.rule_type] || 'blue'}>
                                {(r.rule_type || 'single').toUpperCase()}
                              </Tag>
                              {r.matched_count > 1 && (
                                <Tag color="gold">Gộp {r.matched_count} events</Tag>
                              )}
                              {(r.analyst_notes || []).length > 0 && (
                                <Tag color="cyan">{r.analyst_notes.length} ghi chú</Tag>
                              )}
                            </Space>
                          </div>
                        ),
                      },
                      {
                        title: 'User / IP Nguồn',
                        width: 160,
                        render: (_, r) => (
                          <span>
                            {r.user_name && <Tag color="green">{r.user_name}</Tag>}
                            {r.source_ip && <Tag color="volcano">{r.source_ip}</Tag>}
                          </span>
                        ),
                      },
                      { title: 'Bằng chứng Log', dataIndex: 'message_content', ellipsis: true },
                      {
                        title: 'Trạng thái xử lý',
                        dataIndex: 'status',
                        width: 165,
                        render: (v, r) => (
                          <Select
                            size="small"
                            value={v}
                            style={{ width: 145 }}
                            onChange={(ns) => handleStatusChange(r.id, ns)}
                            options={[
                              { value: 'New', label: '🔴 New' },
                              { value: 'Investigating', label: '🟡 Investigating' },
                              { value: 'Resolved', label: '🟢 Resolved' },
                              { value: 'False Positive', label: '⚪ False Positive' },
                            ]}
                          />
                        ),
                      },
                      {
                        title: 'Chi tiết',
                        width: 105,
                        render: (_, r) => (
                          <Button
                            size="small"
                            onClick={() => openEventDetail(r.event_id, r.related_event, r.timeline, r)}
                          >
                            {r.matched_count > 1 ? 'Timeline' : 'Điều tra'}
                          </Button>
                        ),
                      },
                    ]}
                  />
                </Card>
              )}

              {activeTab === 'network' && networkData && (
                <Space direction="vertical" size="large" style={{ width: '100%' }}>
                  <Alert type="info" showIcon message="Nguồn dữ liệu phân tích an ninh mạng (NSM)" description={networkData.note} />
                  <Row gutter={16}>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Tổng Sự kiện An ninh Mạng"
                          value={networkData.total_network_events || 0}
                          valueStyle={{ color: '#60a5fa' }}
                        />
                      </Card>
                    </Col>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Kết nối bị UFW Chặn (BLOCK)"
                          value={networkData.ufw_blocked_count || 0}
                          valueStyle={{ color: '#f87171' }}
                        />
                      </Card>
                    </Col>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Kết nối Hợp lệ (ALLOW / SSH)"
                          value={networkData.ufw_allowed_count || 0}
                          valueStyle={{ color: '#34d399' }}
                        />
                      </Card>
                    </Col>
                    <Col span={6}>
                      <Card>
                        <Statistic
                          title="Cảnh báo Xâm nhập Suricata IDS"
                          value={networkData.suricata_alerts_count || 0}
                          valueStyle={{ color: '#e879f9' }}
                        />
                      </Card>
                    </Col>
                  </Row>

                  <Card title="Lưu lượng & Sự kiện Mạng theo Thời gian (Network Events Over Time)">
                    <TimeSeriesBarChart
                      data={networkData.network_timeline || []}
                      color="#a855f7"
                      emptyText="Không có sự kiện mạng trong khung thời gian này"
                    />
                  </Card>

                  <Row gutter={16}>
                    <Col span={8}>
                      <Card title="Top Cổng Đích (Dest Ports)">
                        <HorizontalBarList
                          items={networkData.top_dest_ports || []}
                          labelKey="port"
                          valueKey="count"
                          color="#3b82f6"
                          suffix="lượt"
                          renderLabel={(p) => (
                            <span>
                              <Tag color="blue">{p.port}</Tag>
                              <Tag color="cyan">{p.service}</Tag>
                            </span>
                          )}
                        />
                      </Card>
                    </Col>
                    <Col span={8}>
                      <Card title="Phân bố Giao thức Mạng (Protocols)">
                        <HorizontalBarList
                          items={networkData.protocols || []}
                          labelKey="protocol"
                          valueKey="count"
                          color="#a855f7"
                          renderLabel={(p) => <Tag color="purple">{p.protocol}</Tag>}
                        />
                      </Card>
                    </Col>
                    <Col span={8}>
                      <Card title="Top IP Nguồn Hoạt Động (Source IPs)">
                        <Table
                          rowKey="ip"
                          size="small"
                          pagination={false}
                          dataSource={networkData.top_source_ips || []}
                          columns={[
                            { title: 'Source IP', dataIndex: 'ip', render: (v) => <Tag color="volcano">{v}</Tag> },
                            { title: 'Số sự kiện', dataIndex: 'count' },
                          ]}
                        />
                      </Card>
                    </Col>
                  </Row>

                  <Card title="Chữ ký Phát hiện Xâm nhập Mạng (Suricata IDS Signatures)">
                    <Table
                      rowKey="signature"
                      size="small"
                      pagination={false}
                      dataSource={networkData.suricata_signatures || []}
                      columns={[
                        {
                          title: 'Chữ ký tấn công (IDS Signature)',
                          dataIndex: 'signature',
                          render: (v) => <Tag color="magenta">{v}</Tag>,
                        },
                        { title: 'Số lần phát hiện', dataIndex: 'count', width: 150 },
                      ]}
                    />
                  </Card>

                  <Card title="Nhật ký Lưu lượng & Sự kiện Mạng Đa Nguồn (SSH + UFW Firewall + Suricata IDS)">
                    <Table
                      rowKey="id"
                      size="small"
                      dataSource={networkData.recent_connections || []}
                      columns={[
                        { title: 'Thời gian', dataIndex: 'timestamp', width: 205, render: (v) => <Text code>{v}</Text> },
                        {
                          title: 'Nguồn',
                          dataIndex: 'log_group',
                          width: 100,
                          render: (v) => {
                            const c = v === 'ufw' ? 'volcano' : v === 'suricata' ? 'magenta' : v === 'auth' ? 'gold' : 'blue';
                            return <Tag color={c}>{(v || 'other').toUpperCase()}</Tag>;
                          },
                        },
                        {
                          title: 'Source IP:Port',
                          width: 165,
                          render: (_, r) =>
                            r.source_ip ? (
                              <Tag color="volcano">{`${r.source_ip}${r.source_port ? `:${r.source_port}` : ''}`}</Tag>
                            ) : (
                              '-'
                            ),
                        },
                        {
                          title: 'Dest IP:Port',
                          width: 165,
                          render: (_, r) =>
                            r.dest_ip ? (
                              <Tag color="cyan">{`${r.dest_ip}${r.dest_port ? `:${r.dest_port}` : ''}`}</Tag>
                            ) : (
                              '-'
                            ),
                        },
                        { title: 'Giao thức', dataIndex: 'protocol', width: 95, render: (v) => <Tag color="purple">{v}</Tag> },
                        {
                          title: 'Chi tiết Hành động / IDS Signature',
                          ellipsis: true,
                          render: (_, r) => {
                            if (r.ids_signature) {
                              return <Tag color="magenta">{`[SID:${r.ids_signature_id || ''}] ${r.ids_signature}`}</Tag>;
                            }
                            if (r.firewall_action) {
                              return (
                                <Tag color={r.firewall_action === 'BLOCK' ? 'red' : 'green'}>
                                  {`UFW ${r.firewall_action}`}
                                </Tag>
                              );
                            }
                            return (
                              <Space size={4}>
                                {r.event_action && <Tag color="blue">{r.event_action}</Tag>}
                                {r.user && <Tag color="green">{r.user}</Tag>}
                              </Space>
                            );
                          },
                        },
                        {
                          title: 'Kết quả',
                          dataIndex: 'outcome',
                          width: 95,
                          render: (v) => (
                            <Tag color={v === 'success' ? 'green' : v === 'failure' ? 'red' : 'default'}>
                              {v || '-'}
                            </Tag>
                          ),
                        },
                        {
                          title: 'Chi tiết',
                          width: 85,
                          render: (_, r) => (
                            <Button size="small" onClick={() => openEventDetail(r.id)}>
                              JSON
                            </Button>
                          ),
                        },
                      ]}
                    />
                  </Card>
                </Space>
              )}

              {activeTab === 'rules' && (
                <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                  {!isAdmin && (
                    <Alert
                      type="warning"
                      showIcon
                      message="Chế độ Chỉ đọc (RBAC: ANALYST)"
                      description="Tài khoản analyst chỉ có quyền xem Detection Rules. Để tạo, sửa, bật/tắt hoặc xóa luật, vui lòng đăng nhập bằng tài khoản Quản trị viên (soc_admin)."
                    />
                  )}
                  <Card
                    title="Quản lý Bộ luật Phát hiện & Tương quan (Detection & Correlation Rules)"
                    extra={
                      <Button
                        type="primary"
                        icon={<PlusOutlined />}
                        disabled={!isAdmin}
                        onClick={() => {
                          setEditingRule(null);
                          setRuleModalOpen(true);
                        }}
                      >
                        Tạo Rule mới
                      </Button>
                    }
                  >
                    <Table
                      rowKey="id"
                      loading={loading}
                      dataSource={rulesData}
                      size="small"
                      columns={[
                        { title: 'Mã Rule', dataIndex: 'id', width: 135, render: (v) => <Text strong>{v}</Text> },
                        { title: 'Tên Rule', dataIndex: 'name', width: 220 },
                        {
                          title: 'Cấp độ & Ngưỡng',
                          key: 'rule_type',
                          width: 160,
                          render: (_, r) => (
                            <div>
                              <Tag color={RULE_TYPE_COLORS[r.rule_type] || 'blue'}>
                                {(r.rule_type || 'single').toUpperCase()}
                              </Tag>
                              {r.rule_type !== 'single' && (
                                <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 2 }}>
                                  {`>= ${r.threshold_count} lần / ${r.window_seconds}s`}
                                </div>
                              )}
                            </div>
                          ),
                        },
                        {
                          title: 'Điều kiện khớp (ECS)',
                          dataIndex: 'condition',
                          ellipsis: true,
                          render: (v, r) => <Text code>{v || r.description}</Text>,
                        },
                        {
                          title: 'Severity',
                          dataIndex: 'severity',
                          width: 95,
                          render: (v) => <Tag color={SEVERITY_COLORS[v]}>{v}</Tag>,
                        },
                        {
                          title: 'Alerts khớp',
                          dataIndex: 'matched_alerts_count',
                          width: 110,
                          render: (v) => <Tag color="blue">{v} alerts</Tag>,
                        },
                        {
                          title: 'Bật/Tắt',
                          dataIndex: 'enabled',
                          width: 85,
                          render: (v, r) => (
                            <Switch
                              size="small"
                              checked={v}
                              disabled={!isAdmin}
                              onChange={(c) => handleRuleToggle(r.id, c)}
                            />
                          ),
                        },
                        {
                          title: 'Thao tác',
                          key: 'actions',
                          width: 130,
                          render: (_, r) => (
                            <Space size={6}>
                              <Button
                                size="small"
                                icon={<EditOutlined />}
                                disabled={!isAdmin}
                                onClick={() => {
                                  setEditingRule(r);
                                  setRuleModalOpen(true);
                                }}
                              >
                                Sửa
                              </Button>
                              {!r.is_builtin && (
                                <Popconfirm
                                  title="Xóa Rule tự tạo này?"
                                  onConfirm={() => handleRuleDelete(r.id)}
                                  okText="Xóa"
                                  cancelText="Hủy"
                                  disabled={!isAdmin}
                                >
                                  <Button size="small" danger disabled={!isAdmin} icon={<DeleteOutlined />} />
                                </Popconfirm>
                              )}
                            </Space>
                          ),
                        },
                      ]}
                    />
                  </Card>
                </Space>
              )}

              {activeTab === 'monitoring' && health && (
                <Space direction="vertical" size="large" style={{ width: '100%' }}>
                  <Row gutter={16}>
                    <Col span={12}>
                      <Card title="Tài nguyên thực tế — siem-server (192.168.56.10)">
                        {health.resources?.siem_server?.available ? (
                          <Row gutter={12}>
                            <Col span={6}>
                              <ResourceGauge
                                title="OS CPU"
                                percent={health.resources.siem_server.cpu_percent}
                                detail={health.resources.siem_server.node_name || 'ES Node'}
                              />
                            </Col>
                            <Col span={6}>
                              <ResourceGauge
                                title="OS RAM"
                                percent={health.resources.siem_server.ram_percent}
                                detail={
                                  health.resources.siem_server.ram_total_gb
                                    ? `${health.resources.siem_server.ram_used_gb} / ${health.resources.siem_server.ram_total_gb} GB`
                                    : ''
                                }
                              />
                            </Col>
                            <Col span={6}>
                              <ResourceGauge
                                title="JVM Heap"
                                percent={health.resources.siem_server.jvm_heap_percent}
                                detail={
                                  health.resources.siem_server.jvm_heap_max_mb
                                    ? `${health.resources.siem_server.jvm_heap_used_mb} / ${health.resources.siem_server.jvm_heap_max_mb} MB`
                                    : ''
                                }
                              />
                            </Col>
                            <Col span={6}>
                              <ResourceGauge
                                title="Disk"
                                percent={health.resources.siem_server.disk_percent}
                                detail={
                                  health.resources.siem_server.disk_total_gb
                                    ? `${health.resources.siem_server.disk_used_gb} / ${health.resources.siem_server.disk_total_gb} GB`
                                    : ''
                                }
                              />
                            </Col>
                          </Row>
                        ) : (
                          <Alert type="warning" showIcon message="Chưa thu thập được Node Stats từ Elasticsearch." />
                        )}
                      </Card>
                    </Col>

                    <Col span={12}>
                      <Card title="Tài nguyên thực tế — SOC Backend Host (Windows)">
                        <Row gutter={12}>
                          <Col span={8}>
                            <ResourceGauge
                              title="Host CPU"
                              percent={health.resources?.backend_host?.cpu_percent}
                              detail={`${health.resources?.backend_host?.cpu_cores || '-'} cores`}
                            />
                          </Col>
                          <Col span={8}>
                            <ResourceGauge
                              title="Host RAM"
                              percent={health.resources?.backend_host?.ram_percent}
                              detail={
                                health.resources?.backend_host?.ram_total_gb
                                  ? `${health.resources.backend_host.ram_used_gb} / ${health.resources.backend_host.ram_total_gb} GB`
                                  : ''
                              }
                            />
                          </Col>
                          <Col span={8}>
                            <ResourceGauge
                              title="Disk"
                              percent={health.resources?.backend_host?.disk_percent}
                              detail={
                                health.resources?.backend_host?.disk_total_gb
                                  ? `${health.resources.backend_host.disk_used_gb} / ${health.resources.backend_host.disk_total_gb} GB`
                                  : ''
                              }
                            />
                          </Col>
                        </Row>
                        <div style={{ textAlign: 'center', marginTop: 8 }}>
                          <Tag color="blue">{health.resources?.backend_host?.platform || 'Windows'}</Tag>
                          <Tag color="cyan">
                            Uptime: {formatUptime(health.resources?.backend_host?.uptime_seconds)}
                          </Tag>
                        </div>
                      </Card>
                    </Col>
                  </Row>

                  <Row gutter={16}>
                    <Col span={8}>
                      <Card title="1. Elasticsearch Server (192.168.56.10)">
                        <Descriptions column={1} size="small" bordered>
                          <Descriptions.Item label="Trạng thái kết nối">
                            <Tag color={health.elasticsearch?.reachable ? 'green' : 'red'}>
                              {health.elasticsearch?.reachable ? 'ONLINE' : 'OFFLINE'}
                            </Tag>
                          </Descriptions.Item>
                          <Descriptions.Item label="Cluster Name">
                            {health.elasticsearch?.cluster_name}
                          </Descriptions.Item>
                          <Descriptions.Item label="Cluster Health">
                            <Tag color={health.elasticsearch?.cluster_status === 'green' ? 'green' : 'gold'}>
                              {health.elasticsearch?.cluster_status?.toUpperCase()}
                            </Tag>
                          </Descriptions.Item>
                          <Descriptions.Item label="Active Shards">
                            {health.elasticsearch?.active_shards}
                          </Descriptions.Item>
                          <Descriptions.Item label="Tổng số Raw Documents">
                            {health.elasticsearch?.total_raw_documents?.toLocaleString()}
                          </Descriptions.Item>
                          <Descriptions.Item label="Normalized Events (siem-events-*)">
                            <Tag color="cyan">
                              {health.elasticsearch?.total_normalized_events?.toLocaleString() || 0}
                            </Tag>
                          </Descriptions.Item>
                          <Descriptions.Item label="Persisted Alerts (siem-alerts)">
                            <Tag color="red">
                              {health.elasticsearch?.total_persisted_alerts?.toLocaleString() || 0}
                            </Tag>
                          </Descriptions.Item>
                        </Descriptions>
                      </Card>
                    </Col>
                    <Col span={8}>
                      <Card title="2. Log Collector trên network-lab (192.168.56.20)">
                        <Descriptions column={1} size="small" bordered>
                          <Descriptions.Item label="Collector Agent">
                            <Tag color="blue">
                              {health.collector?.type} v{health.collector?.version}
                            </Tag>
                          </Descriptions.Item>
                          <Descriptions.Item label="Hostname">{health.collector?.host}</Descriptions.Item>
                          <Descriptions.Item label="Hệ điều hành">{health.collector?.os}</Descriptions.Item>
                          <Descriptions.Item label="Bản ghi mới nhất lúc">
                            <Text code>{health.collector?.last_event_ingested_at}</Text>
                          </Descriptions.Item>
                        </Descriptions>
                      </Card>
                    </Col>
                    <Col span={8}>
                      <Card title="3. FastAPI Backend & Core SIEM (Windows Host)">
                        <Descriptions column={1} size="small" bordered>
                          <Descriptions.Item label="Dịch vụ">{health.backend?.service}</Descriptions.Item>
                          <Descriptions.Item label="Trạng thái">
                            <Tag color="green">{health.backend?.status?.toUpperCase()}</Tag>
                          </Descriptions.Item>
                          <Descriptions.Item label="Background Worker">
                            <Tag color={health.backend?.worker?.worker_running ? 'processing' : 'default'}>
                              {health.backend?.worker?.worker_running ? 'ACTIVE (5s polling)' : 'IDLE'}
                            </Tag>
                          </Descriptions.Item>
                          <Descriptions.Item label="Chu kỳ Worker đã chạy">
                            {health.backend?.worker?.cycles_completed ?? 0} cycles
                          </Descriptions.Item>
                          <Descriptions.Item label="Thời điểm kiểm tra">
                            <Text code>{health.checked_at}</Text>
                          </Descriptions.Item>
                        </Descriptions>
                      </Card>
                    </Col>
                  </Row>
                </Space>
              )}
            </Content>
          </Layout>
        </Layout>
      )}

      <Drawer
        title={`Chi tiết Sự kiện & Điều tra Sự cố: ${selectedAlert?.id || selectedEvent?.id || ''}`}
        width={780}
        open={drawerOpen}
        onClose={closeDrawer}
      >
        {drawerTabItems.length > 0 && <Tabs items={drawerTabItems} />}
      </Drawer>

      <RuleModal
        open={ruleModalOpen}
        editingRule={editingRule}
        submitting={ruleSubmitting}
        onCancel={() => {
          setRuleModalOpen(false);
          setEditingRule(null);
        }}
        onSubmit={handleRuleSubmit}
      />
    </ConfigProvider>
  );
}
