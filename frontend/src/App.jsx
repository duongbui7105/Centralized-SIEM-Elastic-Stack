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
} from '@ant-design/icons';
import { siemApi } from './services/api';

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

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [health, setHealth] = useState(null);
  const [overview, setOverview] = useState(null);
  const [eventsData, setEventsData] = useState({ total: 0, items: [], page: 1, pageSize: 15 });
  const [eventFilter, setEventFilter] = useState({ q: '', logFile: '', excludeNoise: true });
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [alertsData, setAlertsData] = useState({ total: 0, items: [] });
  const [alertFilter, setAlertFilter] = useState({ severity: '', status: '' });
  const [rulesData, setRulesData] = useState([]);
  const [networkData, setNetworkData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);

  const loadHealthAndOverview = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [h, ov] = await Promise.all([
        siemApi.getHealth(),
        siemApi.getOverview(eventFilter.excludeNoise),
      ]);
      setHealth(h);
      setOverview(ov);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoading(false);
    }
  }, [eventFilter.excludeNoise]);

  const loadEvents = useCallback(
    async (page = 1, pageSize = 15) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await siemApi.getEvents({
          page,
          pageSize,
          q: eventFilter.q,
          logFile: eventFilter.logFile,
          excludeNoise: eventFilter.excludeNoise,
        });
        setEventsData({ total: res.total, items: res.items, page: res.page, pageSize: res.page_size });
      } catch (err) {
        setErrorMsg(err.message);
      } finally {
        setLoading(false);
      }
    },
    [eventFilter]
  );

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const res = await siemApi.getAlerts(alertFilter);
      setAlertsData(res);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoading(false);
    }
  }, [alertFilter]);

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const res = await siemApi.getRules();
      setRulesData(res.items || []);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadNetwork = useCallback(async () => {
    setLoading(true);
    try {
      const res = await siemApi.getNetworkAnalytics();
      setNetworkData(res);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHealthAndOverview();
  }, [loadHealthAndOverview]);

  useEffect(() => {
    if (activeTab === 'events') loadEvents(1, eventsData.pageSize);
    if (activeTab === 'alerts') loadAlerts();
    if (activeTab === 'rules') loadRules();
    if (activeTab === 'network') loadNetwork();
    if (activeTab === 'monitoring') loadHealthAndOverview();
  }, [activeTab]);

  const handleStatusChange = async (alertId, newStatus) => {
    try {
      await siemApi.updateAlertStatus(alertId, newStatus);
      message.success(`Đã cập nhật trạng thái cảnh báo thành: ${newStatus}`);
      loadAlerts();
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
      render: (v) => <Tag color={v === 'auth' ? 'gold' : 'geekblue'}>{v.toUpperCase()}</Tag>,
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
      width: 160,
      render: (_, r) => (
        <div>
          {r.user_name && <Tag color="green">user: {r.user_name}</Tag>}
          {r.source_ip && <Tag color="volcano">src: {r.source_ip}</Tag>}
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
        <Button size="small" icon={<EyeOutlined />} onClick={() => setSelectedEvent(r)}>
          JSON
        </Button>
      ),
    },
  ];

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
              padding: '0 24px',
              borderBottom: '1px solid #1e293b',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <Space size="middle">
              <Badge
                status={health?.elasticsearch?.reachable ? 'processing' : 'error'}
                text={
                  <Text strong>
                    ES 8.17.0 ({health?.elasticsearch?.cluster_status?.toUpperCase() || 'OFFLINE'})
                  </Text>
                }
              />
              <Tag color="blue">Endpoint: {health?.collector?.host || 'network-lab'} (192.168.56.20)</Tag>
              <Tag color="cyan">SIEM Server: 192.168.56.10</Tag>
            </Space>
            <Button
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
              Làm mới dữ liệu thật
            </Button>
          </Header>

          <Content style={{ padding: 24 }}>
            {errorMsg && (
              <Alert
                type="error"
                showIcon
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
                      <Space direction="vertical" style={{ width: '100%' }}>
                        {(overview.by_log_file || []).map((b) => (
                          <div
                            key={b.key}
                            style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0' }}
                          >
                            <Text code>{b.key}</Text>
                            <Tag color="blue">{b.doc_count.toLocaleString()} documents</Tag>
                          </div>
                        ))}
                      </Space>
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
              <Card title="Khám phá & Tìm kiếm Security Events (Dữ liệu thật từ filebeat-*)">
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
                    style={{ width: 220 }}
                    value={eventFilter.logFile}
                    onChange={(v) => setEventFilter({ ...eventFilter, logFile: v })}
                    options={[
                      { value: '', label: 'Tất cả nguồn log' },
                      { value: '/var/log/auth.log', label: 'Auth Log (/var/log/auth.log)' },
                      { value: '/var/log/syslog', label: 'System Log (/var/log/syslog)' },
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
              <Card title="Quản lý Cảnh báo Bảo mật (Security Alerts)">
                <Space style={{ marginBottom: 16 }}>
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
                  <Button type="primary" onClick={loadAlerts}>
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
                    { title: 'Tên Luật phát hiện', dataIndex: 'rule_name', width: 230 },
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
                      title: 'Event gốc',
                      width: 90,
                      render: (_, r) => (
                        <Button size="small" onClick={() => setSelectedEvent(r.related_event)}>
                          Xem
                        </Button>
                      ),
                    },
                  ]}
                />
              </Card>
            )}

            {activeTab === 'network' && networkData && (
              <Space direction="vertical" size="large" style={{ width: '100%' }}>
                <Alert type="info" showIcon message="Nguồn dữ liệu phân tích mạng" description={networkData.note} />
                <Row gutter={16}>
                  <Col span={12}>
                    <Card title="Top IP Nguồn kết nối SSH tới network-lab">
                      <Table
                        rowKey="ip"
                        size="small"
                        pagination={false}
                        dataSource={networkData.top_source_ips}
                        columns={[
                          { title: 'Địa chỉ Source IP', dataIndex: 'ip', render: (v) => <Tag color="volcano">{v}</Tag> },
                          { title: 'Số sự kiện kết nối', dataIndex: 'count' },
                        ]}
                      />
                    </Card>
                  </Col>
                  <Col span={12}>
                    <Card title="Top Tài khoản tham gia phiên mạng (SSH)">
                      <Table
                        rowKey="user"
                        size="small"
                        pagination={false}
                        dataSource={networkData.top_users}
                        columns={[
                          { title: 'Tài khoản (User)', dataIndex: 'user', render: (v) => <Tag color="green">{v}</Tag> },
                          { title: 'Số phiên', dataIndex: 'count' },
                        ]}
                      />
                    </Card>
                  </Col>
                </Row>
                <Card title="Danh sách các kết nối SSH ghi nhận từ /var/log/auth.log">
                  <Table
                    rowKey="id"
                    size="small"
                    dataSource={networkData.recent_connections}
                    columns={[
                      { title: 'Thời gian', dataIndex: 'timestamp', render: (v) => <Text code>{v}</Text> },
                      { title: 'Source IP', dataIndex: 'source_ip', render: (v) => <Tag color="volcano">{v}</Tag> },
                      { title: 'Source Port', dataIndex: 'source_port' },
                      { title: 'Dest IP (Host)', dataIndex: 'dest_ip', render: (v) => <Tag color="cyan">{v}</Tag> },
                      { title: 'Protocol / Port', dataIndex: 'protocol', render: (v) => `${v} (22)` },
                      { title: 'User', dataIndex: 'user', render: (v) => <Tag color="green">{v}</Tag> },
                      {
                        title: 'Kết quả',
                        dataIndex: 'outcome',
                        render: (v) => <Tag color={v === 'success' ? 'green' : 'red'}>{v}</Tag>,
                      },
                    ]}
                  />
                </Card>
              </Space>
            )}

            {activeTab === 'rules' && (
              <Card title="Quản lý Bộ luật Phát hiện (Detection Rules)">
                <Table
                  rowKey="id"
                  loading={loading}
                  dataSource={rulesData}
                  columns={[
                    { title: 'Mã Rule', dataIndex: 'id', width: 110, render: (v) => <Text strong>{v}</Text> },
                    { title: 'Tên Rule', dataIndex: 'name', width: 240 },
                    { title: 'Mô tả', dataIndex: 'description' },
                    { title: 'Nguồn Log', dataIndex: 'log_source', width: 150, render: (v) => <Text code>{v}</Text> },
                    {
                      title: 'Severity',
                      dataIndex: 'severity',
                      width: 100,
                      render: (v) => <Tag color={SEVERITY_COLORS[v]}>{v}</Tag>,
                    },
                    {
                      title: 'Số bản ghi khớp',
                      dataIndex: 'matched_alerts_count',
                      width: 140,
                      render: (v) => <Tag color="blue">{v} events</Tag>,
                    },
                    {
                      title: 'Trạng thái',
                      dataIndex: 'enabled',
                      width: 110,
                      render: (v, r) => <Switch checked={v} onChange={(c) => handleRuleToggle(r.id, c)} />,
                    },
                  ]}
                />
              </Card>
            )}

            {activeTab === 'monitoring' && health && (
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
                        <Tag color="gold">{health.elasticsearch?.cluster_status?.toUpperCase()}</Tag>
                      </Descriptions.Item>
                      <Descriptions.Item label="Active Shards">
                        {health.elasticsearch?.active_shards}
                      </Descriptions.Item>
                      <Descriptions.Item label="Tổng số Raw Documents">
                        {health.elasticsearch?.total_raw_documents?.toLocaleString()}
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
                      <Descriptions.Item label="Thời điểm kiểm tra">
                        <Text code>{health.checked_at}</Text>
                      </Descriptions.Item>
                    </Descriptions>
                  </Card>
                </Col>
              </Row>
            )}
          </Content>
        </Layout>
      </Layout>

      <Drawer
        title={`Chi tiết Sự kiện Bảo mật: ${selectedEvent?.id || ''}`}
        width={720}
        open={!!selectedEvent}
        onClose={() => setSelectedEvent(null)}
      >
        {selectedEvent && (
          <Tabs
            items={[
              {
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
                    <Descriptions.Item label="Event Category / Action / Outcome">
                      {`${selectedEvent.event_category || '-'} / ${selectedEvent.event_action || '-'} / ${
                        selectedEvent.event_outcome || '-'
                      }`}
                    </Descriptions.Item>
                    <Descriptions.Item label="Message gốc">{selectedEvent.raw_message}</Descriptions.Item>
                  </Descriptions>
                ),
              },
              {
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
              },
            ]}
          />
        )}
      </Drawer>
    </ConfigProvider>
  );
}
