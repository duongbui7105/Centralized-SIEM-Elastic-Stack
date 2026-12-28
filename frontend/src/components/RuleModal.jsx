import React, { useEffect } from 'react';
import { Modal, Form, Input, Select, InputNumber, Row, Col, Divider, Switch } from 'antd';

const LOG_SOURCE_OPTIONS = [
  { value: '/var/log/auth.log', label: '/var/log/auth.log (Auth / SSH / Sudo)' },
  { value: '/var/log/syslog', label: '/var/log/syslog (System / Services)' },
  { value: '/var/log/ufw.log', label: '/var/log/ufw.log (UFW Firewall)' },
  { value: '/var/log/suricata/eve.json', label: '/var/log/suricata/eve.json (Suricata IDS)' },
];

const EVENT_ACTION_OPTIONS = [
  { value: 'ssh_login', label: 'ssh_login (Đăng nhập SSH)' },
  { value: 'ssh_invalid_user', label: 'ssh_invalid_user (User không tồn tại)' },
  { value: 'sudo_command', label: 'sudo_command (Chạy lệnh Sudo)' },
  { value: 'sudo_sensitive_access', label: 'sudo_sensitive_access (Đọc /etc/shadow, sudoers)' },
  { value: 'sudo_auth_failure', label: 'sudo_auth_failure (Sai mật khẩu Sudo)' },
  { value: 'password_change', label: 'password_change (Đổi mật khẩu)' },
  { value: 'critical_service_stop', label: 'critical_service_stop (Dừng dịch vụ trọng yếu)' },
  { value: 'service_stop', label: 'service_stop (Dừng dịch vụ hệ thống)' },
  { value: 'ufw_block', label: 'ufw_block (Tường lửa chặn kết nối)' },
  { value: 'ufw_allow', label: 'ufw_allow (Tường lửa cho phép)' },
  { value: 'suricata_alert', label: 'suricata_alert (Cảnh báo Suricata IDS)' },
];

const OUTCOME_OPTIONS = [
  { value: '', label: '-- Bất kỳ kết quả nào --' },
  { value: 'failure', label: 'failure (Thất bại)' },
  { value: 'success', label: 'success (Thành công)' },
];

export default function RuleModal({ open, editingRule, onCancel, onSubmit, submitting }) {
  const [form] = Form.useForm();
  const ruleType = Form.useWatch('rule_type', form) || 'single';

  useEffect(() => {
    if (!open) return;
    if (editingRule) {
      const conds = editingRule.conditions || {};
      const sa = editingRule.sequence_stage_a || {};
      const sb = editingRule.sequence_stage_b || {};
      form.setFieldsValue({
        name: editingRule.name,
        description: editingRule.description,
        log_source: editingRule.log_source || '/var/log/auth.log',
        rule_type: editingRule.rule_type || 'single',
        severity: editingRule.severity || 'Medium',
        group_by_field: editingRule.group_by_field || 'source_ip',
        threshold_count: editingRule.threshold_count || 1,
        window_seconds: editingRule.window_seconds || 60,
        cooldown_seconds: editingRule.cooldown_seconds || 60,
        enabled: editingRule.enabled !== false,
        cond_process: conds.process_name || '',
        cond_category: conds.event_category || '',
        cond_action: conds.event_action || '',
        cond_outcome: conds.event_outcome || '',
        sa_process: sa.process_name || 'sshd',
        sa_action: sa.event_action || 'ssh_login',
        sa_outcome: sa.event_outcome || 'failure',
        sa_min: sa.min_count || editingRule.threshold_count || 3,
        sb_process: sb.process_name || 'sshd',
        sb_action: sb.event_action || 'ssh_login',
        sb_outcome: sb.event_outcome || 'success',
        sb_min: sb.min_count || 1,
      });
    } else {
      form.resetFields();
      form.setFieldsValue({
        log_source: '/var/log/auth.log',
        rule_type: 'threshold',
        severity: 'High',
        group_by_field: 'source_ip',
        threshold_count: 3,
        window_seconds: 120,
        cooldown_seconds: 120,
        enabled: true,
        cond_process: 'sshd',
        cond_category: '',
        cond_action: 'ssh_login',
        cond_outcome: 'failure',
        sa_process: 'sshd',
        sa_action: 'ssh_login',
        sa_outcome: 'failure',
        sa_min: 3,
        sb_process: 'sshd',
        sb_action: 'ssh_login',
        sb_outcome: 'success',
        sb_min: 1,
      });
    }
  }, [open, editingRule, form]);

  const handleOk = async () => {
    const vals = await form.validateFields();
    const payload = {
      name: vals.name,
      description: vals.description || '',
      log_source: vals.log_source,
      rule_type: vals.rule_type,
      severity: vals.severity,
      group_by_field: vals.group_by_field || 'source_ip',
      threshold_count:
        vals.rule_type === 'sequence' ? Number(vals.sa_min || 3) : Number(vals.threshold_count || 1),
      window_seconds: Number(vals.window_seconds || 60),
      cooldown_seconds: Number(vals.cooldown_seconds || 60),
      enabled: vals.enabled !== false,
    };

    if (vals.rule_type === 'sequence') {
      payload.sequence_stage_a = {
        ...(vals.sa_process ? { process_name: vals.sa_process } : {}),
        ...(vals.sa_action ? { event_action: vals.sa_action } : {}),
        ...(vals.sa_outcome ? { event_outcome: vals.sa_outcome } : {}),
        min_count: Number(vals.sa_min || 3),
      };
      payload.sequence_stage_b = {
        ...(vals.sb_process ? { process_name: vals.sb_process } : {}),
        ...(vals.sb_action ? { event_action: vals.sb_action } : {}),
        ...(vals.sb_outcome ? { event_outcome: vals.sb_outcome } : {}),
        min_count: Number(vals.sb_min || 1),
      };
    } else {
      payload.conditions = {
        ...(vals.cond_process ? { process_name: vals.cond_process } : {}),
        ...(vals.cond_category ? { event_category: vals.cond_category } : {}),
        ...(vals.cond_action ? { event_action: vals.cond_action } : {}),
        ...(vals.cond_outcome ? { event_outcome: vals.cond_outcome } : {}),
      };
    }

    onSubmit(payload);
  };

  return (
    <Modal
      title={editingRule ? `Chỉnh sửa Luật Phát hiện: ${editingRule.id}` : 'Tạo Luật Phát hiện / Tương quan Mới'}
      open={open}
      onCancel={onCancel}
      onOk={handleOk}
      confirmLoading={submitting}
      width={720}
      okText={editingRule ? 'Lưu thay đổi' : 'Tạo Rule'}
      cancelText="Hủy"
    >
      <Form form={form} layout="vertical">
        <Row gutter={12}>
          <Col span={16}>
            <Form.Item
              name="name"
              label="Tên Luật Phát hiện"
              rules={[{ required: true, message: 'Vui lòng nhập tên Rule' }]}
            >
              <Input placeholder="VD: SSH Fast Brute-Force (>=3 lần sai / 60s)" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="severity" label="Mức độ (Severity)" rules={[{ required: true }]}>
              <Select
                options={[
                  { value: 'Critical', label: 'Critical (Nghiêm trọng)' },
                  { value: 'High', label: 'High (Cao)' },
                  { value: 'Medium', label: 'Medium (Trung bình)' },
                  { value: 'Low', label: 'Low (Thấp)' },
                ]}
              />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={12}>
          <Col span={10}>
            <Form.Item name="rule_type" label="Cấp độ Luật (Rule Type)" rules={[{ required: true }]}>
              <Select
                options={[
                  { value: 'single', label: '1. Single-Event (Sự kiện đơn)' },
                  { value: 'threshold', label: '2. Threshold (Đếm vượt ngưỡng)' },
                  { value: 'sequence', label: '3. Sequence (Chuỗi A -> B)' },
                ]}
              />
            </Form.Item>
          </Col>
          <Col span={10}>
            <Form.Item name="log_source" label="Nguồn Log Áp dụng">
              <Select options={LOG_SOURCE_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={4}>
            <Form.Item name="enabled" label="Kích hoạt" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Col>
        </Row>

        <Form.Item name="description" label="Mô tả ý nghĩa phát hiện">
          <Input.TextArea rows={2} placeholder="Mô tả hành vi tấn công hoặc bất thường cần phát hiện..." />
        </Form.Item>

        {ruleType !== 'sequence' ? (
          <>
            <Divider orientation="left" plain>
              Điều kiện khớp trường chuẩn hóa (ECS Conditions)
            </Divider>
            <Row gutter={12}>
              <Col span={6}>
                <Form.Item name="cond_process" label="Process Name">
                  <Input placeholder="vd: sshd, sudo" />
                </Form.Item>
              </Col>
              <Col span={6}>
                <Form.Item name="cond_category" label="Event Category">
                  <Select
                    allowClear
                    placeholder="Tùy chọn"
                    options={[
                      { value: '', label: '-- Bỏ trống --' },
                      { value: 'authentication', label: 'authentication' },
                      { value: 'privilege', label: 'privilege' },
                      { value: 'account_management', label: 'account_management' },
                      { value: 'system_service', label: 'system_service' },
                      { value: 'firewall', label: 'firewall' },
                      { value: 'network_ids', label: 'network_ids' },
                      { value: 'network_traffic', label: 'network_traffic' },
                    ]}
                  />
                </Form.Item>
              </Col>
              <Col span={6}>
                <Form.Item name="cond_action" label="Event Action">
                  <Select allowClear showSearch options={[{ value: '', label: '-- Bỏ trống --' }, ...EVENT_ACTION_OPTIONS]} />
                </Form.Item>
              </Col>
              <Col span={6}>
                <Form.Item name="cond_outcome" label="Event Outcome">
                  <Select options={OUTCOME_OPTIONS} />
                </Form.Item>
              </Col>
            </Row>
          </>
        ) : (
          <>
            <Divider orientation="left" plain>
              Giai đoạn A (Sự kiện tiền đề - Ví dụ: Chuỗi đăng nhập sai)
            </Divider>
            <Row gutter={12}>
              <Col span={6}>
                <Form.Item name="sa_process" label="Process A">
                  <Input placeholder="sshd" />
                </Form.Item>
              </Col>
              <Col span={7}>
                <Form.Item name="sa_action" label="Action A">
                  <Select showSearch options={EVENT_ACTION_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={6}>
                <Form.Item name="sa_outcome" label="Outcome A">
                  <Select options={OUTCOME_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={5}>
                <Form.Item name="sa_min" label="Số lần tối thiểu">
                  <InputNumber min={1} max={100} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
            </Row>

            <Divider orientation="left" plain>
              Giai đoạn B (Sự kiện nối tiếp - Ví dụ: Đăng nhập thành công)
            </Divider>
            <Row gutter={12}>
              <Col span={6}>
                <Form.Item name="sb_process" label="Process B">
                  <Input placeholder="sshd" />
                </Form.Item>
              </Col>
              <Col span={7}>
                <Form.Item name="sb_action" label="Action B">
                  <Select showSearch options={EVENT_ACTION_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={6}>
                <Form.Item name="sb_outcome" label="Outcome B">
                  <Select options={OUTCOME_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={5}>
                <Form.Item name="sb_min" label="Số lần tối thiểu">
                  <InputNumber min={1} max={100} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
            </Row>
          </>
        )}

        {ruleType !== 'single' && (
          <>
            <Divider orientation="left" plain>
              Tham số Cửa sổ Tương quan & Chống Trùng lặp (Sliding Window)
            </Divider>
            <Row gutter={12}>
              <Col span={6}>
                <Form.Item name="group_by_field" label="Gom nhóm theo (Group By)">
                  <Select
                    options={[
                      { value: 'source_ip', label: 'source_ip (IP Nguồn)' },
                      { value: 'user_name', label: 'user_name (Tài khoản)' },
                      { value: 'host_name', label: 'host_name (Máy đích)' },
                    ]}
                  />
                </Form.Item>
              </Col>
              {ruleType === 'threshold' && (
                <Col span={6}>
                  <Form.Item name="threshold_count" label="Ngưỡng (>= N lần)">
                    <InputNumber min={2} max={500} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
              )}
              <Col span={6}>
                <Form.Item name="window_seconds" label="Cửa sổ thời gian (Giây)">
                  <InputNumber min={10} max={86400} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
              <Col span={6}>
                <Form.Item name="cooldown_seconds" label="Cooldown gộp Alert (Giây)">
                  <InputNumber min={10} max={86400} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
            </Row>
          </>
        )}
      </Form>
    </Modal>
  );
}
