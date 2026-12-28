import React, { useState } from 'react';
import { Alert, Button, Card, Divider, Form, Input, Space, Tag, Typography } from 'antd';
import { LockOutlined, SafetyCertificateOutlined, UserOutlined } from '@ant-design/icons';

const { Title, Text } = Typography;

export default function LoginScreen({ onLogin }) {
  const [form] = Form.useForm();
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);

  const handleFinish = async (values) => {
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await onLogin(values.username, values.password);
    } catch (err) {
      setErrorMsg(err.message || 'Đăng nhập thất bại.');
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemoAccount = (username, password) => {
    setErrorMsg(null);
    form.setFieldsValue({ username, password });
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        background: 'radial-gradient(circle at top, #172554 0%, #0b1120 55%, #020617 100%)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 24,
      }}
    >
      <Card
        style={{
          width: '100%',
          maxWidth: 440,
          background: '#0f172a',
          borderColor: '#1e293b',
          boxShadow: '0 24px 60px rgba(0, 0, 0, 0.55)',
        }}
      >
        <div style={{ textAlign: 'center', marginBottom: 24 }}>
          <SafetyCertificateOutlined style={{ fontSize: 42, color: '#60a5fa' }} />
          <Title level={3} style={{ margin: '10px 0 4px', color: '#f8fafc' }}>
            ELASTIC SIEM — SOC Console
          </Title>
          <Text type="secondary">
            Đăng nhập bảo mật bằng JWT HS256 (Phân quyền RBAC)
          </Text>
        </div>

        {errorMsg && (
          <Alert
            type="error"
            showIcon
            message={errorMsg}
            style={{ marginBottom: 16 }}
          />
        )}

        <Form form={form} layout="vertical" onFinish={handleFinish}>
          <Form.Item
            name="username"
            label="Tên đăng nhập"
            rules={[{ required: true, message: 'Vui lòng nhập tên đăng nhập' }]}
          >
            <Input
              prefix={<UserOutlined style={{ color: '#64748b' }} />}
              placeholder="soc_admin hoặc analyst"
              size="large"
              autoComplete="username"
            />
          </Form.Item>

          <Form.Item
            name="password"
            label="Mật khẩu"
            rules={[{ required: true, message: 'Vui lòng nhập mật khẩu' }]}
          >
            <Input.Password
              prefix={<LockOutlined style={{ color: '#64748b' }} />}
              placeholder="Nhập mật khẩu SOC"
              size="large"
              autoComplete="current-password"
            />
          </Form.Item>

          <Button
            type="primary"
            htmlType="submit"
            block
            size="large"
            loading={submitting}
            style={{ marginTop: 4 }}
          >
            Đăng nhập SOC Dashboard
          </Button>
        </Form>

        <Divider plain style={{ borderColor: '#1e293b', margin: '20px 0 12px' }}>
          <Text type="secondary" style={{ fontSize: 12 }}>
            Điền nhanh tài khoản Lab Demo
          </Text>
        </Divider>

        <Space direction="vertical" style={{ width: '100%' }} size={8}>
          <Button
            block
            onClick={() => fillDemoAccount('soc_admin', 'SiEm@2026!')}
          >
            <Space>
              <Tag color="gold" style={{ margin: 0 }}>ADMIN</Tag>
              <span>Điền Admin: soc_admin</span>
            </Space>
          </Button>
          <Button
            block
            onClick={() => fillDemoAccount('analyst', 'Analyst@2026!')}
          >
            <Space>
              <Tag color="cyan" style={{ margin: 0 }}>ANALYST</Tag>
              <span>Điền Analyst: analyst</span>
            </Space>
          </Button>
        </Space>
      </Card>
    </div>
  );
}
