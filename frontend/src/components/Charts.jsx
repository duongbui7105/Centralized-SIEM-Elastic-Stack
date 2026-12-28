import React from 'react';
import { Empty, Progress, Tooltip, Typography } from 'antd';

const { Text } = Typography;

function formatTimeTick(isoStr) {
  if (!isoStr) return '';
  try {
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr).slice(11, 16);
    const dd = String(d.getDate()).padStart(2, '0');
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const hh = String(d.getHours()).padStart(2, '0');
    const mi = String(d.getMinutes()).padStart(2, '0');
    return `${dd}/${mm} ${hh}:${mi}`;
  } catch {
    return String(isoStr).slice(0, 16);
  }
}

export function TimeSeriesBarChart({
  data = [],
  color = '#3b82f6',
  height = 190,
  emptyText = 'Chưa có dữ liệu trong khung thời gian đã chọn',
}) {
  if (!data || data.length === 0) {
    return (
      <div
        style={{
          height,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: '#090d16',
          borderRadius: 8,
          border: '1px solid #1e293b',
        }}
      >
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyText} />
      </div>
    );
  }

  const maxVal = Math.max(1, ...data.map((d) => Number(d.count || 0)));
  const midVal = Math.round(maxVal / 2);
  const firstLabel = formatTimeTick(data[0]?.time);
  const midLabel = data.length > 2 ? formatTimeTick(data[Math.floor(data.length / 2)]?.time) : '';
  const lastLabel = data.length > 1 ? formatTimeTick(data[data.length - 1]?.time) : '';

  return (
    <div
      style={{
        background: '#090d16',
        borderRadius: 8,
        border: '1px solid #1e293b',
        padding: '12px 14px 10px',
      }}
    >
      <div style={{ display: 'flex', height, position: 'relative' }}>
        <div
          style={{
            width: 38,
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            alignItems: 'flex-end',
            paddingRight: 8,
            color: '#64748b',
            fontSize: 11,
            fontVariantNumeric: 'tabular-nums',
          }}
        >
          <span>{maxVal}</span>
          <span>{midVal}</span>
          <span>0</span>
        </div>
        <div
          style={{
            flex: 1,
            position: 'relative',
            borderLeft: '1px solid #1e293b',
            borderBottom: '1px solid #1e293b',
            display: 'flex',
            alignItems: 'flex-end',
            gap: 4,
            padding: '0 6px',
          }}
        >
          <div
            style={{
              position: 'absolute',
              top: 0,
              left: 0,
              right: 0,
              borderTop: '1px dashed #1e293b',
              pointerEvents: 'none',
            }}
          />
          <div
            style={{
              position: 'absolute',
              top: '50%',
              left: 0,
              right: 0,
              borderTop: '1px dashed #1e293b',
              pointerEvents: 'none',
            }}
          />
          {data.map((d, idx) => {
            const val = Number(d.count || 0);
            const pct = val > 0 ? Math.max(4, (val / maxVal) * 100) : 0;
            const timeText = formatTimeTick(d.time);
            return (
              <Tooltip
                key={`${d.time || idx}-${idx}`}
                title={
                  <div>
                    <div>{timeText || d.time}</div>
                    <strong>{val.toLocaleString()} bản ghi</strong>
                  </div>
                }
              >
                <div
                  style={{
                    flex: 1,
                    height: '100%',
                    display: 'flex',
                    alignItems: 'flex-end',
                    justifyContent: 'center',
                    cursor: 'pointer',
                    position: 'relative',
                    zIndex: 1,
                  }}
                >
                  <div
                    style={{
                      width: '100%',
                      maxWidth: 28,
                      height: `${pct}%`,
                      background: `linear-gradient(180deg, ${color} 0%, ${color}99 100%)`,
                      borderRadius: '4px 4px 0 0',
                      transition: 'height 0.25s ease',
                    }}
                  />
                </div>
              </Tooltip>
            );
          })}
        </div>
      </div>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          paddingLeft: 44,
          marginTop: 6,
          color: '#64748b',
          fontSize: 11,
        }}
      >
        <span>{firstLabel}</span>
        <span>{midLabel}</span>
        <span>{lastLabel}</span>
      </div>
    </div>
  );
}

export function HorizontalBarList({
  items = [],
  labelKey = 'key',
  valueKey = 'doc_count',
  color = '#3b82f6',
  suffix = '',
  renderLabel,
}) {
  if (!items || items.length === 0) {
    return <Text type="secondary">Chưa có dữ liệu</Text>;
  }
  const maxVal = Math.max(1, ...items.map((it) => Number(it[valueKey] || 0)));
  const totalVal = items.reduce((acc, it) => acc + Number(it[valueKey] || 0), 0) || 1;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {items.map((it, idx) => {
        const val = Number(it[valueKey] || 0);
        const pctWidth = Math.max(2, Math.round((val / maxVal) * 100));
        const pctShare = Math.round((val / totalVal) * 100);
        const label = renderLabel ? renderLabel(it) : String(it[labelKey] ?? '');
        return (
          <div key={`${it[labelKey] ?? idx}-${idx}`}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4, gap: 8 }}>
              <Text ellipsis style={{ maxWidth: '68%', fontSize: 12 }}>
                {label}
              </Text>
              <Text type="secondary" style={{ fontSize: 12, fontVariantNumeric: 'tabular-nums' }}>
                {val.toLocaleString()}
                {suffix ? ` ${suffix}` : ''} ({pctShare}%)
              </Text>
            </div>
            <div
              style={{
                width: '100%',
                height: 8,
                background: '#090d16',
                borderRadius: 99,
                overflow: 'hidden',
                border: '1px solid #1e293b',
              }}
            >
              <div
                style={{
                  width: `${pctWidth}%`,
                  height: '100%',
                  background: color,
                  borderRadius: 99,
                  transition: 'width 0.3s ease',
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function ResourceGauge({ title, percent, detail, color }) {
  const numeric = typeof percent === 'number' && Number.isFinite(percent) ? Math.max(0, Math.min(100, percent)) : null;
  const strokeColor =
    color || (numeric === null ? '#475569' : numeric > 85 ? '#ef4444' : numeric >= 70 ? '#f59e0b' : '#22c55e');

  return (
    <div style={{ textAlign: 'center', padding: '6px 0' }}>
      <Progress
        type="dashboard"
        percent={numeric ?? 0}
        size={112}
        strokeColor={strokeColor}
        trailColor="#1e293b"
        format={() => (numeric === null ? 'N/A' : `${numeric.toFixed(1)}%`)}
      />
      <div style={{ fontWeight: 600, fontSize: 13, marginTop: 4 }}>{title}</div>
      {detail && (
        <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 2 }}>
          {detail}
        </div>
      )}
    </div>
  );
}
