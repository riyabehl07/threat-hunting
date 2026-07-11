import React from 'react';
import { Clock } from 'lucide-react';

interface IncidentFeedProps {
  incidents: any[];
  selectedIncidentId: string;
  onSelectIncident: (incident: any) => void;
}

export const IncidentFeed: React.FC<IncidentFeedProps> = ({
  incidents,
  selectedIncidentId,
  onSelectIncident
}) => {
  const getSeverityClass = (sev: string) => {
    switch (sev?.toLowerCase()) {
      case 'critical': return 'critical';
      case 'high': return 'high';
      case 'medium': return 'medium';
      default: return 'low';
    }
  };

  const getStatusClass = (status: string) => {
    const s = status?.toLowerCase();
    if (s.includes('autonomous')) return 'autonomous';
    if (s.includes('contained')) return 'contained';
    return 'pending';
  };

  const formatStatus = (status: string) => {
    if (status === 'AUTONOMOUSLY CONTAINED') return 'AUTONOMOUS';
    if (status === 'PENDING APPROVAL') return 'PENDING';
    return status;
  };

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
      <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--border-color)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h3 style={{ fontSize: '0.85rem', fontWeight: 700, letterSpacing: '0.05em', color: 'var(--accent-cyan)' }}>
          INCIDENT QUEUE ({incidents.length})
        </h3>
        <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
          STREAMING TELEMETRY
        </span>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 16px' }}>
        {incidents.length === 0 ? (
          <div style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}>
            <p>No active incidents.</p>
          </div>
        ) : (
          incidents.map((inc) => {
            const isActive = selectedIncidentId === inc.incident_id;
            const severity = inc.severity || 'Medium';
            const timeStr = inc.timestamp ? inc.timestamp.split(' ')[1] : '';

            return (
              <div
                key={inc.incident_id}
                className={`incident-item ${isActive ? 'active' : ''}`}
                onClick={() => onSelectIncident(inc)}
              >
                <div className="incident-header">
                  <span className="incident-id">{inc.incident_id}</span>
                  <div className="gap-8">
                    <span className={`severity-badge ${getSeverityClass(severity)}`}>
                      {severity}
                    </span>
                    <span className={`status-badge ${getStatusClass(inc.status)}`}>
                      {formatStatus(inc.status)}
                    </span>
                  </div>
                </div>

                <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-primary)', marginBottom: '8px' }}>
                  {inc.alert_type}
                </div>

                <div className="flex-between" style={{ fontSize: '0.65rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                  <span>Host: {inc.source_ip}</span>
                  <span className="gap-8" style={{ color: 'var(--text-muted)' }}>
                    <Clock size={10} /> {timeStr}
                  </span>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
