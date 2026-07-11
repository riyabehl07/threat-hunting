import React, { useState, useEffect } from 'react';
import { Calendar, CheckSquare, RotateCcw, Eye } from 'lucide-react';

interface AuditLogsProps {
  tenantId: string;
  refreshTrigger: number;
  onRollbackCompleted: () => void;
}

export const AuditLogs: React.FC<AuditLogsProps> = ({
  tenantId,
  refreshTrigger,
  onRollbackCompleted
}) => {
  const [logs, setLogs] = useState<any[]>([]);
  const [selectedLog, setSelectedLog] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setLoading(true);
    fetch(`http://127.0.0.1:8000/api/audit-trail?tenant_id=${tenantId}`)
      .then(res => res.json())
      .then(data => {
        setLogs(data);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  }, [tenantId, refreshTrigger]);

  const handleRollback = async (logDetails: any) => {
    if (!window.confirm(`Are you sure you want to withdraw SDN rule for target ${logDetails.target}?`)) return;
    
    try {
      const res = await fetch('http://127.0.0.1:8000/api/sdn/rollback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incident_id: logDetails.incident_id,
          action: logDetails.action,
          target: logDetails.target,
          tenant_id: tenantId
        })
      });
      if (res.ok) {
        alert('SDN Containment Rule withdrawn. Network state restored!');
        onRollbackCompleted();
      } else {
        const err = await res.json();
        alert(`Rollback failed: ${err.detail}`);
      }
    } catch {
      alert('Connection failed.');
    }
  };

  const getLogTypeBadgeClass = (type: string) => {
    switch (type) {
      case 'SIEM_INGEST': return 'status-badge pending';
      case 'AI_REASONING_PIPELINE': return 'status-badge autonomous';
      case 'SDN_ACTION_ENFORCED': return 'status-badge contained';
      case 'ACTION_ROLLBACK': return 'status-badge critical';
      default: return 'status-badge';
    }
  };

  return (
    <div className="dashboard-grid">
      
      {/* Logs Table */}
      <div className="glass-card" style={{ marginBottom: 0 }}>
        <h4 className="card-title">
          <Calendar size={16} /> SECURITY AUDIT TRAIL LOGS
        </h4>
        <div style={{ maxHeight: '500px', overflowY: 'auto' }}>
          {loading ? (
            <p style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.8rem' }}>Loading logs...</p>
          ) : logs.length === 0 ? (
            <p style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.8rem', padding: 24 }}>No audit logs recorded.</p>
          ) : (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.75rem', textAlign: 'left' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--border-color)', color: 'var(--text-muted)' }}>
                  <th style={{ padding: '8px 12px' }}>Timestamp</th>
                  <th style={{ padding: '8px 12px' }}>Event Type</th>
                  <th style={{ padding: '8px 12px' }}>User/Analyst</th>
                  <th style={{ padding: '8px 12px', textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log, idx) => (
                  <tr
                    key={idx}
                    style={{
                      borderBottom: '1px solid rgba(30,58,138,0.2)',
                      backgroundColor: selectedLog === log ? 'rgba(30,58,138,0.1)' : 'transparent',
                      cursor: 'pointer'
                    }}
                    onClick={() => setSelectedLog(log)}
                  >
                    <td style={{ padding: '10px 12px', fontFamily: 'var(--font-mono)' }}>{log.timestamp}</td>
                    <td style={{ padding: '10px 12px' }}>
                      <span className={getLogTypeBadgeClass(log.event_type)}>{log.event_type}</span>
                    </td>
                    <td style={{ padding: '10px 12px', fontFamily: 'var(--font-mono)' }}>{log.analyst_id}</td>
                    <td style={{ padding: '10px 12px', textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                      <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
                        <button
                          className="btn btn-secondary"
                          style={{ padding: '3px 8px', fontSize: '0.65rem' }}
                          onClick={() => setSelectedLog(log)}
                        >
                          <Eye size={10} /> View Trace
                        </button>
                        {log.event_type === 'SDN_ACTION_ENFORCED' && (
                          <button
                            className="btn btn-rose"
                            style={{ padding: '3px 8px', fontSize: '0.65rem' }}
                            onClick={() => handleRollback(log.details)}
                          >
                            <RotateCcw size={10} /> Rollback
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Log Detail Panel */}
      <div className="glass-card" style={{ marginBottom: 0, display: 'flex', flexDirection: 'column' }}>
        <h4 className="card-title">
          <CheckSquare size={16} /> TRACE & COMPLIANCE DETAIL
        </h4>
        
        {selectedLog ? (
          <div style={{ fontSize: '0.75rem', flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
            <div style={{ marginBottom: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div>
                <strong>EVENT TYPE: </strong>
                <span className={getLogTypeBadgeClass(selectedLog.event_type)}>{selectedLog.event_type}</span>
              </div>
              <div>
                <strong>TIMESTAMP: </strong>
                <span style={{ fontFamily: 'var(--font-mono)' }}>{selectedLog.timestamp}</span>
              </div>
              <div>
                <strong>OPERATIONAL TENANT: </strong>
                <span style={{ textTransform: 'uppercase' }}>{selectedLog.tenant_id}</span>
              </div>
              <div>
                <strong>EXECUTOR ID: </strong>
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)' }}>{selectedLog.analyst_id}</span>
              </div>
            </div>

            <strong style={{ display: 'block', marginBottom: 6 }}>PAYLOAD & REASONING DATA:</strong>
            <div className="cyber-terminal" style={{ flex: 1, overflowY: 'auto', maxHeight: '350px' }}>
              <pre style={{ color: '#e5e7eb', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                {JSON.stringify(selectedLog.details, null, 2)}
              </pre>
            </div>
          </div>
        ) : (
          <div style={{ textAlign: 'center', padding: '100px 0', color: 'var(--text-muted)' }}>
            <Eye size={40} style={{ opacity: 0.1, marginBottom: 16 }} />
            <p>Select a log row on the left to review the compliance trace details and prompt history.</p>
          </div>
        )}
      </div>

    </div>
  );
};
