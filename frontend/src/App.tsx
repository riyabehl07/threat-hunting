import { useState, useEffect, useCallback } from 'react';
import { NetworkTopology } from './components/NetworkTopology';
import { IncidentFeed } from './components/IncidentFeed';
import { CyberReasoning } from './components/CyberReasoning';
import { SDNOrchestrator } from './components/SDNOrchestrator';
import { AlertPlayground } from './components/AlertPlayground';
import { AuditLogs } from './components/AuditLogs';
import { RAGExplorer } from './components/RAGExplorer';
import { Shield, Cpu, Terminal, Layers, Info, Wifi, WifiOff, RefreshCw } from 'lucide-react';
import './App.css';

function App() {
  const activeTenant = 'tenant-a';
  const [activeTab, setActiveTab] = useState<'dashboard' | 'playground' | 'audit' | 'rag'>('dashboard');
  const [dashboardSubTab, setDashboardSubTab] = useState<'reasoning' | 'sdn'>('reasoning');
  const [incidents, setIncidents] = useState<any[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<any>(null);
  const [activeSdnRules, setActiveSdnRules] = useState<any[]>([]);
  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const [fetchingMcp, setFetchingMcp] = useState(false);
  const [mcpStatus, setMcpStatus] = useState('');
  const [backendConnected, setBackendConnected] = useState(true);

  const handleFetchMcpAlerts = async () => {
    setFetchingMcp(true);
    setMcpStatus('Running JSON-RPC Handshake...');
    try {
      const res = await fetch('http://127.0.0.1:8000/api/mcp/fetch', {
        method: 'POST'
      });
      if (res.ok) {
        const data = await res.json();
        if (data.status === 'SUCCESS') {
          setMcpStatus(`Success! Ingested ${data.alerts.length} Seceon alerts.`);
          setRefreshTrigger(p => p + 1);
        } else if (data.status === 'API_UNREACHABLE') {
          setMcpStatus('API Offline. Simulated Seceon alert loaded.');
          setRefreshTrigger(p => p + 1);
        } else {
          setMcpStatus(`Error: ${data.message}`);
        }
      } else {
        setMcpStatus('HTTP Error: Failed to contact backend.');
      }
    } catch {
      setMcpStatus('Failed: Backend API offline.');
    } finally {
      setFetchingMcp(false);
      setTimeout(() => setMcpStatus(''), 6000);
    }
  };

  // Fetch incidents
  const fetchIncidents = useCallback(async () => {
    try {
      const res = await fetch(`http://127.0.0.1:8000/api/alerts?tenant_id=${activeTenant}`);
      if (res.ok) {
        const data = await res.json();
        setIncidents(data);
        setBackendConnected(true);
        
        // Auto-select first incident if none selected or if selected isn't in new list
        if (data.length > 0) {
          setSelectedIncident((prev: any) => {
            if (!prev) return data[0];
            const updated = data.find((i: any) => i.incident_id === prev.incident_id);
            return updated || data[0];
          });
        } else {
          setSelectedIncident(null);
        }
      }
    } catch {
      setBackendConnected(false);
      loadMockFallbackIncidents();
    }
  }, [activeTenant]);

  // Fetch active SDN rules
  const fetchActiveSdnRules = useCallback(async () => {
    try {
      const res = await fetch(`http://127.0.0.1:8000/api/sdn/active?tenant_id=${activeTenant}`);
      if (res.ok) {
        const data = await res.json();
        setActiveSdnRules(data);
      }
    } catch {
      // Offline fallback rules
    }
  }, [activeTenant]);

  // Refresh data loop
  useEffect(() => {
    fetchIncidents();
    fetchActiveSdnRules();
    
    // Poll every 3 seconds for streaming telemetry
    const interval = setInterval(() => {
      fetchIncidents();
      fetchActiveSdnRules();
    }, 3000);

    return () => clearInterval(interval);
  }, [fetchIncidents, fetchActiveSdnRules, refreshTrigger]);

  // Fallback simulator for offline mode
  const loadMockFallbackIncidents = () => {
    // Generate pre-seeded incidents locally if FastAPI isn't running
    const mockList = [
      {
        incident_id: "INC-4412",
        alert_type: "Unknown East-West SMB Scanning",
        source_ip: "10.0.0.5",
        severity: "High",
        status: activeSdnRules.some(r => r.target === "10.0.0.5") ? "CONTAINED" : "PENDING APPROVAL",
        timestamp: "2026-06-30 08:02:15",
        tenant_id: "tenant-a",
        event: { source_ip: "10.0.0.5", asset_criticality: "High", user_privilege: "Administrator", historical_behavior: "Rare SMB scanning" },
        report: {
          incident_summary: { incident_id: "INC-4412", classification: "Confirmed Malicious Lateral Movement", known_or_unknown: "unknown", severity: "High", confidence_score: 0.91 },
          attack_analysis: { attacker_objective: "Enumerate and compromise administrative shares.", attack_pattern: "SMB port scanning", attack_progression: "Scanning internal subnet hosts", propagation_risk: "High" },
          mitre_attack_mapping: [{ technique_id: "T1021.002", technique_name: "Remote Services: SMB/Windows Admin Shares", tactic: "Lateral Movement", confidence: 0.94, evidence: ["SMB administrative shares accessed"] }],
          kill_chain_analysis: { current_stage: "Lateral Movement", previous_stages: ["Exploitation"], probable_next_stage: "Collection", progression_confidence: 0.88 },
          timeline_reconstruction: [{ timestamp: "08:02", event: "Initial SMB probing detected" }, { timestamp: "08:05", event: "LSASS credential dump attempt" }],
          risk_assessment: { severity_score: 91, business_impact: "High", urgency: "Immediate", blast_radius: "10.0.0.0/24 subnet", operational_risk: "Low" },
          sdn_response_plan: [{ action: "Isolate Host", target: "10.0.0.5", justification: "Prevent further lateral movement", confidence: 0.95, requires_approval: true, rollback_procedure: "Restore routing tables" }],
          analyst_explanation: { executive_summary: "Host 10.0.0.5 is performing remote network scanning.", technical_summary: "SMB port scanning detected.", recommended_next_steps: ["Approve host isolation rules."] }
        }
      }
    ];
    setIncidents(mockList);
    if (mockList.length > 0) {
      setSelectedIncident((prev: any) => {
        if (!prev) return mockList[0];
        const updated = mockList.find((i: any) => i.incident_id === prev.incident_id);
        return updated || mockList[0];
      });
    }
  };

  const handleDeployAction = async (action: string, target: string) => {
    if (backendConnected) {
      const res = await fetch('http://127.0.0.1:8000/api/sdn/deploy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incident_id: selectedIncident.incident_id,
          action,
          target,
          tenant_id: activeTenant
        })
      });
      if (res.ok) {
        setRefreshTrigger(p => p + 1);
        return await res.json();
      }
      const err = await res.json();
      throw new Error(err.detail);
    } else {
      // Local fallback deployment
      const newRule = { action, target, priority: "High" };
      setActiveSdnRules(prev => [...prev, newRule]);
      setIncidents(prev => 
        prev.map(i => i.incident_id === selectedIncident.incident_id ? { ...i, status: "CONTAINED" } : i)
      );
      setRefreshTrigger(p => p + 1);
    }
  };

  const handleRollbackAction = async (action: string, target: string) => {
    if (backendConnected) {
      const res = await fetch('http://127.0.0.1:8000/api/sdn/rollback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incident_id: selectedIncident.incident_id,
          action,
          target,
          tenant_id: activeTenant
        })
      });
      if (res.ok) {
        setRefreshTrigger(p => p + 1);
        return await res.json();
      }
      const err = await res.json();
      throw new Error(err.detail);
    } else {
      // Local fallback rollback
      setActiveSdnRules(prev => prev.filter(r => !(r.target === target && r.action === action)));
      setIncidents(prev => 
        prev.map(i => i.incident_id === selectedIncident.incident_id ? { ...i, status: "PENDING APPROVAL" } : i)
      );
      setRefreshTrigger(p => p + 1);
    }
  };

  // KPIs
  const kpiMetrics = {
    totalAlerts: incidents.length,
    activeThreats: incidents.filter(i => !i.status.includes('CONTAINED')).length,
    containedThreats: incidents.filter(i => i.status.includes('CONTAINED')).length,
    controllerStatus: backendConnected ? "ONLINE (ONOS Active)" : "OFFLINE (Simulated)"
  };

  return (
    <div className="app-container">
      {/* Header bar */}
      <header className="app-header">
        <div className="brand-section">
          <Shield size={24} style={{ color: '#06b6d4' }} />
          <div>
            <h1>AETHER SDN SHIELD</h1>
            <span style={{ fontSize: '0.6rem', color: 'var(--text-muted)' }}>Enterprise Threat Hunting & Containment Engine</span>
          </div>
          <span className="brand-badge">v1.2</span>
        </div>

        <div className="header-controls">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.75rem', color: backendConnected ? '#10b981' : '#f43f5e' }}>
            {backendConnected ? <Wifi size={14} /> : <WifiOff size={14} />}
            <span>{backendConnected ? 'API Server connected' : 'Local Sandbox mode'}</span>
          </div>
          {/* Single tenant context */}
        </div>
      </header>

      <div className="app-content">
        
        {/* Navigation Sidebar */}
        <div className="sidebar">
          
          <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--border-color)', display: 'flex', flexDirection: 'column', gap: 8 }}>
            <span style={{ fontSize: '0.6rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Navigation</span>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <button className={`btn ${activeTab === 'dashboard' ? '' : 'btn-secondary'}`} onClick={() => setActiveTab('dashboard')} style={{ justifyContent: 'flex-start' }}>
                <Terminal size={14} /> SOC Alert Dashboard
              </button>
              <button className={`btn ${activeTab === 'playground' ? '' : 'btn-secondary'}`} onClick={() => setActiveTab('playground')} style={{ justifyContent: 'flex-start' }}>
                <Layers size={14} /> Alert Playground
              </button>
              <button className={`btn ${activeTab === 'audit' ? '' : 'btn-secondary'}`} onClick={() => setActiveTab('audit')} style={{ justifyContent: 'flex-start' }}>
                <Cpu size={14} /> Compliance Audit Trail
              </button>
              <button className={`btn ${activeTab === 'rag' ? '' : 'btn-secondary'}`} onClick={() => setActiveTab('rag')} style={{ justifyContent: 'flex-start' }}>
                <Info size={14} /> RAG Context Explorer
              </button>
            </div>
          </div>
          <div style={{ padding: '0 20px 16px 20px', borderBottom: '1px solid var(--border-color)', display: 'flex', flexDirection: 'column', gap: 8 }}>
            <span style={{ fontSize: '0.6rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>SIEM MCP Connector</span>
            <button 
              className="btn btn-rose" 
              onClick={handleFetchMcpAlerts} 
              disabled={fetchingMcp} 
              style={{ justifyContent: 'flex-start', fontSize: '0.75rem', gap: 8 }}
            >
              <RefreshCw size={14} className={fetchingMcp ? 'spin' : ''} /> 
              {fetchingMcp ? 'Querying Seceon MCP...' : 'Query Seceon MCP Alerts'}
            </button>
            {mcpStatus && <span style={{ fontSize: '0.6rem', color: 'var(--accent-cyan)', marginTop: 4, fontFamily: 'var(--font-mono)' }}>{mcpStatus}</span>}
          </div>

          {/* Incident Feed shows on sidebar only when in dashboard mode */}
          {activeTab === 'dashboard' && (
            <IncidentFeed
              incidents={incidents}
              selectedIncidentId={selectedIncident?.incident_id}
              onSelectIncident={(inc) => setSelectedIncident(inc)}
            />
          )}
        </div>

        {/* Dashboard Workspace */}
        <div className="main-dashboard">
          
          {activeTab === 'dashboard' ? (
            <div className="tab-content" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              
              {/* KPI Metrics */}
              <div className="metrics-row">
                <div className="glass-card metric-card">
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>TOTAL INCIDENTS</span>
                  <div className="metric-val" style={{ color: 'var(--accent-cyan)' }}>{kpiMetrics.totalAlerts}</div>
                </div>
                <div className="glass-card metric-card">
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>ACTIVE THREATS</span>
                  <div className="metric-val" style={{ color: 'var(--accent-rose)' }}>{kpiMetrics.activeThreats}</div>
                </div>
                <div className="glass-card metric-card">
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>CONTAINED THREATS</span>
                  <div className="metric-val" style={{ color: 'var(--accent-emerald)' }}>{kpiMetrics.containedThreats}</div>
                </div>
                <div className="glass-card metric-card">
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>SDN CONTROLLER</span>
                  <div className="metric-val" style={{ color: '#06b6d4', fontSize: '0.95rem', marginTop: 16 }}>{kpiMetrics.controllerStatus}</div>
                </div>
              </div>

              {/* Main Split Layout */}
              <div className="dashboard-grid">
                
                {/* SVG Topology view */}
                <div className="glass-card" style={{ marginBottom: 0 }}>
                  <h4 className="card-title">SDN FLOW TOPOLOGY MAP</h4>
                  <NetworkTopology
                    tenantId={activeTenant}
                    activeIncident={selectedIncident}
                    activeSdnRules={activeSdnRules}
                  />
                  <div style={{ marginTop: 12, padding: 8, backgroundColor: 'rgba(6,12,28,0.3)', borderRadius: 6, fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
                    <strong>Note:</strong> Dynamic SVG map showing switches and assets. Critical servers are protected by the safety engine from full host isolation.
                  </div>
                </div>

                {/* Sub Tab Panel: Reasoning or SDN Response */}
                <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
                  <div className="dashboard-tabs" style={{ padding: '0 0 8px 0', marginBottom: 12 }}>
                    <button
                      className={`tab-btn ${dashboardSubTab === 'reasoning' ? 'active' : ''}`}
                      onClick={() => setDashboardSubTab('reasoning')}
                    >
                      <Cpu size={14} /> AI Threat Correlation
                    </button>
                    <button
                      className={`tab-btn ${dashboardSubTab === 'sdn' ? 'active' : ''}`}
                      onClick={() => setDashboardSubTab('sdn')}
                    >
                      <Layers size={14} /> SDN Containment Intent
                    </button>
                  </div>
                  
                  <div style={{ flex: 1, overflowY: 'auto' }}>
                    {dashboardSubTab === 'reasoning' ? (
                      <CyberReasoning incident={selectedIncident} />
                    ) : (
                      <SDNOrchestrator
                        incident={selectedIncident}
                        onDeployAction={handleDeployAction}
                        onRollbackAction={handleRollbackAction}
                      />
                    )}
                  </div>
                </div>

              </div>

            </div>
          ) : activeTab === 'playground' ? (
            <div className="tab-content">
              <AlertPlayground
                tenantId={activeTenant}
                onAlertIngested={() => {
                  setRefreshTrigger(p => p + 1);
                }}
              />
            </div>
          ) : activeTab === 'audit' ? (
            <div className="tab-content">
              <AuditLogs
                tenantId={activeTenant}
                refreshTrigger={refreshTrigger}
                onRollbackCompleted={() => {
                  setRefreshTrigger(p => p + 1);
                  fetchActiveSdnRules();
                  fetchIncidents();
                }}
              />
            </div>
          ) : (
            <div className="tab-content">
              <RAGExplorer />
            </div>
          )}

        </div>

      </div>
    </div>
  );
}

export default App;
