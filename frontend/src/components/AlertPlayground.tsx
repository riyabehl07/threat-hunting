import React, { useState, useEffect } from 'react';
import { Terminal, Code, Cpu, Save, Key } from 'lucide-react';

interface AlertPlaygroundProps {
  tenantId: string;
  onAlertIngested: () => void;
}

export const AlertPlayground: React.FC<AlertPlaygroundProps> = ({
  tenantId,
  onAlertIngested
}) => {
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [hasKey, setHasKey] = useState(false);
  const [modelName, setModelName] = useState('gemini-1.5-flash');
  const [customJson, setCustomJson] = useState(`{
  "incident_id": "INC-${Math.floor(Math.random() * 9000 + 1000)}",
  "alert_type": "Zero-Day CVE Exploitation",
  "source_ip": "10.0.0.5",
  "destination_hosts": 1,
  "protocol": "HTTP",
  "anomaly_score": 0.96,
  "asset_criticality": "High",
  "user_privilege": "SYSTEM",
  "historical_behavior": "First occurrence of JNDI outbound requests",
  "authentication_failures": 0,
  "threat_intel_matches": ["CVE-2021-44228", "jndi-ldap"],
  "network_flows": [
    {
      "switch_id": "of:0000000000000001",
      "src_ip": "10.0.0.5",
      "dst_ip": "10.0.0.20",
      "protocol": "LDAP",
      "bytes": 24005,
      "flow_duration": 15,
      "east_west_traffic": true,
      "microsegmentation_state": "disabled",
      "flow_path": ["workgroup-switch-A", "core-switch", "accounting-database"]
    }
  ],
  "endpoint_logs": [
    {
      "timestamp": "10:15:30",
      "hostname": "wrk-admin-05",
      "username": "SYSTEM",
      "process_name": "java.exe",
      "parent_process": "tomcat.exe",
      "action": "Process Execution",
      "details": "JNDI lookup request triggered to external LDAP server"
    }
  ]
}`);
  
  const [loading, setLoading] = useState(false);
  const [resultReport, setResultReport] = useState<any>(null);
  const [saveStatus, setSaveStatus] = useState('');

  // Fetch current backend settings
  useEffect(() => {
    fetch('http://127.0.0.1:8000/api/settings')
      .then(res => res.json())
      .then(data => {
        setHasKey(data.has_key);
        setModelName(data.fallback_model || 'gemini-1.5-flash');
      })
      .catch(() => {});
  }, []);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaveStatus('Saving...');
    try {
      const res = await fetch('http://127.0.0.1:8000/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          gemini_api_key: apiKeyInput || undefined,
          fallback_model: modelName
        })
      });
      if (res.ok) {
        setSaveStatus('Settings saved securely on backend!');
        setApiKeyInput('');
        // Re-fetch key status
        const updated = await fetch('http://127.0.0.1:8000/api/settings').then(r => r.json());
        setHasKey(updated.has_key);
        setTimeout(() => setSaveStatus(''), 3000);
      } else {
        setSaveStatus('Error saving settings.');
      }
    } catch {
      setSaveStatus('Connection failed.');
    }
  };

  const handleProcessAlert = async () => {
    setLoading(true);
    setResultReport(null);
    try {
      // Parse to ensure valid JSON first
      const parsed = JSON.parse(customJson);
      
      const res = await fetch('http://127.0.0.1:8000/api/alerts/custom-sandbox', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenant_id: tenantId,
          raw_json: parsed
        })
      });
      
      if (res.ok) {
        const data = await res.json();
        setResultReport(data.report);
        onAlertIngested(); // Refresh parent queue list
      } else {
        const errData = await res.json();
        alert(`Reasoning Failed: ${errData.detail}`);
      }
    } catch (e: any) {
      alert(`Invalid JSON format: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  const copyToClipboard = () => {
    if (!resultReport) return;
    navigator.clipboard.writeText(JSON.stringify(resultReport, null, 2));
    alert('Orchestration JSON copied to clipboard!');
  };

  return (
    <div className="dashboard-grid">
      
      {/* Left Input panel */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        
        {/* Secrets Configuration (Server-Side key) */}
        <div className="glass-card">
          <h4 className="card-title">
            <Key size={16} /> SERVER-SIDE REASONING CONFIG
          </h4>
          <form onSubmit={handleSaveSettings}>
            <div className="form-group">
              <label>Gemini API Key (API Key stored on server, never exposed in client)</label>
              <input
                type="password"
                className="form-input"
                placeholder={hasKey ? "•••••••••••••••• (API Key Active)" : "Enter Google Gemini API Key"}
                value={apiKeyInput}
                onChange={(e) => setApiKeyInput(e.target.value)}
              />
            </div>
            
            <div className="form-group">
              <label>Model Router Preferred Target</label>
              <select 
                className="form-input" 
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                style={{ backgroundColor: 'var(--bg-primary)' }}
              >
                <option value="gemini-1.5-flash">Gemini 1.5 Flash (Default)</option>
                <option value="gemini-2.0-flash">Gemini 2.0 Flash (Fast)</option>
                <option value="gemini-1.5-pro">Gemini 1.5 Pro (Analytical)</option>
              </select>
            </div>

            <div className="flex-between">
              <span style={{ fontSize: '0.65rem', color: 'var(--accent-emerald)' }}>
                {hasKey ? "✓ LLM Reasoner: Connected directly to Gemini" : "⚠ Key inactive: Falling back to local reasoning gateway"}
              </span>
              <button type="submit" className="btn btn-secondary" style={{ padding: '6px 12px', fontSize: '0.75rem' }}>
                <Save size={12} /> Save Config
              </button>
            </div>
            {saveStatus && <p style={{ fontSize: '0.7rem', color: 'var(--accent-cyan)', marginTop: 8 }}>{saveStatus}</p>}
          </form>
        </div>

        {/* SIEM Telemetry Custom Input */}
        <div className="glass-card" style={{ marginBottom: 0 }}>
          <h4 className="card-title">
            <Code size={16} /> SIEM TELEMETRY INGESTION EDITOR
          </h4>
          <div style={{ position: 'relative' }}>
            <textarea
              style={{
                width: '100%',
                height: '320px',
                fontFamily: 'var(--font-mono)',
                fontSize: '0.75rem',
                backgroundColor: '#020617',
                border: '1px solid var(--border-color)',
                borderRadius: '8px',
                padding: '12px',
                color: '#34d399',
                outline: 'none',
                resize: 'none'
              }}
              value={customJson}
              onChange={(e) => setCustomJson(e.target.value)}
            />
          </div>
          <div className="flex-between" style={{ marginTop: 12 }}>
            <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>
              Current Tenant: {tenantId === 'tenant-a' ? 'Fintech Core' : 'Retail Cloud'}
            </span>
            <button className="btn" onClick={handleProcessAlert} disabled={loading}>
              <Cpu size={14} /> {loading ? 'CORRELATING...' : 'PUBLISH & RUN REASONER'}
            </button>
          </div>
        </div>
      </div>

      {/* Right Output report */}
      <div className="glass-card" style={{ marginBottom: 0, height: '100%', display: 'flex', flexDirection: 'column' }}>
        <div className="flex-between" style={{ marginBottom: 12 }}>
          <h4 className="card-title" style={{ margin: 0 }}>
            <Terminal size={16} /> MACHINE-READABLE ORCHESTRATION PAYLOAD (JSON)
          </h4>
          {resultReport && (
            <button className="btn btn-secondary" onClick={copyToClipboard} style={{ padding: '4px 10px', fontSize: '0.7rem' }}>
              Copy to Clipboard
            </button>
          )}
        </div>

        <div className="cyber-terminal" style={{ flex: 1, minHeight: '440px', overflowY: 'auto' }}>
          <div className="terminal-header">
            <span>SOC_ORCHESTRATION_SCHEMAS.JSON</span>
            <div className="terminal-dots">
              <span className="terminal-dot" style={{ backgroundColor: '#10b981' }}></span>
            </div>
          </div>
          
          {resultReport ? (
            <pre style={{ color: '#67e8f9', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
              {JSON.stringify(resultReport, null, 2)}
            </pre>
          ) : (
            <div style={{ color: 'var(--text-muted)', textAlign: 'center', padding: '100px 0' }}>
              <Code size={40} style={{ opacity: 0.1, marginBottom: 16 }} />
              <p>Publish an alert on the left to see the structured, machine-readable JSON output.</p>
            </div>
          )}
        </div>
      </div>

    </div>
  );
};
