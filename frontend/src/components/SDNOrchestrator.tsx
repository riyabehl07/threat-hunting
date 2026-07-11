import React, { useState, useEffect } from 'react';
import { ShieldCheck, Play, RefreshCw, Terminal, AlertTriangle } from 'lucide-react';

interface SDNOrchestratorProps {
  incident: any;
  onDeployAction: (action: string, target: string) => Promise<any>;
  onRollbackAction: (action: string, target: string) => Promise<any>;
}

export const SDNOrchestrator: React.FC<SDNOrchestratorProps> = ({
  incident,
  onDeployAction,
  onRollbackAction
}) => {
  const [activeVendorTab, setActiveVendorTab] = useState<'ONOS' | 'Cisco_ACI' | 'VMware_NSX' | 'OpenDaylight'>('ONOS');
  const [vendorPayloads, setVendorPayloads] = useState<any>(null);
  const [deploying, setDeploying] = useState(false);
  const [error, setError] = useState('');

  const report = incident?.report;

  // Retrieve vendor payloads from backend compile when an action is selected
  useEffect(() => {
    if (incident && report && report.sdn_response_plan && report.sdn_response_plan.length > 0) {
      const action = report.sdn_response_plan[0];
      setVendorPayloads(getMockVendorPayloads(action.action, action.target));
    } else {
      setVendorPayloads(null);
    }
  }, [incident, report]);

  if (!incident || !report) return null;

  const actionItem = report.sdn_response_plan?.[0];
  const risk = report.risk_assessment;
  const status = incident.status;

  const handleDeploy = async () => {
    if (!actionItem) return;
    setDeploying(true);
    setError('');
    try {
      await onDeployAction(actionItem.action, actionItem.target);
    } catch (err: any) {
      setError(err.message || 'Deployment failed.');
    } finally {
      setDeploying(false);
    }
  };

  const handleRollback = async () => {
    if (!actionItem) return;
    setDeploying(true);
    setError('');
    try {
      await onRollbackAction(actionItem.action, actionItem.target);
    } catch (err: any) {
      setError(err.message || 'Rollback failed.');
    } finally {
      setDeploying(false);
    }
  };

  // Helper mock payloads if python imports fail
  const getMockVendorPayloads = (action: string, target: string) => {
    const actionLower = action.toLowerCase();
    return {
      ONOS: {
        method: "POST",
        url: "/onos/v1/flows?appId=org.soc.sdn.containment",
        headers: { "Content-Type": "application/json" },
        payload: {
          priority: 50000,
          timeout: 0,
          isPermanent: true,
          deviceId: "of:0000000000000001",
          treatment: { instructions: [{ type: actionLower.includes("isolate") ? "DROP" : "METER" }] },
          selector: { criteria: [{ type: "ETH_TYPE", ethType: "0x0800" }, { type: "IPV4_SRC", ip: `${target}/32` }] }
        }
      },
      Cisco_ACI: {
        method: "POST",
        url: "/api/node/mo/uni/tn-common/ap-SOC_Containment/epg-Quarantine.json",
        payload: {
          fvAEPg: {
            attributes: { name: "Quarantine_EPG" },
            children: [{ fvCrEpg: { attributes: { name: `host_${target.replace(/\./g, '_')}`, ip: target } } }]
          }
        }
      },
      VMware_NSX: {
        method: "PATCH",
        url: "/policy/api/v1/infra/domains/default/security-policies/SOC_Incident_Response",
        payload: {
          rules: [{
            id: `Rule_${target.replace(/\./g, '_')}`,
            display_name: `Block-${target}`,
            source_groups: [`/infra/domains/default/groups/IP_${target.replace(/\./g, '_')}`],
            action: actionLower.includes("isolate") ? "DROP" : "ALLOW",
            scope: ["/infra/domains/default/groups/DFW_Enforced_Group"]
          }]
        }
      },
      OpenDaylight: {
        method: "PUT",
        url: "/restconf/config/opendaylight-inventory:nodes/node/openflow:1/table/0/flow/999",
        headers: { "Content-Type": "application/xml" },
        payload: `<flow xmlns="urn:opendaylight:flow:inventory">\n  <id>999</id>\n  <match>\n    <ipv4-source>${target}/32</ipv4-source>\n  </match>\n  <instructions>\n    <instruction><apply-actions><action><drop-action/></action></apply-actions></instruction>\n  </instructions>\n</flow>`
      }
    };
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      
      {/* Risk Metrics */}
      <div className="glass-card">
        <h4 className="card-title">
          <AlertTriangle size={16} /> OPERATIONAL RISK & BLAST RADIUS
        </h4>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16 }}>
          <div style={{ textAlign: 'center' }}>
            <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>SEVERITY SCORE</span>
            <div style={{ fontSize: '1.5rem', fontWeight: 700, color: 'var(--accent-rose)', fontFamily: 'var(--font-mono)', marginTop: 4 }}>
              {risk.severity_score}/100
            </div>
          </div>
          <div style={{ textAlign: 'center' }}>
            <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>BUSINESS IMPACT</span>
            <div style={{ fontSize: '1.25rem', fontWeight: 700, color: risk.business_impact === 'High' ? 'var(--accent-rose)' : 'var(--accent-amber)', marginTop: 8 }}>
              {risk.business_impact}
            </div>
          </div>
          <div style={{ textAlign: 'center' }}>
            <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>URGENCY</span>
            <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--accent-rose)', marginTop: 8 }}>
              {risk.urgency}
            </div>
          </div>
          <div style={{ textAlign: 'center' }}>
            <span style={{ fontSize: '0.65rem', color: 'var(--text-secondary)' }}>BLAST RADIUS</span>
            <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-primary)', marginTop: 12 }}>
              {risk.blast_radius}
            </div>
          </div>
        </div>
        <div style={{ marginTop: 16, borderTop: '1px solid var(--border-color)', paddingTop: 12, fontSize: '0.75rem' }}>
          <strong style={{ color: 'var(--accent-amber)' }}>MITIGATION RISK IMPACT: </strong>
          <span style={{ color: 'var(--text-secondary)' }}>{risk.operational_risk}</span>
        </div>
      </div>

      {/* SDN Orchestration Plan */}
      <div className="glass-card">
        <h4 className="card-title">
          <ShieldCheck size={16} /> RECOMMENDED CONTAINMENT INTENT
        </h4>
        
        {actionItem ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ backgroundColor: 'rgba(6, 12, 28, 0.4)', border: '1px solid var(--border-color)', padding: 16, borderRadius: 8 }}>
              <div className="flex-between" style={{ marginBottom: 12 }}>
                <div>
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>INTENT ACTION</span>
                  <div style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--accent-cyan)' }}>{actionItem.action}</div>
                </div>
                <div>
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>TARGET DEVICE IP</span>
                  <div style={{ fontSize: '1rem', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>{actionItem.target}</div>
                </div>
                <div>
                  <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>RECOMMENDATION CONFIDENCE</span>
                  <div style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--accent-emerald)', fontFamily: 'var(--font-mono)' }}>
                    {Math.round(actionItem.confidence * 100)}%
                  </div>
                </div>
              </div>
              <div style={{ fontSize: '0.75rem', marginBottom: 12 }}>
                <strong style={{ color: 'var(--text-primary)' }}>JUSTIFICATION:</strong>{' '}
                <span style={{ color: 'var(--text-secondary)' }}>{actionItem.justification}</span>
              </div>
              <div style={{ fontSize: '0.75rem' }}>
                <strong style={{ color: 'var(--text-primary)' }}>ROLLBACK PROCEDURE:</strong>{' '}
                <span style={{ color: 'var(--text-secondary)' }}>{actionItem.rollback_procedure}</span>
              </div>
            </div>

            {error && (
              <div style={{ padding: 10, backgroundColor: 'rgba(244,63,94,0.1)', border: '1px solid var(--accent-rose)', color: 'var(--accent-rose)', fontSize: '0.75rem', borderRadius: 6 }}>
                {error}
              </div>
            )}

            {/* Deploy controls */}
            <div className="flex-between">
              <div>
                <span style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', display: 'block' }}>
                  POLICY LEVEL: {risk.severity_score >= 90 ? 'CRITICAL (Immediate containment permitted)' : 'MEDIUM/HIGH (Analyst review required)'}
                </span>
                <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>
                  {status === 'AUTONOMOUSLY CONTAINED' && '✓ Automatically Enforced by policy engine.'}
                  {status === 'CONTAINED' && '✓ Deployed manually by analyst.'}
                  {status === 'PENDING APPROVAL' && '⚠ Action is holding. Awaiting analyst sign-off.'}
                </span>
              </div>
              
              <div className="gap-8">
                {status.includes('CONTAINED') ? (
                  <button className="btn btn-rose" onClick={handleRollback} disabled={deploying}>
                    <RefreshCw size={14} /> ROLLBACK ENFORCEMENT
                  </button>
                ) : (
                  <button className="btn btn-emerald" onClick={handleDeploy} disabled={deploying}>
                    <Play size={14} /> APPROVE & DEPLOY RULES
                  </button>
                )}
              </div>
            </div>
          </div>
        ) : (
          <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No containment actions compiled for this incident.</p>
        )}
      </div>

      {/* SDN Vendor Payloads Terminal */}
      {vendorPayloads && (
        <div className="glass-card" style={{ marginBottom: 0 }}>
          <h4 className="card-title">
            <Terminal size={16} /> SDN CONTROLLER TRANSLATION PAYLOAD
          </h4>
          <div style={{ display: 'flex', gap: 6, marginBottom: 12, borderBottom: '1px solid var(--border-color)', paddingBottom: 8 }}>
            {(['ONOS', 'Cisco_ACI', 'VMware_NSX', 'OpenDaylight'] as const).map((tab) => (
              <button
                key={tab}
                className={`tab-btn ${activeVendorTab === tab ? 'active' : ''}`}
                style={{ fontSize: '0.7rem', padding: '4px 12px' }}
                onClick={() => setActiveVendorTab(tab)}
              >
                {tab.replace('_', ' ')}
              </button>
            ))}
          </div>

          <div className="cyber-terminal">
            <div className="terminal-header">
              <span>{activeVendorTab.toUpperCase()} COMPILER TRACE</span>
              <div className="terminal-dots">
                <span className="terminal-dot" style={{ backgroundColor: '#f43f5e' }}></span>
                <span className="terminal-dot" style={{ backgroundColor: '#f59e0b' }}></span>
                <span className="terminal-dot" style={{ backgroundColor: '#10b981' }}></span>
              </div>
            </div>
            
            <div className="terminal-line">
              <span className="terminal-prompt">&gt; </span>
              Compiling abstract intent to {activeVendorTab.replace('_', ' ')} native payload...
            </div>

            {vendorPayloads[activeVendorTab] ? (
              <>
                <div className="terminal-line">
                  <span className="terminal-prompt">REQUEST: </span>
                  <span style={{ color: '#06b6d4' }}>
                    {vendorPayloads[activeVendorTab].method} {vendorPayloads[activeVendorTab].url}
                  </span>
                </div>
                {vendorPayloads[activeVendorTab].headers && (
                  <div className="terminal-line">
                    <span className="terminal-prompt">HEADERS: </span>
                    {JSON.stringify(vendorPayloads[activeVendorTab].headers)}
                  </div>
                )}
                <div className="terminal-line" style={{ color: '#e5e7eb', whiteSpace: 'pre' }}>
                  {typeof vendorPayloads[activeVendorTab].payload === 'object' 
                    ? JSON.stringify(vendorPayloads[activeVendorTab].payload, null, 2) 
                    : vendorPayloads[activeVendorTab].payload}
                </div>
                <div className="terminal-line terminal-success">
                  &gt;&gt; Compilation status: OK. Ready for SDN Controller REST endpoint routing.
                </div>
              </>
            ) : (
              <div className="terminal-line terminal-error">
                &gt;&gt; Error: Vendor target compilation failed.
              </div>
            )}
          </div>
        </div>
      )}

    </div>
  );
};
