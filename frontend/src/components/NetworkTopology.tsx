import React, { useMemo } from 'react';
import { Shield, ShieldAlert, ShieldCheck, Database, HardDrive, Laptop, Server, Network } from 'lucide-react';

interface NetworkTopologyProps {
  tenantId: string;
  activeIncident: any;
  activeSdnRules: any[];
}

export const NetworkTopology: React.FC<NetworkTopologyProps> = ({
  tenantId,
  activeIncident,
  activeSdnRules
}) => {
  // Define layout of switches and endpoints for each tenant
  const layout = useMemo(() => {
    if (tenantId === 'tenant-b') {
      return {
        nodes: [
          { id: 'edge-router', label: 'Edge Router', ip: '192.168.10.1', x: 250, y: 50, type: 'router' },
          { id: 'core-switch', label: 'Core Switch', ip: 'SDN Controlled', x: 250, y: 130, type: 'switch' },
          { id: 'ad-controller', label: 'AD Controller (Critical)', ip: '192.168.10.10', x: 100, y: 220, type: 'dc' },
          { id: 'pos-database', label: 'POS Database (Critical)', ip: '192.168.10.25', x: 200, y: 280, type: 'db' },
          { id: 'store-terminal-1', label: 'Store Term 1', ip: '192.168.10.51', x: 300, y: 280, type: 'workstation' },
          { id: 'store-terminal-2', label: 'Store Term 2', ip: '192.168.10.52', x: 400, y: 220, type: 'workstation' },
          { id: 'corporate-laptop', label: 'Corp Laptop', ip: '192.168.10.63', x: 400, y: 320, type: 'workstation' },
          { id: 'guest-portal', label: 'Guest Portal', ip: '192.168.10.200', x: 100, y: 320, type: 'server' }
        ],
        links: [
          { source: 'edge-router', target: 'core-switch' },
          { source: 'core-switch', target: 'ad-controller' },
          { source: 'core-switch', target: 'pos-database' },
          { source: 'core-switch', target: 'store-terminal-1' },
          { source: 'core-switch', target: 'store-terminal-2' },
          { source: 'core-switch', target: 'corporate-laptop' },
          { source: 'core-switch', target: 'guest-portal' }
        ]
      };
    } else {
      // default: tenant-a
      return {
        nodes: [
          { id: 'core-router', label: 'Core Router', ip: '10.0.0.1', x: 250, y: 50, type: 'router' },
          { id: 'core-switch', label: 'Core Switch', ip: 'SDN Controlled', x: 250, y: 130, type: 'switch' },
          { id: 'domain-controller', label: 'Domain Controller (Critical)', ip: '10.0.0.2', x: 90, y: 210, type: 'dc' },
          { id: 'swift-gateway', label: 'SWIFT Gateway (Critical)', ip: '10.0.0.3', x: 180, y: 270, type: 'swift' },
          { id: 'admin-workstation', label: 'Admin Workstation', ip: '10.0.0.4', x: 320, y: 270, type: 'workstation' },
          { id: 'compromised-host', label: 'Compromised Workstation', ip: '10.0.0.5', x: 410, y: 210, type: 'workstation' },
          { id: 'hr-server', label: 'HR Web Server', ip: '10.0.0.12', x: 120, y: 330, type: 'server' },
          { id: 'accounting-database', label: 'Acct Database (Critical)', ip: '10.0.0.20', x: 250, y: 340, type: 'db' },
          { id: 'guest-wifi-gateway', label: 'Guest Gateway', ip: '10.0.0.99', x: 380, y: 330, type: 'honeypot' }
        ],
        links: [
          { source: 'core-router', target: 'core-switch' },
          { source: 'core-switch', target: 'domain-controller' },
          { source: 'core-switch', target: 'swift-gateway' },
          { source: 'core-switch', target: 'admin-workstation' },
          { source: 'core-switch', target: 'compromised-host' },
          { source: 'core-switch', target: 'hr-server' },
          { source: 'core-switch', target: 'accounting-database' },
          { source: 'core-switch', target: 'guest-wifi-gateway' }
        ]
      };
    }
  }, [tenantId]);

  // Determine isolation/firewall status of nodes from SDN rules
  const sdnStates = useMemo(() => {
    const states: Record<string, { isolated: boolean; microsegmented: boolean; redirected: boolean }> = {};
    
    // Initialize
    layout.nodes.forEach(node => {
      states[node.ip] = { isolated: false, microsegmented: false, redirected: false };
    });

    activeSdnRules.forEach(rule => {
      const targetIp = rule.target;
      if (states[targetIp]) {
        const action = rule.action.toLowerCase();
        if (action.includes('isolate') || action.includes('quarantine')) {
          states[targetIp].isolated = true;
        } else if (action.includes('microseg')) {
          states[targetIp].microsegmented = true;
        } else if (action.includes('redirect') || action.includes('honeypot')) {
          states[targetIp].redirected = true;
        }
      }
    });

    return states;
  }, [layout, activeSdnRules]);

  // Determine active attack flow
  const attackFlow = useMemo(() => {
    if (!activeIncident || activeIncident.status.includes('CONTAINED')) return null;
    
    const srcIp = activeIncident.source_ip;
    const report = activeIncident.report;
    
    // Find target IP from sdn recommended plan target, or default from mock paths
    let dstIp = "";
    if (report && report.sdn_response_plan && report.sdn_response_plan.length > 0) {
      dstIp = report.sdn_response_plan[0].target;
    }
    
    // Find matching source and destination nodes
    const srcNode = layout.nodes.find(n => n.ip === srcIp);
    // Find destination node (if DC dump, it targets domain controller; if SMB scan, it targets database, swift gateway, or admin)
    const dstNode = layout.nodes.find(n => n.ip === dstIp || (dstIp && n.ip.startsWith(dstIp.split('.')[0])));

    if (srcNode) {
      return {
        srcId: srcNode.id,
        dstId: dstNode ? dstNode.id : 'core-switch' // default flow to core switch if destination is unclear
      };
    }
    return null;
  }, [activeIncident, layout]);

  const getNodeIcon = (type: string, ip: string) => {
    const state = sdnStates[ip];
    if (state?.isolated) return <ShieldAlert className="node-ico text-rose" size={20} style={{ color: '#f43f5e' }} />;
    if (state?.microsegmented) return <ShieldCheck className="node-ico text-emerald" size={20} style={{ color: '#10b981' }} />;
    if (state?.redirected) return <Shield className="node-ico text-violet" size={20} style={{ color: '#8b5cf6' }} />;

    switch (type) {
      case 'router':
      case 'switch':
        return <Network size={20} style={{ color: '#06b6d4' }} />;
      case 'db':
        return <Database size={20} style={{ color: '#f59e0b' }} />;
      case 'dc':
      case 'swift':
        return <Server size={20} style={{ color: '#f59e0b' }} />;
      case 'workstation':
        return <Laptop size={20} style={{ color: '#9ca3af' }} />;
      default:
        return <HardDrive size={20} style={{ color: '#9ca3af' }} />;
    }
  };

  return (
    <div className="topology-container">
      <div style={{ position: 'absolute', top: 12, left: 16, display: 'flex', gap: 16, fontSize: '0.65rem', color: 'var(--text-secondary)', zIndex: 2 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: '#06b6d4' }}></span> SDN Core
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: '#f59e0b' }}></span> Critical Asset
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: '#f43f5e' }}></span> Isolated
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: '#10b981' }}></span> Microsegmented
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: '#8b5cf6' }}></span> Honeypot Redirect
        </div>
      </div>

      <svg width="100%" height="100%" viewBox="0 0 500 400" style={{ position: 'relative' }}>
        {/* Draw Links */}
        {layout.links.map((link, idx) => {
          const srcNode = layout.nodes.find(n => n.id === link.source)!;
          const dstNode = layout.nodes.find(n => n.id === link.target)!;
          
          // Check if link is blocked
          const isSrcIsolated = sdnStates[srcNode.ip]?.isolated;
          const isDstIsolated = sdnStates[dstNode.ip]?.isolated;
          const isBlocked = isSrcIsolated || isDstIsolated;

          // Check if this link is part of active attack flow
          const isAttackFlow = 
            attackFlow && 
            ((attackFlow.srcId === srcNode.id && attackFlow.dstId === dstNode.id) ||
             (attackFlow.srcId === srcNode.id && dstNode.id === 'core-switch') ||
             (srcNode.id === 'core-switch' && attackFlow.dstId === dstNode.id));

          return (
            <line
              key={idx}
              x1={srcNode.x}
              y1={srcNode.y}
              x2={dstNode.x}
              y2={dstNode.y}
              className={`link-line ${isBlocked ? 'blocked' : ''} ${isAttackFlow && !isBlocked ? 'attack-pulse' : ''}`}
            />
          );
        })}

        {/* Draw Nodes */}
        {layout.nodes.map((node) => {
          const state = sdnStates[node.ip];
          const isCompromisedSource = activeIncident && activeIncident.source_ip === node.ip;
          
          let circleColor = 'var(--border-color)';
          let strokeGlow = 'none';

          if (state?.isolated) {
            circleColor = 'rgba(244, 63, 94, 0.4)';
            strokeGlow = '0 0 10px var(--accent-rose)';
          } else if (state?.microsegmented) {
            circleColor = 'rgba(16, 185, 129, 0.4)';
            strokeGlow = '0 0 10px var(--accent-emerald)';
          } else if (state?.redirected) {
            circleColor = 'rgba(139, 92, 246, 0.4)';
            strokeGlow = '0 0 10px var(--accent-violet)';
          } else if (isCompromisedSource && !activeIncident.status.includes('CONTAINED')) {
            circleColor = 'rgba(244, 63, 94, 0.6)';
            strokeGlow = '0 0 12px var(--accent-rose)';
          } else if (node.type === 'dc' || node.type === 'db' || node.type === 'swift') {
            circleColor = 'rgba(245, 158, 11, 0.3)';
          }

          return (
            <g key={node.id} className="topo-node" transform={`translate(${node.x}, ${node.y})`}>
              {/* Highlight Rings */}
              {isCompromisedSource && !state?.isolated && !activeIncident.status.includes('CONTAINED') && (
                <circle r="26" fill="none" stroke="#f43f5e" strokeWidth="1.5" strokeDasharray="3 3">
                  <animateTransform attributeName="transform" type="rotate" from="0" to="360" dur="8s" repeatCount="indefinite" />
                </circle>
              )}
              {state?.microsegmented && (
                <circle r="26" fill="none" stroke="#10b981" strokeWidth="1.5" strokeDasharray="5 2" />
              )}
              
              {/* Node Background */}
              <circle
                r="18"
                fill="var(--bg-secondary)"
                stroke={circleColor}
                strokeWidth="2"
                style={{ filter: strokeGlow !== 'none' ? `drop-shadow(${strokeGlow})` : undefined }}
              />

              {/* Node Icon */}
              <g transform="translate(-10, -10)">
                {getNodeIcon(node.type, node.ip)}
              </g>

              {/* Text Labels */}
              <text y="30" className="node-label">{node.label}</text>
              <text y="40" className="node-label" style={{ fontSize: '7px', fill: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                {node.ip}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};
