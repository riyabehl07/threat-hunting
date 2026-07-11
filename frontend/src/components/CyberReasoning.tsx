import React from 'react';
import { Cpu, Terminal, Layers, Activity, Calendar } from 'lucide-react';

interface CyberReasoningProps {
  incident: any;
}

export const CyberReasoning: React.FC<CyberReasoningProps> = ({ incident }) => {
  if (!incident) {
    return (
      <div className="glass-card" style={{ textAlign: 'center', padding: '40px', color: 'var(--text-muted)' }}>
        <Cpu size={48} style={{ marginBottom: 16, opacity: 0.3 }} />
        <h3>No Incident Selected</h3>
        <p style={{ fontSize: '0.8rem', marginTop: 8 }}>Select an incident from the queue to view AI threat hunting analysis.</p>
      </div>
    );
  }

  const report = incident.report;
  if (!report) return null;

  // 14-Stage Kill Chain list
  const KILL_CHAIN_STAGES = [
    'Reconnaissance', 'Weaponization', 'Delivery', 'Social Engineering', 'Exploitation',
    'Persistence', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement',
    'Collection', 'Command & Control', 'Exfiltration', 'Impact'
  ];

  const currentStage = report.kill_chain_analysis?.current_stage;
  const previousStages = report.kill_chain_analysis?.previous_stages || [];
  const probableNextStage = report.kill_chain_analysis?.probable_next_stage;

  const getStageStatus = (stage: string) => {
    if (stage === currentStage) return 'current';
    if (stage === probableNextStage) return 'next';
    if (previousStages.includes(stage) || KILL_CHAIN_STAGES.indexOf(stage) < KILL_CHAIN_STAGES.indexOf(currentStage)) return 'completed';
    return 'unobserved';
  };

  // MITRE Mini Matrix Tactics
  const MITRE_TACTICS = [
    { name: 'Execution', id: 'T1059' },
    { name: 'Cred Access', id: 'T1003' },
    { name: 'Discovery', id: 'T1018' },
    { name: 'Lateral Mov', id: 'T1021' },
    { name: 'C2 Control', id: 'T1071' },
    { name: 'Exfiltration', id: 'T1048' }
  ];

  // Helper to check if tactic matches mapping
  const getMitreCellHighlight = (tacticName: string) => {
    const mappings = report.mitre_attack_mapping || [];
    const match = mappings.find((m: any) => 
      m.tactic?.toLowerCase().includes(tacticName.toLowerCase().split(' ')[0]) ||
      m.technique_name?.toLowerCase().includes(tacticName.toLowerCase().split(' ')[0])
    );
    return match ? { isHighlight: true, id: match.technique_id, conf: match.confidence } : { isHighlight: false, id: '', conf: 0 };
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      
      {/* 12-Step Reasoning Pipeline Run */}
      <div className="glass-card">
        <h4 className="card-title">
          <Activity size={16} /> 12-STAGE CYBER REASONING PIPELINE
        </h4>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', fontSize: '0.7rem' }}>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 1. Telemetry integrity verified</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 7. 14-stage Kill Chain mapped</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 2. Multi-source events correlated</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 8. Attacker next action predicted</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 3. Attack patterns correlated</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 9. Propagation risk evaluated</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 4. Attack legitimacy determined</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 10. SDN containment optimized</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 5. Attack timeline reconstructed</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 11. Rollback-safe actions compiled</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 6. MITRE ATT&CK techniques mapped</div>
          <div className="pipeline-step completed"><span className="pipeline-step-dot"></span> 12. SOC payload generated</div>
        </div>
      </div>

      {/* Cyber Kill Chain Stepper */}
      <div className="glass-card">
        <div className="flex-between" style={{ marginBottom: 12 }}>
          <h4 className="card-title" style={{ margin: 0 }}>
            <Layers size={16} /> 14-STAGE CYBER KILL CHAIN
          </h4>
          <span style={{ fontSize: '0.65rem', fontFamily: 'var(--font-mono)', color: 'var(--accent-amber)' }}>
            PROG CONF: {Math.round((report.kill_chain_analysis?.progression_confidence || 0.85) * 100)}%
          </span>
        </div>
        <div className="kill-chain-stepper">
          {KILL_CHAIN_STAGES.map((stage, idx) => {
            const status = getStageStatus(stage);
            return (
              <span key={idx} className={`kill-chain-step ${status}`} title={stage}>
                {idx + 1}. {stage}
              </span>
            );
          })}
        </div>
      </div>

      {/* Framework & Timeline Split */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px' }}>
        
        {/* MITRE Mapping */}
        <div className="glass-card" style={{ marginBottom: 0 }}>
          <h4 className="card-title">
            <Cpu size={16} /> MITRE ATT&CK CORRELATION
          </h4>
          <div className="mitre-mini-matrix">
            {MITRE_TACTICS.map((tac, idx) => {
              const check = getMitreCellHighlight(tac.name);
              return (
                <div key={idx} className={`mitre-cell ${check.isHighlight ? 'highlight' : ''}`} style={{ gridColumn: (idx % 2) ? '2' : '1', gridRow: Math.floor(idx / 2) + 1 }}>
                  <div style={{ fontSize: '7px', textTransform: 'uppercase', color: 'var(--text-muted)' }}>{tac.name}</div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: '9px', marginTop: 2 }}>
                    {check.isHighlight ? `${check.id} (${Math.round(check.conf * 100)}%)` : '-'}
                  </div>
                </div>
              );
            })}
          </div>

          <div style={{ marginTop: 16 }}>
            <h5 style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-primary)', marginBottom: 8 }}>EVIDENCE DETECTED:</h5>
            <ul style={{ paddingLeft: 16, fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
              {report.mitre_attack_mapping?.map((mapping: any, idx: number) => (
                <li key={idx} style={{ marginBottom: 4 }}>
                  <strong style={{ color: 'var(--accent-rose)', fontFamily: 'var(--font-mono)' }}>{mapping.technique_id}</strong>: {mapping.evidence[0]}
                </li>
              ))}
            </ul>
          </div>
        </div>

        {/* Timeline Reconstruction */}
        <div className="glass-card" style={{ marginBottom: 0 }}>
          <h4 className="card-title">
            <Calendar size={16} /> RECONSTRUCTED ATTACK TIMELINE
          </h4>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {report.timeline_reconstruction?.map((event: any, idx: number) => (
              <div key={idx} style={{ display: 'flex', gap: 12, fontSize: '0.7rem' }}>
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)', fontWeight: 'bold' }}>{event.timestamp}</span>
                <span style={{ color: 'var(--text-secondary)' }}>{event.event}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Narrative explanations */}
      <div className="glass-card">
        <h4 className="card-title">
          <Terminal size={16} /> DECISION REASONING NARRATIVE
        </h4>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: '0.75rem' }}>
          <div>
            <strong style={{ color: 'var(--accent-cyan)' }}>EXECUTIVE SUMMARY:</strong>
            <p style={{ color: 'var(--text-secondary)', marginTop: 4 }}>{report.analyst_explanation?.executive_summary}</p>
          </div>
          <div>
            <strong style={{ color: 'var(--accent-violet)' }}>TECHNICAL CORRELATION LOGS:</strong>
            <p style={{ color: 'var(--text-secondary)', marginTop: 4 }}>{report.analyst_explanation?.technical_summary}</p>
          </div>
          <div>
            <strong style={{ color: 'var(--accent-emerald)' }}>RECOMMENDED NEXT STEPS:</strong>
            <ol style={{ paddingLeft: 16, color: 'var(--text-secondary)', marginTop: 4 }}>
              {report.analyst_explanation?.recommended_next_steps?.map((step: string, idx: number) => (
                <li key={idx} style={{ marginBottom: 2 }}>{step}</li>
              ))}
            </ol>
          </div>
        </div>
      </div>

    </div>
  );
};
