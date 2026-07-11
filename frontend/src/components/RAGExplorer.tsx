import React, { useState, useEffect } from 'react';
import { Search, Shield, Cpu, BookOpen, Layers } from 'lucide-react';

export const RAGExplorer: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('SMB scanning');
  const [results, setResults] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const handleSearch = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!searchQuery.trim()) return;
    
    setLoading(true);
    try {
      const res = await fetch(`http://127.0.0.1:8000/api/rag/search?query=${encodeURIComponent(searchQuery)}`);
      if (res.ok) {
        const data = await res.json();
        setResults(data);
      }
    } catch {
      console.error('Failed to query RAG database.');
    } finally {
      setLoading(false);
    }
  };

  // Run initial search on mount
  useEffect(() => {
    handleSearch();
  }, []);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      
      {/* Search Bar Card */}
      <div className="glass-card">
        <h4 className="card-title">
          <Search size={16} /> RAG SECURE CONTEXT ENGINE EXPLORER
        </h4>
        <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: 16 }}>
          Search through the local corporate vector store. The AI engine automatically queries this database before prompting to pull MITRE techniques, CVE details, Sigma threat-matching rules, and vendor playbooks to prevent hallucinations.
        </p>

        <form onSubmit={handleSearch} style={{ display: 'flex', gap: 8 }}>
          <input
            type="text"
            className="form-input"
            placeholder="Search by keywords (e.g. LSASS, SMB, Zerologon, DNS Tunneling...)"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <button type="submit" className="btn" disabled={loading}>
            {loading ? 'Searching...' : 'Retrieve Context'}
          </button>
        </form>
      </div>

      {/* Results grid */}
      {results && (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
          
          {/* MITRE ATT&CK */}
          <div className="glass-card" style={{ marginBottom: 0 }}>
            <h4 className="card-title" style={{ borderColor: 'var(--accent-rose)' }}>
              <Cpu size={16} /> MITRE ATT&CK KNOWLEDGE ({results.mitre_attack?.length || 0})
            </h4>
            {results.mitre_attack?.length === 0 ? (
              <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No matching ATT&CK techniques found.</p>
            ) : (
              results.mitre_attack.map((tech: any) => (
                <div key={tech.id} style={{ marginBottom: 16, borderBottom: '1px solid rgba(244,63,94,0.1)', paddingBottom: 12 }}>
                  <div className="flex-between" style={{ marginBottom: 4 }}>
                    <strong style={{ color: 'var(--accent-rose)', fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}>{tech.id}</strong>
                    <span className="status-badge" style={{ fontSize: '0.6rem' }}>{tech.tactic}</span>
                  </div>
                  <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-primary)', marginBottom: 6 }}>{tech.name}</div>
                  <p style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>{tech.description}</p>
                </div>
              ))
            )}
          </div>

          {/* SDN Playbooks */}
          <div className="glass-card" style={{ marginBottom: 0 }}>
            <h4 className="card-title" style={{ borderColor: 'var(--accent-emerald)' }}>
              <Layers size={16} /> SDN MITIGATION PLAYBOOKS ({results.sdn_playbooks?.length || 0})
            </h4>
            {results.sdn_playbooks?.length === 0 ? (
              <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No matching playbooks found.</p>
            ) : (
              results.sdn_playbooks.map((pb: any, idx: number) => (
                <div key={idx} style={{ marginBottom: 16, borderBottom: '1px solid rgba(16,185,129,0.1)', paddingBottom: 12 }}>
                  <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--accent-emerald)', marginBottom: 8 }}>{pb.name}</div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
                    <strong>ENFORCEMENT ACTIONS:</strong>
                    <ul style={{ paddingLeft: 16, marginTop: 4 }}>
                      {pb.mitigation_steps.map((step: string, sIdx: number) => (
                        <li key={sIdx} style={{ marginBottom: 2 }}>{step}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              ))
            )}
          </div>

          {/* Sigma Rules */}
          <div className="glass-card" style={{ marginBottom: 0 }}>
            <h4 className="card-title" style={{ borderColor: 'var(--accent-amber)' }}>
              <BookOpen size={16} /> SIGMA DETECTION RULES ({results.sigma_rules?.length || 0})
            </h4>
            {results.sigma_rules?.length === 0 ? (
              <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No matching Sigma rules found.</p>
            ) : (
              results.sigma_rules.map((sig: any) => (
                <div key={sig.id} style={{ marginBottom: 12, paddingBottom: 8, borderBottom: '1px solid rgba(245,158,11,0.1)' }}>
                  <strong style={{ fontSize: '0.75rem', color: 'var(--accent-amber)', display: 'block', marginBottom: 4 }}>{sig.name}</strong>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', backgroundColor: 'rgba(6,12,28,0.4)', padding: 6, borderRadius: 4 }}>
                    Condition: {sig.condition}
                  </div>
                </div>
              ))
            )}
          </div>

          {/* CVEs */}
          <div className="glass-card" style={{ marginBottom: 0 }}>
            <h4 className="card-title" style={{ borderColor: 'var(--accent-cyan)' }}>
              <Shield size={16} /> VULNERABILITY CVE REFERENCE ({results.cves?.length || 0})
            </h4>
            {results.cves?.length === 0 ? (
              <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No matching CVE mappings found.</p>
            ) : (
              results.cves.map((cve: any) => (
                <div key={cve.id} style={{ marginBottom: 12, paddingBottom: 8 }}>
                  <strong style={{ fontSize: '0.75rem', color: 'var(--accent-cyan)', fontFamily: 'var(--font-mono)', display: 'block', marginBottom: 2 }}>{cve.id}</strong>
                  <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-primary)', marginBottom: 4 }}>{cve.name}</div>
                  <p style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>{cve.description}</p>
                </div>
              ))
            )}
          </div>

        </div>
      )}

    </div>
  );
};
