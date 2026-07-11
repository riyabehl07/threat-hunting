from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

# --- INPUT SCHEMAS ---

class NetworkFlow(BaseModel):
    switch_id: str
    src_ip: str
    dst_ip: str
    protocol: str
    bytes: int
    flow_duration: int
    east_west_traffic: bool
    microsegmentation_state: str
    flow_path: List[str]

class EndpointLog(BaseModel):
    timestamp: str
    hostname: str
    username: str
    process_name: str
    parent_process: str
    action: str
    details: str

class SiemEvent(BaseModel):
    incident_id: str = Field(..., example="INC-4412")
    alert_type: str = Field(..., example="Unknown East-West SMB Scanning")
    source_ip: str = Field(..., example="10.0.0.5")
    destination_hosts: int = Field(default=1)
    protocol: str = Field(..., example="SMB")
    anomaly_score: float = Field(..., example=0.91)
    asset_criticality: str = Field(..., example="High")
    user_privilege: str = Field(..., example="Administrator")
    historical_behavior: str = Field(..., example="Rare SMB scanning")
    authentication_failures: int = Field(default=0)
    threat_intel_matches: List[str] = Field(default_factory=list)
    network_flows: List[NetworkFlow] = Field(default_factory=list)
    endpoint_logs: List[EndpointLog] = Field(default_factory=list)
    tenant_id: str = Field(default="tenant-a")

class CustomAlertRequest(BaseModel):
    tenant_id: str = "tenant-a"
    raw_json: Dict[str, Any]

# --- OUTPUT SCHEMAS ---

class IncidentSummary(BaseModel):
    incident_id: str
    classification: str
    known_or_unknown: str
    severity: str
    confidence_score: float

class AttackAnalysis(BaseModel):
    attacker_objective: str
    attack_pattern: str
    attack_progression: str
    propagation_risk: str

class MitreAttackMapping(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    confidence: float
    evidence: List[str]

class KillChainAnalysis(BaseModel):
    current_stage: str
    previous_stages: List[str]
    probable_next_stage: str
    progression_confidence: float

class TimelineEvent(BaseModel):
    timestamp: str
    event: str

class RiskAssessment(BaseModel):
    severity_score: int
    business_impact: str
    urgency: str
    blast_radius: str
    operational_risk: str

class SdnResponseAction(BaseModel):
    action: str
    target: str
    justification: str
    confidence: float
    requires_approval: bool
    rollback_procedure: str

class AnalystExplanation(BaseModel):
    executive_summary: str
    technical_summary: str
    recommended_next_steps: List[str]

class FullOrchestrationResponse(BaseModel):
    incident_summary: IncidentSummary
    attack_analysis: AttackAnalysis
    mitre_attack_mapping: List[MitreAttackMapping]
    kill_chain_analysis: KillChainAnalysis
    timeline_reconstruction: List[TimelineEvent]
    risk_assessment: RiskAssessment
    sdn_response_plan: List[SdnResponseAction]
    analyst_explanation: AnalystExplanation

# --- SYSTEM MANAGEMENT SCHEMAS ---

class ConfigUpdate(BaseModel):
    gemini_api_key: Optional[str] = None
    fallback_model: Optional[str] = None
    auto_containment_critical: Optional[bool] = None

class TenantInfo(BaseModel):
    tenant_id: str
    name: str
    industry: str
    critical_assets: List[str]
    auto_mitigation_enabled: bool
