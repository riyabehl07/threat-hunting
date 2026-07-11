import time
from typing import List, Dict, Any, Optional

# In-memory audit trail database (isolates log history)
_AUDIT_DB: List[Dict[str, Any]] = []

def log_audit_entry(
    event_type: str, 
    details: Dict[str, Any], 
    tenant_id: str, 
    analyst_id: str = "SYSTEM"
) -> Dict[str, Any]:
    """
    Creates a new entry in the audit trail.
    event_type can be: "SIEM_INGEST", "AI_REASONING_PIPELINE", "POLICY_VALIDATION", 
                      "SDN_ACTION_ENFORCED", "ANALYST_APPROVAL", "ACTION_ROLLBACK"
    """
    entry = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "event_type": event_type,
        "details": details,
        "tenant_id": tenant_id,
        "analyst_id": analyst_id
    }
    _AUDIT_DB.insert(0, entry)  # Prepend to show latest logs first
    return entry

def get_audit_trail(tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Returns the complete audit log, optionally filtered by tenant."""
    if tenant_id:
        return [entry for entry in _AUDIT_DB if entry["tenant_id"] == tenant_id]
    return _AUDIT_DB

# Keep track of active SDN containment blocks so we can roll them back
_ACTIVE_SDN_ENFORCEMENTS: List[Dict[str, Any]] = []

def record_sdn_enforcement(
    incident_id: str, 
    action: str, 
    target: str, 
    vendor_payloads: Dict[str, Any],
    tenant_id: str
):
    """Logs that an SDN action was deployed, enabling rollback tracking."""
    # Remove any existing enforcement for this target/action combination first
    rollback_existing_enforcement(tenant_id, target, action)
    
    _ACTIVE_SDN_ENFORCEMENTS.append({
        "incident_id": incident_id,
        "action": action,
        "target": target,
        "vendor_payloads": vendor_payloads,
        "tenant_id": tenant_id,
        "enforced_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    })

def get_active_enforcements(tenant_id: str) -> List[Dict[str, Any]]:
    """Lists currently deployed containment rules for a tenant."""
    return [e for e in _ACTIVE_SDN_ENFORCEMENTS if e["tenant_id"] == tenant_id]

def rollback_existing_enforcement(tenant_id: str, target: str, action: str) -> bool:
    """Removes a record from the active deployments list."""
    global _ACTIVE_SDN_ENFORCEMENTS
    initial_len = len(_ACTIVE_SDN_ENFORCEMENTS)
    _ACTIVE_SDN_ENFORCEMENTS = [
        e for e in _ACTIVE_SDN_ENFORCEMENTS 
        if not (e["tenant_id"] == tenant_id and e["target"] == target and e["action"] == action)
    ]
    return len(_ACTIVE_SDN_ENFORCEMENTS) < initial_len
