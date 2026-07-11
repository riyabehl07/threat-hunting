from typing import List, Dict, Any, Tuple
from app.models import SdnResponseAction

# Safety constraints definitions
CRITICAL_ASSET_PROTECTIONS = {
    "Domain Controller": {
        "disallowed_actions": ["isolate", "quarantine_vlan", "block_all"],
        "safe_alternatives": ["apply_microsegmentation", "sinkhole", "rate_limit", "mirror_traffic"],
        "justification_override": "Target is a Domain Controller. Total isolation would disrupt identity services. Swapped to microsegmentation and traffic mirroring for inspection."
    },
    "SWIFT Gateway": {
        "disallowed_actions": ["isolate", "quarantine_vlan"],
        "safe_alternatives": ["rate_limit", "redirect_to_honeypot", "mirror_traffic"],
        "justification_override": "Target is a SWIFT Financial Gateway. Isolation breaks transactions. Swapped to rate limiting and traffic redirection to honeypot."
    },
    "POS Database": {
        "disallowed_actions": ["isolate"],
        "safe_alternatives": ["apply_microsegmentation", "rate_limit"],
        "justification_override": "Target is a Point-of-Sale Database. Full isolation stops retail operations. Swapped to strict microsegmentation blocking only lateral ports."
    }
}

def evaluate_safety_and_approval(
    recommended_actions: List[Dict[str, Any]], 
    severity_score: int, 
    critical_assets_ips: List[str],
    network_nodes: Dict[str, str]  # Map IP to hostname/role
) -> List[SdnResponseAction]:
    """
    Validates LLM-recommended SDN actions against security safety rules 
    and determines if human-in-the-loop approval is required.
    """
    validated_actions = []
    
    # Determine the risk level of the incident based on the severity score
    if severity_score < 30:
        risk_level = "LOW"
    elif severity_score < 70:
        risk_level = "MEDIUM"
    elif severity_score < 90:
        risk_level = "HIGH"
    else:
        risk_level = "CRITICAL"
        
    for action in recommended_actions:
        action_name = action.get("action", "observe").lower().replace(" ", "_")
        target_ip = action.get("target", "")
        justification = action.get("justification", "")
        confidence = action.get("confidence", 0.8)
        rollback = action.get("rollback_procedure", "")
        
        # Check if the target is a critical asset based on IP or mapped role
        asset_role = None
        for role, ip in network_nodes.items():
            if ip == target_ip:
                # Map to standard role name matching our protection keys
                if "domain-controller" in role or "ad-controller" in role:
                    asset_role = "Domain Controller"
                elif "swift-gateway" in role:
                    asset_role = "SWIFT Gateway"
                elif "pos-database" in role or "accounting-database" in role:
                    asset_role = "POS Database"
                break
                
        # Fallback: check if IP is in critical assets list directly
        if not asset_role and target_ip in critical_assets_ips:
            asset_role = "Domain Controller"  # Treat as high priority DC by default
            
        # 1. Apply Safety Engine override if target is protected
        override_triggered = False
        if asset_role and asset_role in CRITICAL_ASSET_PROTECTIONS:
            protections = CRITICAL_ASSET_PROTECTIONS[asset_role]
            
            # If the recommended action is disallowed on this asset
            if any(disallowed in action_name for disallowed in protections["disallowed_actions"]):
                override_triggered = True
                # Select the first safe alternative
                new_action_name = protections["safe_alternatives"][0]
                justification = f"[SAFETY ENGINE OVERRIDE] {protections['justification_override']} Original recommended: {action_name}. Original Justification: {justification}"
                
                # Adapt rollback procedure for new action
                if new_action_name == "apply_microsegmentation":
                    action_name = "Apply Microsegmentation"
                    rollback = "Remove microsegmentation rules blocking peer-to-peer traffic."
                elif new_action_name == "rate_limit":
                    action_name = "Rate Limit Traffic"
                    rollback = "Remove QoS/Rate limiting rule from SDN switch port."
                elif new_action_name == "redirect_to_honeypot":
                    action_name = "Redirect to Honeypot"
                    rollback = "Restore original traffic path routing table on SDN controller."
                else:
                    action_name = "Mirror Traffic"
                    rollback = "Disable port mirroring on switch interface."
                    
        # 2. Determine Human-In-The-Loop Approval requirement
        # Low risk: Observe only, no containment
        # Medium risk: Analyst approval required for all actions
        # High risk: Partial automation. Automate containment on non-critical assets, DC/DBs require approval
        # Critical risk: Immediate autonomous enforcement allowed for all actions, including safety-swapped actions
        
        requires_approval = True
        if risk_level == "LOW":
            # Override containment actions to Log/Observe
            if action_name not in ["observe", "monitor", "Log/Observe"]:
                action_name = "Monitor Only"
                justification = f"[POLICY ENGINE] Incident severity {severity_score} is LOW. Containment denied. Changed to monitoring."
                rollback = "N/A"
            requires_approval = False
        elif risk_level == "MEDIUM":
            requires_approval = True
        elif risk_level == "HIGH":
            # Automate except on critical assets or safety overrides
            if asset_role or override_triggered:
                requires_approval = True
            else:
                requires_approval = False
        elif risk_level == "CRITICAL":
            # Immediate autonomous action permitted
            requires_approval = False
            
        validated_actions.append(
            SdnResponseAction(
                action=action_name,
                target=target_ip,
                justification=justification,
                confidence=confidence if not override_triggered else max(0.5, confidence - 0.15), # Slightly reduce confidence due to override
                requires_approval=requires_approval,
                rollback_procedure=rollback
            )
        )
        
    return validated_actions
