import time
from typing import Dict, Any, List, Optional
from fastapi import FastAPI, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from app.models import (
    SiemEvent, CustomAlertRequest, ConfigUpdate, 
    FullOrchestrationResponse, SdnResponseAction
)
from app.config import SETTINGS, TENANTS
from app.orchestrator import run_reasoning_pipeline
from app.event_bus import event_bus_instance
from app.sdn_abstraction import compile_sdn_intent
from app.policy_engine import evaluate_safety_and_approval
from app.audit_trail import (
    log_audit_entry, get_audit_trail, record_sdn_enforcement, 
    get_active_enforcements, rollback_existing_enforcement
)
from app.mcp_connector import call_seceon_mcp_tool

app = FastAPI(title="Enterprise LLM-Driven SDN Threat Hunting Backend")

# Configure CORS for React Frontend communication
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify frontend port (e.g. http://localhost:5173)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory stores
INCIDENTS_DB: Dict[str, Dict[str, Any]] = {}

# Pre-seed historical incidents on server startup
def pre_seed_database():
    # Scenario 1: Critical Threat (Active SMB Lateral Movement targeting DB server)
    event1 = SiemEvent(
        incident_id="INC-4412",
        alert_type="Unknown East-West SMB Scanning",
        source_ip="10.0.0.5",
        destination_hosts=8,
        protocol="SMB",
        anomaly_score=0.91,
        asset_criticality="High",
        user_privilege="Administrator",
        historical_behavior="Rare SMB scanning from this host",
        authentication_failures=17,
        threat_intel_matches=["T1021.002", "sigma-smb-lateral"],
        network_flows=[
            {
                "switch_id": "of:0000000000000001",
                "src_ip": "10.0.0.5",
                "dst_ip": "10.0.0.20",
                "protocol": "SMB",
                "bytes": 892313,
                "flow_duration": 420,
                "east_west_traffic": True,
                "microsegmentation_state": "disabled",
                "flow_path": ["workgroup-switch-A", "core-switch", "accounting-database"]
            }
        ],
        endpoint_logs=[
            {
                "timestamp": "08:05:12",
                "hostname": "wrk-admin-05",
                "username": "admin_jeff",
                "process_name": "powershell.exe",
                "parent_process": "explorer.exe",
                "action": "Process Creation",
                "details": "powershell.exe -ExecutionPolicy Bypass -Command 'Get-SmbShare'"
            }
        ],
        tenant_id="tenant-a"
    )
    
    # Run pipeline to compile analysis
    report1 = run_reasoning_pipeline(event1)
    INCIDENTS_DB[event1.incident_id] = {
        "event": event1.model_dump(),
        "report": report1,
        "status": "AUTONOMOUSLY CONTAINED" if not report1["sdn_response_plan"][0]["requires_approval"] else "PENDING APPROVAL",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 3600))
    }
    
    # Auto-record enforcement if autonomously contained
    if INCIDENTS_DB[event1.incident_id]["status"] == "AUTONOMOUSLY CONTAINED":
        action_item = report1["sdn_response_plan"][0]
        payloads = compile_sdn_intent(action_item["action"], action_item["target"])
        record_sdn_enforcement(
            incident_id=event1.incident_id,
            action=action_item["action"],
            target=action_item["target"],
            vendor_payloads=payloads["vendor_payloads"],
            tenant_id=event1.tenant_id
        )

    # Scenario 2: High Threat on Domain Controller (Safety Override demo)
    event2 = SiemEvent(
        incident_id="INC-4413",
        alert_type="OS Credential Dumping Anomaly",
        source_ip="10.0.0.2", # IP of Domain Controller
        destination_hosts=1,
        protocol="LDAP",
        anomaly_score=0.88,
        asset_criticality="High",
        user_privilege="SYSTEM",
        historical_behavior="No process read anomalies on LSASS",
        authentication_failures=0,
        threat_intel_matches=["T1003.001", "sigma-lsass-dump"],
        network_flows=[],
        endpoint_logs=[
            {
                "timestamp": "09:12:44",
                "hostname": "domain-controller",
                "username": "SYSTEM",
                "process_name": "lsass.exe",
                "parent_process": "services.exe",
                "action": "Process Access",
                "details": "lsass.exe read memory access by unknown process id 3412 (mimikatz.exe)"
            }
        ],
        tenant_id="tenant-a"
    )
    report2 = run_reasoning_pipeline(event2)
    INCIDENTS_DB[event2.incident_id] = {
        "event": event2.model_dump(),
        "report": report2,
        "status": "PENDING APPROVAL" if report2["sdn_response_plan"][0]["requires_approval"] else "CONTAINED",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 1800))
    }



# Startup Event
@app.on_event("startup")
def startup_event():
    event_bus_instance.start()
    
    # Subscribe worker to 'siem.telemetry' to process alerts asynchronously
    def telemetry_subscriber(event_data: SiemEvent):
        logger.info(f"Asynchronous worker picked up alert {event_data.incident_id}")
        report = run_reasoning_pipeline(event_data)
        
        # Determine status
        requires_app = any(action["requires_approval"] for action in report["sdn_response_plan"])
        status = "PENDING APPROVAL" if requires_app else "AUTONOMOUSLY CONTAINED"
        
        # Save to DB
        INCIDENTS_DB[event_data.incident_id] = {
            "event": event_data.model_dump(),
            "report": report,
            "status": status,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        }
        
        # Auto-contain if permitted
        if status == "AUTONOMOUSLY CONTAINED":
            for action in report["sdn_response_plan"]:
                payloads = compile_sdn_intent(action["action"], action["target"])
                record_sdn_enforcement(
                    incident_id=event_data.incident_id,
                    action=action["action"],
                    target=action["target"],
                    vendor_payloads=payloads["vendor_payloads"],
                    tenant_id=event_data.tenant_id
                )
                log_audit_entry(
                    event_type="SDN_ACTION_ENFORCED",
                    details={
                        "incident_id": event_data.incident_id,
                        "action": action["action"],
                        "target": action["target"],
                        "trigger": "Autonomous Enforcement Engine",
                        "payloads": payloads["vendor_payloads"]
                    },
                    tenant_id=event_data.tenant_id
                )
                
    event_bus_instance.subscribe("siem.telemetry", telemetry_subscriber)
    
    # Pre-seed the DB for dynamic dashboard contents
    pre_seed_database()

@app.on_event("shutdown")
def shutdown_event():
    event_bus_instance.stop()

# --- REST ENDPOINTS ---

@app.get("/api/tenants")
def get_tenants():
    """Lists all configured tenants."""
    return TENANTS

@app.get("/api/settings")
def get_settings():
    """Retrieves current settings, masking the API key."""
    key = SETTINGS.get("gemini_api_key") or ""
    masked_key = f"••••••••{key[-4:]}" if len(key) > 4 else ""
    return {
        "gemini_api_key": masked_key,
        "has_key": len(key) > 0,
        "fallback_model": SETTINGS.get("fallback_model"),
        "auto_containment_critical": SETTINGS.get("auto_containment_critical")
    }

@app.post("/api/settings")
def update_settings(cfg: ConfigUpdate):
    """Updates reasoning settings (Gemini API key, model choice, etc.)."""
    if cfg.gemini_api_key is not None:
        # If user uploads a new key, save it. Keep old key if they send masked string
        if not cfg.gemini_api_key.startswith("••••"):
            SETTINGS["gemini_api_key"] = cfg.gemini_api_key
    if cfg.fallback_model is not None:
        SETTINGS["fallback_model"] = cfg.fallback_model
    if cfg.auto_containment_critical is not None:
        SETTINGS["auto_containment_critical"] = cfg.auto_containment_critical
    return {"status": "SUCCESS", "message": "Settings updated."}

@app.get("/api/alerts")
def get_alerts(tenant_id: Optional[str] = None):
    """Retrieves all logged incidents."""
    alerts = []
    for inc_id, data in INCIDENTS_DB.items():
        if not tenant_id or data["event"]["tenant_id"] == tenant_id:
            alerts.append({
                "incident_id": inc_id,
                "alert_type": data["event"]["alert_type"],
                "source_ip": data["event"]["source_ip"],
                "severity": data["report"]["incident_summary"]["severity"],
                "status": data["status"],
                "timestamp": data["timestamp"],
                "tenant_id": data["event"]["tenant_id"],
                "report": data["report"],
                "event": data["event"]
            })
    # Sort by timestamp descending
    alerts.sort(key=lambda x: x["timestamp"], reverse=True)
    return alerts

@app.post("/api/alerts/ingest")
def ingest_alert(event: SiemEvent):
    """Ingests a SIEM alert and streams it to the Event Bus topic asynchronously."""
    # Ensure it's not a duplicate active ID
    if event.incident_id in INCIDENTS_DB:
        event.incident_id = f"{event.incident_id}-{int(time.time())}"
        
    log_audit_entry(
        event_type="SIEM_INGEST",
        details={"incident_id": event.incident_id, "alert_type": event.alert_type, "source_ip": event.source_ip},
        tenant_id=event.tenant_id
    )
    
    # Publish to Event Bus
    event_bus_instance.publish("siem.telemetry", event)
    return {"status": "QUEUED", "incident_id": event.incident_id, "message": "Alert published to event bus topic 'siem.telemetry'."}

@app.post("/api/alerts/custom-sandbox")
def parse_custom_sandbox_alert(req: CustomAlertRequest):
    """
    Directly analyzes a custom JSON SIEM alert in the playground, 
    returning the structured 12-stage analysis synchronously.
    """
    try:
        raw = req.raw_json
        # Convert dictionary to SiemEvent, filling missing keys with defaults
        event = SiemEvent(
            incident_id=raw.get("incident_id") or raw.get("incident_id") or f"INC-{int(time.time())}",
            alert_type=raw.get("alert_type") or "Unknown Anomalous Alert",
            source_ip=raw.get("source_ip") or "10.0.0.5",
            destination_hosts=raw.get("destination_hosts") or 1,
            protocol=raw.get("protocol") or "TCP",
            anomaly_score=float(raw.get("anomaly_score") or 0.8),
            asset_criticality=raw.get("asset_criticality") or "Medium",
            user_privilege=raw.get("user_privilege") or "LocalUser",
            historical_behavior=raw.get("historical_behavior") or "N/A",
            authentication_failures=int(raw.get("authentication_failures") or 0),
            threat_intel_matches=raw.get("threat_intel_matches") or [],
            network_flows=raw.get("network_flows") or [],
            endpoint_logs=raw.get("endpoint_logs") or [],
            tenant_id=req.tenant_id
        )
        
        # Process synchronously
        report = run_reasoning_pipeline(event)
        
        # Save to DB so it shows up in dashboard alert feed
        requires_app = any(action["requires_approval"] for action in report["sdn_response_plan"])
        status = "PENDING APPROVAL" if requires_app else "AUTONOMOUSLY CONTAINED"
        
        INCIDENTS_DB[event.incident_id] = {
            "event": event.model_dump(),
            "report": report,
            "status": status,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        }
        
        # Trigger autonomous deployment if applicable
        if status == "AUTONOMOUSLY CONTAINED":
            for action in report["sdn_response_plan"]:
                payloads = compile_sdn_intent(action["action"], action["target"])
                record_sdn_enforcement(
                    incident_id=event.incident_id,
                    action=action["action"],
                    target=action["target"],
                    vendor_payloads=payloads["vendor_payloads"],
                    tenant_id=event.tenant_id
                )
        
        return {
            "incident_id": event.incident_id,
            "status": status,
            "report": report
        }
        
    except Exception as err:
        raise HTTPException(status_code=400, detail=f"Failed to parse alert: {err}")

@app.post("/api/sdn/deploy")
def deploy_sdn_rule(
    incident_id: str = Body(...), 
    action: str = Body(...), 
    target: str = Body(...),
    tenant_id: str = Body(...)
):
    """Analyst containment approval. Compiles intent and pushes rules to SDN controllers."""
    if incident_id not in INCIDENTS_DB:
        raise HTTPException(status_code=404, detail="Incident not found.")
        
    # Translate intent to vendor payloads
    payloads = compile_sdn_intent(action, target)
    
    # Save active deployment
    record_sdn_enforcement(incident_id, action, target, payloads["vendor_payloads"], tenant_id)
    
    # Update incident status
    INCIDENTS_DB[incident_id]["status"] = "CONTAINED"
    
    # Log audit entry
    log_audit_entry(
        event_type="SDN_ACTION_ENFORCED",
        details={
            "incident_id": incident_id,
            "action": action,
            "target": target,
            "trigger": "Manual Analyst Approval",
            "payloads": payloads["vendor_payloads"]
        },
        tenant_id=tenant_id,
        analyst_id="ANALYST-101"
    )
    
    return {
        "status": "SUCCESS",
        "action": action,
        "target": target,
        "vendor_payloads": payloads["vendor_payloads"]
    }

@app.post("/api/sdn/rollback")
def rollback_sdn_rule(
    incident_id: str = Body(...), 
    action: str = Body(...), 
    target: str = Body(...),
    tenant_id: str = Body(...)
):
    """Removes a deployed SDN containment rule, restoring traffic flows."""
    if incident_id not in INCIDENTS_DB:
        raise HTTPException(status_code=404, detail="Incident not found.")
        
    # Revoke deployment
    existed = rollback_existing_enforcement(tenant_id, target, action)
    if not existed:
        raise HTTPException(status_code=400, detail="No active SDN rule deployed for this target.")
        
    # Update incident status back
    INCIDENTS_DB[incident_id]["status"] = "PENDING APPROVAL"
    
    # Log audit entry
    log_audit_entry(
        event_type="ACTION_ROLLBACK",
        details={
            "incident_id": incident_id,
            "action": action,
            "target": target,
            "rollback_cmd": f"DELETE /flows/target/{target}"
        },
        tenant_id=tenant_id,
        analyst_id="ANALYST-101"
    )
    
    return {"status": "SUCCESS", "message": "SDN containment rules withdrawn."}

@app.get("/api/sdn/active")
def get_active_sdn_rules(tenant_id: str):
    """Retrieves list of deployed firewall/routing blocks for a tenant."""
    return get_active_enforcements(tenant_id)

@app.get("/api/audit-trail")
def fetch_audit_logs(tenant_id: Optional[str] = None):
    """Retrieves security compliance log traces."""
    return get_audit_trail(tenant_id)

@app.get("/api/rag/search")
def search_rag(query: str):
    """Exposes interactive search endpoint for local RAG database."""
    from app.rag_engine import query_rag
    # Perform RAG query
    return query_rag(query, "")

@app.post("/api/mcp/fetch")
def fetch_seceon_mcp_alerts(limit: int = 5):
    """
    Executes the SeceonMCP stdio server in its Windows venv,
    calls get_seceon_alerts, and processes any alerts received.
    """
    result = call_seceon_mcp_tool(limit=limit)
    
    # Log the action in the audit logs
    log_audit_entry(
        event_type="SIEM_INGEST",
        details={
            "action": "Seceon MCP Alert Query",
            "mcp_status": result["status"],
            "mcp_message": result.get("message", "Success")
        },
        tenant_id="tenant-a",
        analyst_id="ANALYST-101"
    )

    if result["status"] == "SUCCESS":
        try:
            alerts = json.loads(result["raw_output"])
            ingested_count = 0
            for raw_alert in alerts:
                event_id = f"SEC-{raw_alert.get('id') or int(time.time() + ingested_count)}"
                event = SiemEvent(
                    incident_id=event_id,
                    alert_type=raw_alert.get("alertName") or raw_alert.get("type") or "Seceon Correlated Security Alert",
                    source_ip=raw_alert.get("sourceIp") or raw_alert.get("srcIp") or "10.0.0.5",
                    destination_hosts=int(raw_alert.get("destHostsCount") or 1),
                    protocol=raw_alert.get("protocol") or "TCP",
                    anomaly_score=float(raw_alert.get("threatScore") or raw_alert.get("score") or 0.88),
                    asset_criticality="High" if raw_alert.get("critical") else "Medium",
                    user_privilege="admin_jeff" if "admin" in str(raw_alert).lower() else "LocalUser",
                    historical_behavior="First observed anomalous behavioral flow via Seceon OTM",
                    authentication_failures=int(raw_alert.get("failedLogins") or 0),
                    threat_intel_matches=raw_alert.get("iocs") or [],
                    network_flows=[],
                    endpoint_logs=[],
                    tenant_id="tenant-a"
                )
                
                # Publish to Event Bus for correlation & reasoning
                event_bus_instance.publish("siem.telemetry", event)
                ingested_count += 1
                
            return {
                "status": "SUCCESS",
                "message": f"Successfully fetched and ingested {ingested_count} alerts from Seceon MCP Server.",
                "alerts": alerts
            }
        except Exception as e:
            return {
                "status": "ERROR",
                "message": f"MCP returned data, but failed to parse alerts: {str(e)}",
                "raw_output": result["raw_output"]
            }
            
    elif result["status"] == "API_UNREACHABLE":
        # Fallback to simulated Seceon alerts for demonstration
        simulated_alert = SiemEvent(
            incident_id=f"SEC-7712",
            alert_type="Seceon OTM: Ransomware File Encryption Activity",
            source_ip="10.0.0.5",
            destination_hosts=1,
            protocol="SMB",
            anomaly_score=0.97,
            asset_criticality="High",
            user_privilege="admin_jeff",
            historical_behavior="Abnormal file renaming sequence detected by Seceon OTM",
            authentication_failures=0,
            threat_intel_matches=["ransomware-precursor", "bulk-file-rename"],
            network_flows=[],
            endpoint_logs=[],
            tenant_id="tenant-a"
        )
        # Publish
        event_bus_instance.publish("siem.telemetry", simulated_alert)
        
        return {
            "status": "API_UNREACHABLE",
            "message": "Seceon MCP server executed successfully, but the Seceon SIEM API (10.10.2.5) was unreachable. Displaying a simulated Seceon OTM ransomware event in sandbox.",
            "simulated_alert_id": "SEC-7712"
        }
    else:
        return {
            "status": "ERROR",
            "message": f"Failed to execute SeceonMCP process: {result['message']}"
        }
