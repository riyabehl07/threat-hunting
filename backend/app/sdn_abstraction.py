from typing import Dict, Any

def generate_onos_payload(action: str, target_ip: str) -> Dict[str, Any]:
    """ONOS OpenFlow Intent / Flow objective payload."""
    if "isolate" in action.lower():
        return {
            "method": "POST",
            "url": "/onos/v1/flows?appId=org.soc.sdn.containment",
            "headers": {"Content-Type": "application/json"},
            "payload": {
                "priority": 50000,
                "timeout": 0,
                "isPermanent": True,
                "deviceId": "of:0000000000000001",
                "treatment": {
                    "instructions": [{"type": "DROP"}]
                },
                "selector": {
                    "criteria": [
                        {"type": "ETH_TYPE", "ethType": "0x0800"}, # IPv4
                        {"type": "IPV4_SRC", "ip": f"{target_ip}/32"}
                    ]
                }
            }
        }
    elif "microsegment" in action.lower():
        return {
            "method": "POST",
            "url": "/onos/v1/intents",
            "headers": {"Content-Type": "application/json"},
            "payload": {
                "type": "SinglePointToMultiPointIntent",
                "appId": "org.soc.sdn.microsegment",
                "resources": [],
                "selector": {
                    "criteria": [
                        {"type": "ETH_TYPE", "ethType": "0x0800"},
                        {"type": "IPV4_SRC", "ip": f"{target_ip}/32"},
                        {"type": "IP_PROTO", "protocol": 6}, # TCP
                        {"type": "TCP_DST", "tcpPort": 445} # Block SMB lateral port
                    ]
                },
                "treatment": {
                    "instructions": [{"type": "DROP"}]
                }
            }
        }
    elif "rate_limit" in action.lower() or "limit" in action.lower():
        return {
            "method": "POST",
            "url": "/onos/v1/meters/of:0000000000000001",
            "payload": {
                "unit": "KBPS",
                "burst": True,
                "bands": [
                    {"type": "DROP", "rate": 100, "burstSize": 10} # Rate limit to 100 KB/s
                ]
            }
        }
    elif "honeypot" in action.lower() or "redirect" in action.lower():
        return {
            "method": "POST",
            "url": "/onos/v1/flows",
            "payload": {
                "priority": 51000,
                "selector": {
                    "criteria": [
                        {"type": "ETH_TYPE", "ethType": "0x0800"},
                        {"type": "IPV4_SRC", "ip": f"{target_ip}/32"}
                    ]
                },
                "treatment": {
                    "instructions": [
                        {"type": "L3MODIFICATION", "subtype": "IPV4_DST", "ip": "10.0.0.99"}, # Reroute to honeypot IP
                        {"type": "OUTPUT", "port": "3"} # Honeypot switch port
                    ]
                }
            }
        }
    return {"status": "NOOP", "info": "Monitoring only. No ONOS rules deployed."}


def generate_cisco_aci_payload(action: str, target_ip: str) -> Dict[str, Any]:
    """Cisco ACI APIC Endpoint Group (EPG) microsegmentation dynamic contract config."""
    if "isolate" in action.lower():
        return {
            "method": "POST",
            "url": "/api/node/mo/uni/tn-common/ap-SOC_Containment/epg-Quarantine.json",
            "payload": {
                "fvAEPg": {
                    "attributes": {"dn": "uni/tn-common/ap-SOC_Containment/epg-Quarantine", "name": "Quarantine_EPG"},
                    "children": [
                        {
                            "fvCrEpg": { # Move host IP dynamically to Quarantine EPG
                                "attributes": {"name": f"host_{target_ip.replace('.', '_')}", "ip": target_ip}
                            }
                        }
                    ]
                }
            }
        }
    elif "microsegment" in action.lower():
        return {
            "method": "POST",
            "url": "/api/node/mo/uni/tn-common/ap-SOC_Containment/epg-Microseg.json",
            "payload": {
                "fvAEPg": {
                    "attributes": {"name": "Microseg_EPG"},
                    "children": [
                        {
                            "fvRsProv": { # Attach a deny-SMB contract to this EPG
                                "attributes": {"tnVzBrCPName": "Deny_Lateral_SMB_Contract"}
                            }
                        }
                    ]
                }
            }
        }
    return {"status": "NOOP", "info": "Monitoring only. No Cisco ACI contracts modified."}


def generate_vmware_nsx_payload(action: str, target_ip: str) -> Dict[str, Any]:
    """VMware NSX-T Distributed Firewall (DFW) API call payload."""
    if "isolate" in action.lower() or "quarantine" in action.lower():
        return {
            "method": "PATCH",
            "url": "/policy/api/v1/infra/domains/default/security-policies/SOC_Incident_Response",
            "payload": {
                "rules": [
                    {
                        "id": f"Rule_{target_ip.replace('.', '_')}",
                        "display_name": f"Block-Compromised-Host-{target_ip}",
                        "source_groups": [f"/infra/domains/default/groups/IP_{target_ip.replace('.', '_')}"],
                        "destination_groups": ["ANY"],
                        "services": ["ANY"],
                        "action": "DROP",
                        "scope": ["/infra/domains/default/groups/DFW_Enforced_Group"]
                    }
                ]
            }
        }
    elif "microsegment" in action.lower():
        return {
            "method": "PATCH",
            "url": "/policy/api/v1/infra/domains/default/security-policies/SOC_Microsegmentation",
            "payload": {
                "rules": [
                    {
                        "id": f"Rule_SMB_{target_ip.replace('.', '_')}",
                        "display_name": f"Deny-Lateral-SMB-{target_ip}",
                        "source_groups": [f"/infra/domains/default/groups/IP_{target_ip.replace('.', '_')}"],
                        "destination_groups": ["/infra/domains/default/groups/Internal_LAN_Subnets"],
                        "services": ["/infra/services/Microsoft-DS"], # port 445
                        "action": "DROP",
                        "scope": ["ANY"]
                    }
                ]
            }
        }
    return {"status": "NOOP", "info": "Monitoring only. No VMware NSX-T rules changed."}


def generate_opendaylight_payload(action: str, target_ip: str) -> Dict[str, Any]:
    """OpenDaylight (ODL) Openflowplugin RESTCONF flow translation."""
    if "isolate" in action.lower():
        xml_body = f"""<flow xmlns="urn:opendaylight:flow:inventory">
  <id>999</id>
  <table_id>0</table_id>
  <priority>500</priority>
  <match>
    <ethernet-match>
      <ethernet-type><type>2048</type></ethernet-type>
    </ethernet-match>
    <ipv4-source>{target_ip}/32</ipv4-source>
  </match>
  <instructions>
    <instruction>
      <order>0</order>
      <apply-actions>
        <action><order>0</order><drop-action/></action>
      </apply-actions>
    </instruction>
  </instructions>
</flow>"""
        return {
            "method": "PUT",
            "url": f"/restconf/config/opendaylight-inventory:nodes/node/openflow:1/table/0/flow/999",
            "headers": {"Content-Type": "application/xml"},
            "payload": xml_body
        }
    return {"status": "NOOP", "info": "Monitoring only. No OpenDaylight flows defined."}


def compile_sdn_intent(action: str, target_ip: str) -> Dict[str, Any]:
    """
    Vendor-agnostic SDN Translation Layer. 
    Compiles abstract 'Containment Intent' into vendor-specific API formats.
    """
    return {
        "intent": {
            "action": action,
            "target": target_ip
        },
        "vendor_payloads": {
            "ONOS": generate_onos_payload(action, target_ip),
            "Cisco_ACI": generate_cisco_aci_payload(action, target_ip),
            "VMware_NSX": generate_vmware_nsx_payload(action, target_ip),
            "OpenDaylight": generate_opendaylight_payload(action, target_ip)
        }
    }
