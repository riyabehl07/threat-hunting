import re
from typing import List, Dict, Any

# MITRE ATT&CK Database
MITRE_ATTACK_DB = [
    {
        "id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use SMB to execute actions on remote systems, mount admin shares (C$, ADMIN$), and transfer tools.",
        "keywords": ["smb", "share", "admin$", "c$", "windows share", "net use", "ipc$"]
    },
    {
        "id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to access credential material in LSASS memory (e.g., via mimikatz, procdump, rundll32).",
        "keywords": ["lsass", "credential dump", "mimikatz", "memory dump", "samr", "procdump"]
    },
    {
        "id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may use PowerShell to execute commands, download payloads, and execute code in memory.",
        "keywords": ["powershell", "encodedcommand", "iex", "invoke-expression", "ps1", "bypass"]
    },
    {
        "id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "description": "Adversaries may use HTTP, HTTPS, or WebSockets to communicate with Command and Control (C2) servers.",
        "keywords": ["http", "https", "c2", "beaconing", "user-agent", "outbound post", "traffic burst"]
    },
    {
        "id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "description": "Adversaries may exfiltrate data using alternative protocols such as DNS, ICMP, FTP, or SMTP.",
        "keywords": ["dns tunneling", "exfiltration", "data transfer", "icmp tunnel", "high volume outbound"]
    },
    {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "description": "Adversaries may use password guessing attacks (e.g., RDP, SSH, SMB login attempts) to gain access.",
        "keywords": ["brute force", "failed logins", "password guess", "rdp brute", "authentication failure"]
    },
    {
        "id": "T1047",
        "name": "Windows Management Instrumentation (WMI)",
        "tactic": "Execution",
        "description": "Adversaries may use WMI to execute commands on remote systems, conduct discovery, and establish persistence.",
        "keywords": ["wmi", "wmic", "remote wmi", "win32_process", "wmi execution"]
    }
]

# CVE Database
CVE_DB = [
    {
        "id": "CVE-2021-44228",
        "name": "Log4Shell",
        "description": "Apache Log4j2 JNDI remote code execution vulnerability.",
        "keywords": ["log4j", "jndi", "ldap", "log4shell", "rmi"]
    },
    {
        "id": "CVE-2020-1472",
        "name": "Zerologon",
        "description": "Microsoft Netlogon elevation of privilege vulnerability allowing domain takeover.",
        "keywords": ["zerologon", "netlogon", "elevation of privilege", "domain controller", "active directory"]
    },
    {
        "id": "CVE-2023-34362",
        "name": "MOVEit Transfer RCE",
        "description": "SQL injection vulnerability in MOVEit Transfer leading to remote code execution and data theft.",
        "keywords": ["moveit", "sql injection", "file transfer", "sftp exfiltration"]
    }
]

# Sigma Detection Rules Database
SIGMA_RULES_DB = [
    {
        "id": "sigma-smb-lateral",
        "name": "Suspicious SMB Admin Shares Access",
        "condition": "Multiple SMB requests to ADMIN$ or C$ shares within 1 minute from a non-domain-controller source.",
        "keywords": ["smb", "admin$", "c$", "lateral"]
    },
    {
        "id": "sigma-dns-tunneling",
        "name": "DNS Query Length Anomaly (Tunneling)",
        "condition": "High volume of DNS TXT/CNAME queries containing long alphanumeric subdomains (>60 chars).",
        "keywords": ["dns", "tunneling", "txt query", "cname", "exfiltration"]
    },
    {
        "id": "sigma-lsass-dump",
        "name": "LSASS Process Dump Detected",
        "condition": "Process memory access to lsass.exe by unprivileged or suspicious parent processes (e.g., notepad.exe, cmd.exe).",
        "keywords": ["lsass", "dump", "mimikatz"]
    }
]

# SDN Containment Playbooks
SDN_PLAYBOOKS_DB = [
    {
        "name": "SMB Lateral Movement Response",
        "mitigation_steps": [
            "Isolate the source endpoint using SDN flow blocking.",
            "Apply microsegmentation to block SMB port 445 on adjacent switches.",
            "Rollback: Remove matching OpenFlow block entry for source IP."
        ],
        "keywords": ["smb", "lateral", "scan", "administrative shares"]
    },
    {
        "name": "Exfiltration Mitigation",
        "mitigation_steps": [
            "Rate limit DNS traffic from the source IP using OpenFlow meters.",
            "Sinkhole outbound connection to C2 destination by rewriting flow match.",
            "Reroute traffic to deep inspection probe."
        ],
        "keywords": ["exfiltration", "dns tunneling", "c2", "beaconing"]
    },
    {
        "name": "Critical Asset Safeguard",
        "mitigation_steps": [
            "Never isolate core infrastructure like Domain Controllers or SWIFT Gateways.",
            "Instead, apply strict dynamic ACLs to block only the compromised source IP flows.",
            "Redirect attacking flow to honeypot; mirror logs for forensic analysis."
        ],
        "keywords": ["domain controller", "critical asset", "primary", "ad-controller", "database"]
    }
]

def search_database(query: str, database: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Simple keyword search with matching scores."""
    tokens = re.findall(r'\w+', query.lower())
    results = []
    for item in database:
        score = 0
        text_to_search = " ".join([str(v) for v in item.values() if isinstance(v, (str, list))]).lower()
        
        # Keyword-based scoring
        for kw in item.get("keywords", []):
            if kw.lower() in query.lower():
                score += 5
        
        # Word token matching
        for token in tokens:
            if token in text_to_search:
                score += 1
                
        if score > 0:
            results.append((item, score))
            
    # Sort by score descending
    results.sort(key=lambda x: x[1], reverse=True)
    return [r[0] for r in results]

def query_rag(alert_type: str, details: str) -> Dict[str, Any]:
    """Retrieve matching context across all security reference databases."""
    search_query = f"{alert_type} {details}"
    
    matched_attack = search_database(search_query, MITRE_ATTACK_DB)[:2]
    matched_cves = search_database(search_query, CVE_DB)[:1]
    matched_sigma = search_database(search_query, SIGMA_RULES_DB)[:2]
    matched_playbooks = search_database(search_query, SDN_PLAYBOOKS_DB)[:1]
    
    return {
        "mitre_attack": matched_attack,
        "cves": matched_cves,
        "sigma_rules": matched_sigma,
        "sdn_playbooks": matched_playbooks
    }

def format_rag_context_for_prompt(rag_results: Dict[str, Any]) -> str:
    """Format the retrieved context into a readable markdown snippet for the LLM."""
    context_str = "=== RETRIEVED SECURITY CONTEXT (RAG) ===\n"
    
    if rag_results["mitre_attack"]:
        context_str += "--- MITRE ATT&CK Reference ---\n"
        for tech in rag_results["mitre_attack"]:
            context_str += f"- Technique {tech['id']}: {tech['name']} (Tactic: {tech['tactic']})\n  Description: {tech['description']}\n"
            
    if rag_results["cves"]:
        context_str += "\n--- CVE Reference ---\n"
        for cve in rag_results["cves"]:
            context_str += f"- {cve['id']}: {cve['name']}\n  Description: {cve['description']}\n"
            
    if rag_results["sigma_rules"]:
        context_str += "\n--- Sigma Detection Rules ---\n"
        for sig in rag_results["sigma_rules"]:
            context_str += f"- {sig['name']}: Condition: {sig['condition']}\n"
            
    if rag_results["sdn_playbooks"]:
        context_str += "\n--- SDN Playbooks & Mitigations ---\n"
        for pb in rag_results["sdn_playbooks"]:
            context_str += f"- Playbook: {pb['name']}\n  Enforcement Steps:\n"
            for step in pb["mitigation_steps"]:
                context_str += f"    * {step}\n"
                
    context_str += "========================================\n"
    return context_str
