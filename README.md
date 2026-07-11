# Aether SDN Shield: LLM-Driven SDN Threat Hunting & Automated Response Platform

Aether SDN Shield is an enterprise-grade cyber defense orchestration platform designed to correlate SIEM alerts, perform contextual threat reasoning via Large Language Models (LLMs), validate response recommendations against strict safety policies, and execute vendor-agnostic Software-Defined Networking (SDN) containment rules.

---

## 🚀 Key Features

* **12-Stage Cyber Reasoning Pipeline**: Automates telemetry validation, multi-source event correlation, known vs. unknown threat classification, chronological timeline reconstruction, MITRE ATT&CK mapping, and Kill Chain progression analysis.
* **Deterministic Policy Engine**: Acts as a safety gatekeeper. It intercepts AI-recommended actions that attempt to isolate critical assets (like primary Domain Controllers or transaction databases) and automatically downgrades them to safer alternatives (such as port-specific microsegmentation and traffic mirroring).
* **Progressive HITL (Human-in-the-Loop) Controls**: Maps severity risk levels directly to enforcement workflows:
  * **Low**: Log/Observe only.
  * **Medium**: Requires manual analyst verification and approval.
  * **High/Critical**: Authorizes immediate autonomous SDN quarantine (except for protected assets).
* **Vendor-Agnostic SDN Abstraction**: Translates high-level containment intents into native REST/OpenFlow instructions for **ONOS**, **Cisco ACI**, **VMware NSX-T**, and **OpenDaylight**.
* **SeceonMCP Integration**: Links with a **Model Context Protocol (MCP)** server via stdio-based JSON-RPC, querying live alerts from Seceon's API with graceful connectivity fallbacks.
* **Simulated Event Bus**: Emulates an asynchronous broker (Kafka/Redis Streams style) with a pub-sub worker queue to buffer alert surges.
* **Immutable Compliance Trail**: Maintains a tenant-isolated compliance ledger recording raw inputs, LLM prompt histories, policy decisions, and rule rollbacks.
* **Dynamic Network Map**: An interactive SVG topology visualizer showing live node security states, traffic flows, and animated threat vectors.

---

## 📂 Project Structure

```
LLM Reasoner/
├── backend/
│   ├── app/
│   │   ├── main.py                # FastAPI endpoints, CORS, startup logic
│   │   ├── config.py              # System config (Gemini key, server secrets)
│   │   ├── orchestrator.py        # 12-step reasoning orchestrator & Model Router
│   │   ├── rag_engine.py          # Local RAG context resolver (ATT&CK, Sigma, CVEs)
│   │   ├── policy_engine.py       # Safety validations & HITL threshold mappings
│   │   ├── sdn_abstraction.py     # Intent-to-vendor API compiler (ONOS/ACI/NSX/ODL)
│   │   ├── event_bus.py           # Simulated streaming event bus & worker queue
│   │   ├── audit_trail.py         # Compliance log store & rollback tracker
│   │   ├── mcp_connector.py       # Stdio JSON-RPC MCP client for Seceon
│   │   └── models.py              # Pydantic validation schemas
│   ├── requirements.txt           # fastapi, uvicorn, requests, dotenv
│   └── run.py                     # Backend server launcher
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── NetworkTopology.tsx   # Dynamic SVG topology visualizer
│   │   │   ├── IncidentFeed.tsx      # Priority alert queue
│   │   │   ├── CyberReasoning.tsx    # 12-step stepper, MITRE, Kill Chain timeline
│   │   │   ├── SDNOrchestrator.tsx   # Deploys, rollbacks, compiled vendor terminal
│   │   │   ├── AlertPlayground.tsx   # Custom SIEM JSON sandbox & Gemini key panel
│   │   │   ├── AuditLogs.tsx         # Compliance history with prompt traces
│   │   │   └── RAGExplorer.tsx       # Live context database explorer
│   │   ├── App.tsx                   # Layout manager & WebSocket/API poller
│   │   ├── App.css                   # Glassmorphism, terminals, steppers css
│   │   └── index.css                 # Theme constants, variables & scrollbars
│   ├── package.json
│   └── vite.config.ts
```

---

## ⚙️ Prerequisites

* **Python**: 3.10+ (pip package manager)
* **Node.js**: 18+ (npm package manager)

---

## 🛠️ Setup & Running Instructions

### 1. Start the FastAPI Backend
1. Open a terminal and navigate to the backend directory:
   ```bash
   cd backend
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Set your environment variables in a `.env` file (Optional - if omitted, it runs in local heuristic compile mode):
   ```ini
   GEMINI_API_KEY="your-google-gemini-api-key"
   ```
4. Start the server:
   ```bash
   python run.py
   ```
   *The server launches on `http://127.0.0.1:8000` with Swagger docs available at `/docs`.*

### 2. Start the Vite React Frontend
1. Open a new terminal and navigate to the frontend directory:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Launch the development server:
   ```bash
   npm run dev
   ```
   *Open your browser and navigate to **`http://localhost:5173/`**.*

---

## 🧪 Testing Scenarios (Walkthrough Guide)

### Scenario A: High Severity Attack (Autonomous Quarantine)
1. Select alert **`INC-4412`** (`Unknown East-West SMB Scanning` from source `10.0.0.5`).
2. Go to **AI Threat Correlation** to view the 12-stage analysis mapping to MITRE `T1021.002` (SMB Admin Shares).
3. Go to **SDN Containment Intent**: because the severity is **91** (Critical) and the source is a standard workstation, the Policy Engine auto-enforces isolation.
4. On the map, the link to `10.0.0.5` breaks, and the node is enclosed in a red firewall block.

### Scenario B: Core Infrastructure Attack (Safety Override)
1. Select alert **`INC-4413`** (`OS Credential Dumping` from source `10.0.0.2` [Domain Controller]).
2. Inspect **SDN Containment Intent**: the AI's recommendation to "Isolate Host" is blocked by the Safety Engine. 
3. The Policy Engine overrides it to **"Apply Microsegmentation"** (blocking port 445 only) + **"Mirror Traffic"** for analysis, and sets status to `PENDING APPROVAL`.
4. Click **Approve & Deploy Rules**: the map link stays online, but a **green microsegmentation shield** is wrapped around the Domain Controller node.
5. Click **Rollback Enforcement**: the microsegmentation rules are instantly withdrawn and the node status reverts.

### Scenario C: Custom Alert Ingestion
1. Go to the **Alert Playground** tab.
2. Edit the raw SIEM JSON configuration and click **Publish & Run Reasoner**.
3. The platform processes the alert asynchronously. The right panel will output the completed, compiled **8-part machine-readable JSON**.
4. Go back to the **SOC Alert Dashboard** to see the custom alert live in the queue and SVG topology!

### Scenario D: Querying SeceonMCP Alerts
1. In the sidebar under **SIEM MCP Connector**, click **Query Seceon MCP Alerts**.
2. The platform connects to the stdio JSON-RPC server (`C:\Users\Riya behl\Downloads\SeceonMCP\SeceonMCP\server.py`) and invokes `get_seceon_alerts`.
3. If the Seceon API (`10.10.2.5`) is unreachable (e.g. if the corporate VPN is not active), the client catches the connection error and loads a simulated **Seceon OTM Ransomware File Encryption Alert (`SEC-7712`)** onto the dashboard queue for sandbox correlation testing.
