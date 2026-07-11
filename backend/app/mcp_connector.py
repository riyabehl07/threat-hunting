import os
import json
import subprocess
from typing import Dict, Any

MCP_SERVER_DIR = os.getenv("SECEON_MCP_DIR", r"c:\Users\Riya behl\Desktop\AI_SOC\AI-SOC")
PYTHON_EXE = os.getenv("PYTHON_EXE", r"C:\Users\Riya behl\AppData\Local\Programs\Python\Python313\python.exe")
SERVER_PY = os.path.join(MCP_SERVER_DIR, "server.py")

def read_json_response(stdout_stream, expected_id: int) -> Dict[str, Any]:
    """Reads lines from stdout until it parses a valid JSON-RPC message with expected ID."""
    # Limit to reading 30 lines to prevent hanging
    for _ in range(30):
        line = stdout_stream.readline()
        if not line:
            break
        # Skip empty lines or possible server debug outputs
        if not line.strip() or not line.strip().startswith("{"):
            continue
        try:
            parsed = json.loads(line)
            if parsed.get("id") == expected_id:
                return parsed
        except json.JSONDecodeError:
            continue
    raise ValueError(f"Timeout: Did not receive JSON-RPC response with id={expected_id}")

def call_seceon_mcp_tool(limit: int = 5) -> Dict[str, Any]:
    """
    Launches the SeceonMCP server process via Stdio transport on Windows,
    performs the JSON-RPC initialization handshake, invokes get_seceon_alerts,
    and returns the parsed result.
    """
    # Verify environment paths
    if not os.path.exists(PYTHON_EXE):
        return {
            "status": "ERROR",
            "message": f"Windows venv python executable not found at: {PYTHON_EXE}"
        }
    if not os.path.exists(SERVER_PY):
        return {
            "status": "ERROR",
            "message": f"SeceonMCP server.py script not found at: {SERVER_PY}"
        }

    # Prepare standard JSON-RPC payloads
    rpc_init = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "aether-soc-client", "version": "1.0"}
        }
    })

    rpc_initialized = json.dumps({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    })

    rpc_call = json.dumps({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_seceon_alerts",
            "arguments": {
                "limit": limit
            }
        }
    })

    proc = None
    try:
        # Spawn the process with line buffering enabled
        proc = subprocess.Popen(
            [PYTHON_EXE, SERVER_PY],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1, # Line buffering
            cwd=MCP_SERVER_DIR
        )

        # 1. Send initialize payload
        proc.stdin.write(rpc_init + "\n")
        proc.stdin.flush()

        # 2. Read initialize response (using robust JSON-RPC scanner)
        init_resp = read_json_response(proc.stdout, 1)

        # 3. Send initialized notification
        proc.stdin.write(rpc_initialized + "\n")
        proc.stdin.flush()

        # 4. Send tool call payload
        proc.stdin.write(rpc_call + "\n")
        proc.stdin.flush()

        # 5. Read tool call response (using robust JSON-RPC scanner)
        call_resp = read_json_response(proc.stdout, 2)

        # 6. Terminate subprocess safely since transaction is completed
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()

        # Extract tool results
        res = call_resp.get("result", {})
        content = res.get("content", [])
        tool_result = None
        if content and len(content) > 0:
            tool_result = content[0].get("text", "")

        if tool_result is None:
            return {
                "status": "ERROR",
                "message": "Tool execution returned empty result contents."
            }

        # Check if the tool failed internally due to connection issues
        if "Failed to fetch alerts" in tool_result or "ConnectionRefused" in tool_result or "ConnectionError" in tool_result:
            return {
                "status": "API_UNREACHABLE",
                "message": tool_result
            }

        return {
            "status": "SUCCESS",
            "raw_output": tool_result
        }

    except Exception as e:
        if proc:
            try:
                proc.kill()
            except:
                pass
        return {
            "status": "ERROR",
            "message": f"Failed to execute SeceonMCP process: {str(e)}"
        }
