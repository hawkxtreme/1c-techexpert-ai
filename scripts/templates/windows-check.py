"""Run the offline Windows handoff checks and retain the result locally."""
from datetime import datetime, timezone
from pathlib import Path
from queue import Queue, Empty
from threading import Thread
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT / "project"
PYTHON = ROOT / "runtime" / "python.exe"
PLUGIN = ROOT / "1c-techexpert-ai-plugin.zip"
EXPECTED = {"queue": 240.0, "execution": 2460.0, "total": 2700.0}
COMMAND = [str(PYTHON), "-I", "-B", "-X", "utf8"]
DATA = Path(os.environ.get('TECHEXPERT_CHECK_DIR') or (Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "1C-TechExpert-AI-PC-Check"))
ENV = os.environ.copy()
for python_setting in ("PYTHONHOME", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE"):
    ENV.pop(python_setting, None)
ENV["PATH"] = str(PYTHON.parent) + os.pathsep + ENV.get("PATH", "")
ENV["PYTHONDONTWRITEBYTECODE"] = "1"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_manifest(manifest):
    for name, expected in manifest["files"].items():
        path = (ROOT / name).resolve()
        require(path.is_relative_to(ROOT), "Invalid manifest path")
        require(path.is_file() and path.stat().st_size == expected["bytes"] and sha256(path) == expected["sha256"],
                "Missing or changed file: " + name)


def run(label, arguments, out, project=PROJECT):
    result = subprocess.run([*COMMAND, *arguments], cwd=project, env=ENV, capture_output=True, timeout=130)
    (out / (label + ".stdout")).write_bytes(result.stdout)
    (out / (label + ".stderr")).write_bytes(result.stderr)
    require(result.returncode == 0, label + " exited with " + str(result.returncode))
    return result.stdout


KNOWLEDGE_QUERY = 'номенклатура зависает при открытии карточки'
KNOWLEDGE_CARD = 'PLAYBOOK-SLOW-FORM'


def mcp_check(out, expected_digest):
    plugin_root = out / "plugin"
    with zipfile.ZipFile(PLUGIN) as package:
        package.extractall(plugin_root)
    entry = plugin_root / "techexpert.py"
    state = out / "mcp-state"
    run("plugin-doctor", [str(entry), "--state-dir", str(state), "doctor", "--check-plugin"], out, plugin_root)
    version = "2025-11-25"
    command = [*COMMAND, str(entry), "--state-dir", str(state), "mcp-stdio", "--profile", "full"]
    lines = Queue()
    with (out / "mcp.stderr").open("wb") as error, (out / "mcp.ndjson").open("wb") as trace:
        child = subprocess.Popen(command, cwd=plugin_root, env=ENV, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=error)
        def read_replies():
            for line in child.stdout:
                lines.put(line)

        reader = Thread(target=read_replies, daemon=True)
        reader.start()
        serial = 0

        def send(method, params, reply=True):
            nonlocal serial
            request = {"jsonrpc": "2.0", "method": method, "params": params}
            if reply:
                serial += 1
                request["id"] = serial
            child.stdin.write(json.dumps(request, ensure_ascii=False).encode("utf-8") + b"\n")
            child.stdin.flush()
            if not reply:
                return None
            try:
                raw = lines.get(timeout=135)
            except Empty as error:
                raise RuntimeError("MCP timed out at " + method) from error
            trace.write(raw)
            trace.flush()
            response = json.loads(raw)
            require(response.get("id") == serial and "result" in response, "Invalid MCP response for " + method)
            return response["result"]

        def operation(name, key, arguments):
            frame = send("tools/call", {"name": name, "arguments": {
                "operation_key": key, "executor_id": "pc-check", "arguments": arguments,
            }})
            data = frame.get("structuredContent", {})
            if frame.get("isError") or data.get("status") != "succeeded":
                raise RuntimeError(f"{name} failed: {data.get('message', data.get('status'))}")
            return data["data"]

        try:
            init = send("initialize", {"protocolVersion": version, "capabilities": {},
                                       "clientInfo": {"name": "techexpert-pc-check", "version": "1.0"}})
            require(init["protocolVersion"] == version, "Unsupported negotiated MCP protocol")
            send("notifications/initialized", {}, reply=False)
            catalogue = {tool["name"]: tool for tool in send("tools/list", {})["tools"]}
            needed = {"techexpert_case_analyze", "techexpert_code_execute", "techexpert_init",
                      "techexpert_observation_monitor", "techexpert_os_clock"}
            require(len(catalogue) == 56 and needed <= catalogue.keys(), "Incomplete MCP catalogue")
            monitor = catalogue["techexpert_observation_monitor"]["inputSchema"]["properties"]
            require("handoff" in monitor and "handoff" in monitor["action"]["enum"], "Missing observation handoff")
            require('prepare_portal' in monitor['action']['enum'], 'Missing operator launch preparation')
            book = operation('techexpert_knowledge_search','pc-check-knowledge',{'query':KNOWLEDGE_QUERY})
            require(book['knowledge_digest'] == expected_digest and book['matches'][0]['id'] == KNOWLEDGE_CARD,
                    'MCP and the supplied reader have different knowledge results')
            case = operation("techexpert_case_analyze", "pc-check-mcp-case",
                             {"manifest": str(plugin_root / "examples" / "sc01" / "case.json")})
            require(case["durations_seconds"] == EXPECTED, "Unexpected MCP case durations")
            case_id = case["case_id"]
            result = operation("techexpert_code_execute", "pc-check-code-case", {
                "program": """case = api("case.show", {"case_id": sample})
return {"durations_seconds": case["data"]["durations_seconds"]}""",
                "bindings": {"sample": case_id},
                "scope": {"cases": [case_id], "operations": ["case.show"]},
            })
            require(result["execution_status"] == "succeeded" and result["result_status"] == "succeeded"
                    and result["value"]["durations_seconds"] == EXPECTED, "Unexpected Code Mode durations")
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
            reader.join(timeout=3)
            child.stdout.close()
    require(child.returncode == 0, "MCP did not close normally")
    return {"protocol": version, "tools": len(catalogue), "case_id": case_id,
            "observation_handoff_schema_verified": True, "portal_preparation_schema_verified": True,
            "knowledge_card": KNOWLEDGE_CARD, "knowledge_digest": expected_digest,
            "durations_seconds": EXPECTED, "code_mode": "passed", "server_closed": True}


def main():
    DATA.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="check-", dir=DATA)).resolve()
    receipt = {"checked_at": datetime.now(timezone.utc).isoformat(), "python": sys.version.split()[0],
               "status": "running", "checks": {}, "synthetic_sources": True}
    try:
        manifest = json.loads((ROOT / "package-manifest.json").read_bytes())
        receipt["source_revision"] = manifest["source_revision"]
        receipt["plugin_sha256"] = manifest["plugin_sha256"]
        check_manifest(manifest)
        expected_digest = manifest["knowledge_digest"]
        require(isinstance(expected_digest, str) and len(expected_digest) == 64
                and all(char in "0123456789abcdef" for char in expected_digest), "Invalid knowledge digest")
        receipt["checks"]["package"] = {"files_verified": len(manifest["files"])}
        print("PASS Package contents", flush=True)
        run("bundle-manifest", [str(PROJECT / "scripts" / "generate_bundle_manifest.py")], out)
        run("offline-knowledge-reader", [str(PROJECT / "scripts" / "generate_knowledge_library.py")], out)
        entry = PROJECT / "techexpert.py"
        state = out / "cli-state"
        run("project-doctor", [str(entry), "--state-dir", str(state), "doctor", "--check-plugin"], out)
        demo = json.loads(run("cli-demo", [str(entry), "--state-dir", str(state), "demo"], out))
        require(demo["origin"] == "synthetic" and demo["durations_seconds"] == EXPECTED, "Unexpected CLI demo result")
        receipt["checks"]["cli"] = {"durations_seconds": demo["durations_seconds"], "case_id": demo["case_id"]}
        knowledge = json.loads(run("cli-knowledge", [str(entry), "knowledge", KNOWLEDGE_QUERY], out))
        require(knowledge["knowledge_digest"] == expected_digest and knowledge["matches"][0]["id"] == KNOWLEDGE_CARD,
                "CLI and the supplied reader have different knowledge results")
        index = json.loads((PROJECT / "knowledge" / "index.json").read_bytes())
        require(len(index["cards"]) == manifest["knowledge_cards"] > 0
                and index["revision"] == knowledge["knowledge_revision"] == manifest["knowledge_revision"], "Knowledge metadata does not match the shipped library")
        receipt["checks"]["knowledge"] = {"articles": len(index["cards"]), "revision": index["revision"], "digest": expected_digest}
        print(f"PASS CLI demo and shared knowledge library ({len(index['cards'])} cards)", flush=True)
        receipt["checks"]["mcp"] = mcp_check(out, expected_digest)
        print("PASS MCP plugin from ZIP (56 tools, demo and Code Mode)", flush=True)
        receipt["status"] = "passed"
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, zipfile.BadZipFile) as error:
        receipt["status"] = "failed"
        receipt["error"] = f"{type(error).__name__}: {error}"
        print("FAIL " + receipt["error"], file=sys.stderr, flush=True)
    finally:
        path = out / "report.json"
        path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("Report: " + str(path), flush=True)
    return 0 if receipt["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
