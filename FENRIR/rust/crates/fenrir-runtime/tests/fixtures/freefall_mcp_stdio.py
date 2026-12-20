import json
import sys


MODE = sys.argv[1]


def tool(name, properties=None, required=None):
    return {
        "name": name,
        "inputSchema": {
            "type": "object",
            "properties": properties or {},
            "required": required or [],
        },
    }


TOOLS = [
    tool("freefall_observe"),
    tool(
        "freefall_run_task",
        {
            "text": {"type": "string"},
            "mode": {
                "anyOf": [
                    {
                        "type": "string",
                        "enum": ["dry-run", "background", "drive", "guide"],
                    },
                    {"type": "null"},
                ]
            },
            "provider": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "decider": {"anyOf": [{"type": "string"}, {"type": "null"}]},
        },
        ["text"],
    ),
    tool("freefall_task_status", {"id": {"type": "integer"}}, ["id"]),
    tool("freefall_tasks"),
    tool(
        "freefall_act",
        {"lines": {"type": "array", "items": {"type": "string"}}},
        ["lines"],
    ),
    tool("freefall_point", {"instruction": {"type": "string"}}, ["instruction"]),
    tool(
        "freefall_decide",
        {
            "questions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "kind": {
                            "type": "string",
                            "enum": ["predicate", "choice", "score"],
                        },
                        "instructions": {"type": "string"},
                        "options": {"anyOf": [{"type": "array"}, {"type": "null"}]},
                        "levels": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
                    },
                    "required": ["name", "kind", "instructions"],
                },
            }
        },
        ["questions"],
    ),
    tool("freefall_stop"),
    tool(
        "freefall_set_mode",
        {
            "mode": {
                "type": "string",
                "enum": ["dry-run", "background", "drive", "guide"],
            }
        },
        ["mode"],
    ),
]


def respond(message):
    if "id" not in message:
        return
    if MODE == "malformed":
        sys.stdout.write("not-json\n")
        sys.stdout.flush()
        return
    method = message.get("method")
    if method == "initialize":
        result = {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "freefall", "version": "0.3.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        if MODE == "crash":
            raise SystemExit(7)
        if MODE == "hang":
            return
        result = {
            "isError": False,
            "content": [{"type": "text", "text": "fixture result"}],
        }
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}) + "\n")
    sys.stdout.flush()


for raw in sys.stdin:
    try:
        respond(json.loads(raw))
    except Exception:
        break
