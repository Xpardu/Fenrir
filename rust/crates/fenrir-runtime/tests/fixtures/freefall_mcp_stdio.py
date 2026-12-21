import json
import sys
import time


def fixture_tool(name, properties, required):
    return {
        "name": name,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
        },
    }


TOOLS = [
    fixture_tool("freefall_observe", {}, []),
    fixture_tool(
        "freefall_run_task",
        {
            "text": {"type": "string"},
            "mode": {
                "anyOf": [
                    {"type": "string", "enum": ["dry-run", "background", "drive", "guide"]},
                    {"type": "null"},
                ]
            },
            "provider": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "decider": {"anyOf": [{"type": "string"}, {"type": "null"}]},
        },
        ["text"],
    ),
    fixture_tool("freefall_task_status", {"id": {"type": "integer"}}, ["id"]),
    fixture_tool("freefall_tasks", {}, []),
    fixture_tool(
        "freefall_act",
        {"lines": {"type": "array", "items": {"type": "string"}}},
        ["lines"],
    ),
    fixture_tool("freefall_point", {"instruction": {"type": "string"}}, ["instruction"]),
    fixture_tool(
        "freefall_decide",
        {
            "questions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "kind": {"type": "string", "enum": ["predicate", "choice", "score"]},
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
    fixture_tool("freefall_stop", {}, []),
    fixture_tool(
        "freefall_set_mode",
        {"mode": {"type": "string", "enum": ["dry-run", "background", "drive", "guide"]}},
        ["mode"],
    ),
]


def write_response(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "normal"
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")

        if mode == "malformed":
            sys.stdout.write("not-valid-json\n")
            sys.stdout.flush()
            continue

        if req_id is None:
            # Notification (e.g. notifications/initialized)
            continue

        if method == "initialize":
            write_response(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "freefall", "version": "0.3.0"},
                    },
                }
            )
        elif method == "tools/list":
            write_response(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": TOOLS},
                }
            )
        elif method == "tools/call":
            if mode == "hang":
                time.sleep(60)
            elif mode == "crash":
                sys.exit(1)
            else:
                write_response(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": "fixture result"}]
                        },
                    }
                )
        else:
            write_response(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            )


if __name__ == "__main__":
    main()
