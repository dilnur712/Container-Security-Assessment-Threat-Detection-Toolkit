import json

with open("evidence/runtime-events.jsonl") as file:
    for line in file:
        if not line.strip():
            continue

        event = json.loads(line)

        action = event.get("Action", "")
        attrs = event.get("Actor", {}).get("Attributes", {})
        name = attrs.get("name", "unknown")

        if action.startswith("exec_start:"):
            command = action.split(":", 1)[1].strip()

            print("\nContainer:", name)
            print("Command:", command)

            if command.split() and command.split()[0] in ("sh", "bash"):
                print("[ALERT] Shell execution detected")
            else:
                print("[INFO] Command execution detected")
