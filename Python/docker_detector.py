import subprocess
import json
from datetime import datetime


def docker(*args):
    return subprocess.check_output(
        ["docker", *args], text=True
    )


print("Docker Security Detection")
print("Scan time:", datetime.now().isoformat())

containers = docker("ps", "-q").split()

if not containers:
    print("No running containers found.")

for cid in containers:
    data = json.loads(docker("inspect", cid))[0]

    name = data["Name"]
    config = data["Config"]
    host = data["HostConfig"]

    alerts = []

    # Rule 1: Privileged container
    if host["Privileged"]:
        alerts.append("HIGH: Privileged container")

    # Rule 2: Root user
    user = config.get("User", "")

    if user.split(":")[0] in ("", "0", "root"):
        alerts.append("MEDIUM: Root or unspecified user")

    # Rule 3: Writable filesystem
    if not host["ReadonlyRootfs"]:
        alerts.append("MEDIUM: Writable root filesystem")

    # Rule 4: Privilege protection
    security = host.get("SecurityOpt") or []

    if not any(s in security for s in (
        "no-new-privileges",
        "no-new-privileges=true",
        "no-new-privileges:true"
    )):
        alerts.append("MEDIUM: No explicit privilege protection")

    # Rule 5: Linux capabilities
    caps = host.get("CapDrop") or []

    if "ALL" not in caps:
        alerts.append("LOW: Capabilities not fully dropped")

    # Display results
    print("\nContainer:", name)

    if alerts:
        for alert in alerts:
            print("[ALERT]", alert)
    else:
        print("[PASS] No configured risks detected")

    # Generate JSON output
    print(json.dumps({
        "container": name,
        "alert_count": len(alerts),
        "alerts": alerts
    }, indent=4))
