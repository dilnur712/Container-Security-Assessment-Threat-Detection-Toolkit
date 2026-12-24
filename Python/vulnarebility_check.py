import subprocess
from datetime import datetime

version = subprocess.check_output(
    ["dpkg-query", "-W", "-f=${Version}", "runc"],
    text=True
).strip()

print("Runc Vulnerability Assessment")
print("Scan time:", datetime.now().isoformat())
print("Installed version:", version)

vulnerabilities = {
    "CVE-2024-21626": "1.1.7-0ubuntu1~22.04.2",
    "CVE-2025-31133": "1.3.3-0ubuntu1~22.04.3"
}

for cve, fixed_version in vulnerabilities.items():

    result = subprocess.run([
        "dpkg", "--compare-versions",
        version, "ge", fixed_version
    ])

    if result.returncode == 0:
        print("[PATCHED]", cve)
    elif result.returncode == 1:
        print("[REVIEW REQUIRED]", cve)
    else:
        print("[ERROR]", cve)
