import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

REPORTS_DIR = Path("reports")
SARIF_OUTPUT = REPORTS_DIR / "trivy-results.sarif"
JSON_OUTPUT = REPORTS_DIR / "trivy-image.json"
PATCH_OUTPUT = REPORTS_DIR / "Dockerfile.suggested"

IMAGE_NAME = os.getenv("TARGET_IMAGE", "trivy-demo-app:dev")
WEBHOOK_URL = os.getenv("SECURITY_WEBHOOK_URL", "")


def run_command(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def scan_dockerfile_sarif(dockerfile_path: str = "Dockerfile") -> int:
    """Generates SARIF telemetry for inline VS Code Problems panel diagnostics."""
    print(f"[*] Scanning {dockerfile_path} for misconfigurations (SARIF)...")
    cmd = [
        "trivy", "config",
        "--severity", "HIGH,CRITICAL",
        "--format", "sarif",
        "--output", str(SARIF_OUTPUT),
        dockerfile_path,
    ]
    res = run_command(cmd)
    if res.returncode not in (0, 1):
        print(f"[!] Trivy config warning: {res.stderr}", file=sys.stderr)
    return res.returncode


def scan_image_json(image: str) -> dict:
    """Scans built container image for fixable HIGH and CRITICAL CVEs."""
    print(f"[*] Scanning container image '{image}' for fixable CVEs (JSON)...")
    cmd = [
        "trivy", "image",
        "--severity", "HIGH,CRITICAL",
        "--ignore-unfixed",
        "--format", "json",
        "--output", str(JSON_OUTPUT),
        image,
    ]
    res = run_command(cmd)
    if not JSON_OUTPUT.exists():
        print(f"[!] Image scan failed: {res.stderr}", file=sys.stderr)
        return {}

    with open(JSON_OUTPUT, "r", encoding="utf-8") as f:
        return json.load(f)


def parse_vulnerabilities(report: dict) -> list[dict]:
    findings = []
    for result in report.get("Results", []):
        target = result.get("Target", "unknown")
        for vuln in result.get("Vulnerabilities", []):
            findings.append({
                "target": target,
                "id": vuln.get("VulnerabilityID"),
                "pkg": vuln.get("PkgName"),
                "installed": vuln.get("InstalledVersion"),
                "fixed": vuln.get("FixedVersion", "N/A"),
                "severity": vuln.get("Severity"),
            })
    return findings


def generate_remediation_draft(findings: list[dict], dockerfile_path: str = "Dockerfile") -> None:
    """Generates a non-destructive hardened Dockerfile draft for human review."""
    if not Path(dockerfile_path).exists():
        return

    lines = Path(dockerfile_path).read_text(encoding="utf-8").splitlines()
    notes = ["# === AUTOMATED REMEDIATION DRAFT (HUMAN REVIEW REQUIRED) ==="]

    for item in findings[:10]:
        notes.append(
            f"# [{item['severity']}] {item['id']} | Package: {item['pkg']} "
            f"({item['installed']} -> Upgrade to {item['fixed']})"
        )

    patched_lines = []
    for line in lines:
        if line.strip().startswith("FROM python:3.9"):
            patched_lines.append(f"# REPLACED VULNERABLE BASE: {line}")
            patched_lines.append("FROM python:3.12-slim")
        else:
            patched_lines.append(line)

    if not any(line.strip().startswith("USER ") for line in patched_lines):
        patched_lines.extend([
            "",
            "# [Hardening] Enforce non-root runtime user",
            "RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser",
            "USER appuser",
        ])

    PATCH_OUTPUT.write_text("\n".join(notes + [""] + patched_lines) + "\n", encoding="utf-8")
    print(f"[+] Hardened remediation draft saved to {PATCH_OUTPUT}")


def send_webhook_alert(image: str, findings: list[dict]) -> None:
    if not WEBHOOK_URL or not findings:
        return

    critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    payload = {
        "text": (
            f"🚨 *DevSecOps Gate Failed* for `{image}`\n"
            f"• Fixable High/Critical CVEs: *{len(findings)}* (Critical: *{critical}*)\n"
            f"• Remediation patch ready: `{PATCH_OUTPUT}`"
        )
    }
    req = urllib.request.Request(
        WEBHOOK_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(req, timeout=5)
        print("[+] Webhook alert sent.")
    except Exception as exc:
        print(f"[!] Webhook alert skipped/failed: {exc}")


def main() -> int:
    REPORTS_DIR.mkdir(exist_ok=True)
    scan_dockerfile_sarif("Dockerfile")

    report = scan_image_json(IMAGE_NAME)
    findings = parse_vulnerabilities(report)

    if findings:
        print(f"[!] Policy Gate Triggered: {len(findings)} fixable HIGH/CRITICAL CVEs found.")
        generate_remediation_draft(findings)
        send_webhook_alert(IMAGE_NAME, findings)
        return 1

    print("[✓] Policy Gate Passed: 0 fixable HIGH/CRITICAL CVEs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
