Shift-Left Container Security & VS Code Remediation Pipeline

An automated local DevSecOps security gate built with Python, Trivy CLI, Docker, and VS Code Tasks. Designed to catch critical container vulnerabilities and Dockerfile misconfigurations directly inside the developer IDE before code is committed or pushed to CI/CD.

Architecture & Workflow

1. IDE Build & Scan Trigger (.vscode/tasks.json): Pressing Ctrl + Shift + B builds the local container image and automatically executes the Python security gate.
2. Inline Static Analysis (SARIF): Runs trivy config against the Dockerfile to surface HIGH and CRITICAL misconfigurations (e.g., missing non-root USER, unpinned base tags) directly inside the VS Code Problems panel.
3. Container CVE Telemetry (JSON): Runs trivy image --ignore-unfixed to filter out unpatchable noise and isolate actionable vulnerabilities.
4. Human-in-the-Loop Remediation (Dockerfile.suggested): Parses Trivy JSON telemetry in Python to generate a hardened patch draft (upgrading vulnerable base tags and enforcing least-privilege runtime users) without destructively overwriting developer source files.
5. Policy Enforcement & Alerting: Exits with status code 1 on policy violations to block unverified builds and supports optional HTTP Webhook alerts.

Project Structure

Show Code
Download diagram SVG

Quick Start

1. Ensure Docker Desktop, Python 3.10+, and Trivy CLI are installed.
2. Open the repository in VS Code and trust the workspace folder.
3. Press Ctrl + Shift + B to run the build and security gate.
4. Inspect generated artifacts in reports/:
	• reports/trivy-results.sarif (open with VS Code SARIF Viewer for inline diagnostics)
	• reports/trivy-image.json (structured CVE telemetry)
	• reports/Dockerfile.suggested (hardened remediation draft)