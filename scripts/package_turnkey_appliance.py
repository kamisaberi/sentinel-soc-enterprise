#!/usr/bin/env python3
"""
Blackbox Sentinel Sovereign Cyber-Physical SOC
Commercial Turnkey Offline Appliance Package Generator
Author: Kamran Saberifard — Mehr Astan University
License: Commercial Appliance Release Specification
"""

import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

# Paths configuration
PROJECT_ROOT = Path("/home/kami/sentinel-soc-enterprise").resolve()
PACKAGING_DIR = PROJECT_ROOT / "packaging"
DIST_DIR = PACKAGING_DIR / "dist"
APPLIANCE_DIR = PACKAGING_DIR / "appliance"
WHEELHOUSE_DIR = APPLIANCE_DIR / "wheelhouse"
DOCS_TEMP_DIR = Path("/home/kami/sentinel-docs/temp/sentinel_soc_appliance").resolve()

VERSION = "1.0.0"
BUNDLE_BASENAME = f"sentinel-soc-appliance-v{VERSION}-offline"
STAGE_DIR = Path(f"/tmp/{BUNDLE_BASENAME}")


def compute_sha256(filepath: Path) -> str:
    """Computes streaming SHA-256 digest of a given file."""
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def check_storage_budget(min_free_gb: float = 2.0) -> None:
    """Ensures host filesystem possesses sufficient head-room before archiving."""
    stat = os.statvfs(str(PROJECT_ROOT))
    free_gb = (stat.f_bavail * stat.f_frsize) / (1024**3)
    print(f"[*] Pre-flight storage audit: {free_gb:.2f} GB free on target partition.")
    if free_gb < min_free_gb:
        print(f"[FATAL] Insufficient disk capacity ({free_gb:.2f} GB < {min_free_gb:.2f} GB). Aborting.", file=sys.stderr)
        sys.exit(1)


def validate_prerequisites() -> list[Path]:
    """Validates that all essential compilation deliverables exist on disk."""
    required_debs = [
        DIST_DIR / f"sentinel-soc-manager_{VERSION}_amd64.deb",
        DIST_DIR / f"sentinel-soc-client_{VERSION}_amd64.deb",
        DIST_DIR / f"sentinel-studio-qt_{VERSION}_amd64.deb",
    ]
    for deb in required_debs:
        if not deb.exists():
            print(f"[FATAL] Required debian package absent: {deb}", file=sys.stderr)
            print("[!] Execute /home/kami/sentinel-soc-enterprise/scripts/build_all_and_packages.sh first.", file=sys.stderr)
            sys.exit(1)

    bootstrap_script = APPLIANCE_DIR / "sentinel-enterprise-bootstrap.sh"
    if not bootstrap_script.exists():
        print(f"[FATAL] Bootstrap installer absent: {bootstrap_script}", file=sys.stderr)
        sys.exit(1)

    return required_debs


def main() -> int:
    start_time = time.time()
    print("==================================================================")
    print("  BLACKBOX SENTINEL SOVEREIGN SOC — TURNKEY APPLIANCE GENERATOR   ")
    print("==================================================================")

    # 1. Verification
    check_storage_budget(min_free_gb=1.5)
    debs = validate_prerequisites()

    # 2. Preparation of Clean Staging Sandbox
    if STAGE_DIR.exists():
        print(f"[*] Removing existing staging sandbox: {STAGE_DIR}")
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    packages_stage = STAGE_DIR / "packages"
    packages_stage.mkdir(parents=True, exist_ok=True)

    # 3. Harvesting Artifacts
    print("[+] Staging verified Debian installers...")
    for deb in debs:
        dest = packages_stage / deb.name
        shutil.copy2(deb, dest)
        print(f"    ├── {deb.name} ({deb.stat().st_size / 1024:.1f} KB)")

    if WHEELHOUSE_DIR.exists() and any(WHEELHOUSE_DIR.glob("*.whl")):
        print("[+] Staging air-gapped Python wheelhouse...")
        shutil.copytree(WHEELHOUSE_DIR, STAGE_DIR / "wheelhouse")
        whl_count = len(list((STAGE_DIR / "wheelhouse").glob("*.whl")))
        print(f"    └── {whl_count} offline wheels bundled.")
    else:
        print("[!] Warning: Offline wheelhouse is empty or missing; skipping optional wheels.")

    print("[+] Staging bootstrap installer and documentation manuals...")
    shutil.copy2(APPLIANCE_DIR / "sentinel-enterprise-bootstrap.sh", STAGE_DIR / "sentinel-enterprise-bootstrap.sh")
    (STAGE_DIR / "sentinel-enterprise-bootstrap.sh").chmod(0o755)

    doc_files = [
        PROJECT_ROOT / "docs" / "ENTERPRISE_OPERATIONS_MANUAL.md",
        PROJECT_ROOT / "PRODUCT_REPORT.md",
        PROJECT_ROOT / "README.md",
    ]
    for doc in doc_files:
        if doc.exists():
            shutil.copy2(doc, STAGE_DIR / doc.name)
            print(f"    ├── {doc.name}")

    # 4. Cryptographic Checksum Generation
    print("[+] Computing cryptographic SHA-256 verification manifest...")
    manifest_entries = []
    for filepath in sorted(STAGE_DIR.rglob("*")):
        if filepath.is_file() and filepath.name != "SHA256SUMS.txt":
            sha = compute_sha256(filepath)
            rel_path = filepath.relative_to(STAGE_DIR)
            manifest_entries.append(f"{sha}  {rel_path}")

    manifest_file = STAGE_DIR / "SHA256SUMS.txt"
    manifest_file.write_text("\n".join(manifest_entries) + "\n", encoding="utf-8")
    print(f"    └── Sealed {len(manifest_entries)} artifact checksums into SHA256SUMS.txt")

    # 5. Compression into Destination Archive
    DOCS_TEMP_DIR.mkdir(parents=True, exist_ok=True)
    archive_dest = DOCS_TEMP_DIR / f"{BUNDLE_BASENAME}.tar.gz"

    print(f"[+] Compressing appliance archive -> {archive_dest}...")
    cmd = ["tar", "-czf", str(archive_dest), "-C", str(STAGE_DIR.parent), STAGE_DIR.name]
    subprocess.check_call(cmd)

    # 6. Housekeeping and Final Validation
    shutil.rmtree(STAGE_DIR)
    archive_size_mb = archive_dest.stat().st_size / (1024 * 1024)
    archive_hash = compute_sha256(archive_dest)
    elapsed = time.time() - start_time

    print("\n==================================================================")
    print("  TURNKEY APPLIANCE BUNDLE CREATED SUCCESSFULLY                   ")
    print("==================================================================")
    print(f"  Target File : {archive_dest}")
    print(f"  Bundle Size : {archive_size_mb:.2f} MB")
    print(f"  SHA-256     : {archive_hash}")
    print(f"  Duration    : {elapsed:.2f} seconds")
    print("==================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())