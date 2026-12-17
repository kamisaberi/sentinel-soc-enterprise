python3 - << 'PYEOF'
import os
import shutil
import subprocess
import hashlib
from pathlib import Path

root = Path("/home/kami/sentinel-soc-enterprise")
app_dir = root / "packaging/appliance"
dist_dir = root / "packaging/dist"
docs_temp = Path("/home/kami/sentinel-docs/temp/sentinel_soc_appliance")
bundle_name = "sentinel-soc-appliance-v1.0.0-offline"
stage = Path(f"/tmp/{bundle_name}")

if stage.exists():
    shutil.rmtree(stage)
stage.mkdir(parents=True, exist_ok=True)

# 1. Populate staging directory
print("[+] Staging packages, wheelhouse, installer, and documentation...")
(stage / "packages").mkdir()
for deb in dist_dir.glob("*.deb"):
    shutil.copy(deb, stage / "packages/")

if (app_dir / "wheelhouse").exists():
    shutil.copytree(app_dir / "wheelhouse", stage / "wheelhouse")

shutil.copy(app_dir / "sentinel-enterprise-bootstrap.sh", stage / "sentinel-enterprise-bootstrap.sh")
shutil.copy(root / "docs/ENTERPRISE_OPERATIONS_MANUAL.md", stage / "ENTERPRISE_OPERATIONS_MANUAL.md")
shutil.copy(root / "PRODUCT_REPORT.md", stage / "PRODUCT_REPORT.md")
shutil.copy(root / "README.md", stage / "README.md")

# 2. Generate SHA-256 checksum manifest
print("[+] Generating SHA-256 manifest...")
manifest_lines = []
for p in sorted(stage.rglob("*")):
    if p.is_file() and p.name != "SHA256SUMS.txt":
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        rel = p.relative_to(stage)
        manifest_lines.append(f"{h}  {rel}")
(stage / "SHA256SUMS.txt").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

# 3. Create compressed release tarball
docs_temp.mkdir(parents=True, exist_ok=True)
tarball = docs_temp / f"{bundle_name}.tar.gz"
print(f"[+] Creating sealed tarball -> {tarball}...")
subprocess.check_call(["tar", "-czf", str(tarball), "-C", "/tmp", bundle_name])
shutil.rmtree(stage)

# 4. Display result
sz_mb = tarball.stat().st_size / (1024 * 1024)
thash = hashlib.sha256(tarball.read_bytes()).hexdigest()
print(f"[PASS] Sealed Turnkey Appliance Archive: {tarball}")
print(f"       Size: {sz_mb:.2f} MB | SHA-256: {thash}")
PYEOF
