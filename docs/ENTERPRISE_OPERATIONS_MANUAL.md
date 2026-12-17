# Blackbox Sentinel Sovereign Cyber-Physical SOC: Enterprise Administrator & Analyst Operations Manual

**Document Version:** 1.0.0 (Commercial Production Release)  
**Classification:** Enterprise Operational Guide  
**Principal Systems Architect:** Kamran Saberifard — Mehr Astan University  
**Contact:** `kamran.saberifard@stu.mehrastan.ac.ir` | `kamran.saberifard@aryorithm.com`

---

## 1. System Overview & Invariants

The **Blackbox Sentinel Sovereign Cyber-Physical SOC** is an air-gapped, zero-cloud-egress defense and operations appliance. It delivers sub-microsecond in-kernel intrusion mitigation via eBPF/XDP, synchronous $W\oplus X$ memory exploit termination, five zero-allocation C++20 industrial protocol guards (`ics-guard`, `ccsds-guard`, `net-guard`, `motion-guard`, `vision-guard`), analytical Control Barrier Functions (CBFs), and real-time Intel OpenVINO machine intelligence.

### Architectural Invariants
* **$0.00 Cloud Egress:** Zero raw or compressed telemetry ever traverses external cloud networks.
* **Line-Rate Kernel Drops:** Unsanctioned network flows dropped in $43\,\text{ns}$ at the driver level.
* **Synchronous $W\oplus X$ Containment:** Arbitrary shellcode allocations terminated via in-kernel `SIGKILL` ($<34\,\mu\text{s}$, $0.0\%$ exploit survival).
* **Physical Forward Invariance:** Industrial control actions evaluated via closed-form Nagumo CBFs ($h(x) \ge 0$) in under $80\,\text{ns}$.
* **Immutable Forensics:** 100% 1-byte tamper detection across chained SHA-256 `.slab` blocks.

---

## 2. Hardware & Network Prerequisites

### Hardware Requirements
* **Manager Server (VM-1 / Physical Node):** 8+ x86_64 CPU cores, 16 GB+ RAM, 50 GB NVMe storage, Intel OpenVINO compatible CPU (AVX2/AVX-512).
* **Client Agents (VM-2, VM-3 / Industrial Gateways):** 2–4 CPU cores, 4–8 GB RAM, 20 GB storage, Linux Kernel 6.8+ or 7.0+ (Ubuntu 24.04/26.04).

### Network Topology (`10.50.0.0/24`)
* `10.50.0.10`: Sentinel Sovereign Manager (gRPC :50051, HTTPS :8443)
* `10.50.0.20`: Sentinel Client #1 (IT / Kernel / Canary Node)
* `10.50.0.30`: Sentinel Client #2 (OT / CPS Gateway Node)
* `10.50.0.40`: Red-Team Adversary Node (Testing & Validation)

---

## 3. Turnkey Installation (Air-Gapped Deployment)

### Step 1: Extract Release Archive
```bash
tar -xzf sentinel-soc-appliance-v1.0.0-offline.tar.gz
cd sentinel-soc-appliance/
```

### Step 2: Execute Bootstrap Installer
The bootstrap installer automatically detects the host IP address and installs the corresponding role:
```bash
sudo ./sentinel-enterprise-bootstrap.sh auto
```
*(Or manually specify `--role manager`, `--role client-it`, or `--role client-ot`.)*

### Step 3: Verify Status
```bash
sudo systemctl status sentinel-managerd   # On Manager
sudo systemctl status sentinel-agentd     # On Clients
```

---

## 4. Operator Console Operations

### Accessing the Web Console
Open any modern web browser on the management network:
```text
https://10.50.0.10:8443/
```

### Accessing the 60 FPS Qt 6.10.2 Command Center
Launch the native desktop application on the analyst workstation:
```bash
sentinel-studio-qt --manager 10.50.0.10:50051
```

### Pre-Configured Operator Roles (RBAC)
* **System Administrator:** `admin` / `SentinelAdmin!2026` (Full access: criteria policy hot-reload, model factory launch, OTA control)
* **SOC Lead Analyst:** `analyst` / `SentinelSOC!2026` (Incident triage, XAI inspection, Copilot querying, report export)
* **MLOps Engineer:** `mlops` / `SentinelForge!2026` (Continual learning triggers, NNCF INT8 gate management)
* **Compliance Auditor:** `auditor` / `SentinelAudit!2026` (Read-only `.slab` vault verification and regulatory export)

---

## 5. Live Red-Team Validation (From Kali Linux VM-4)

To stress-test the four-node environment using Multi-IP Adversary Rotation:
```bash
python3 ~/redteam_kali/sentinel_redteam.py \
  --vm1-ip 10.50.0.10 --vm2-ip 10.50.0.20 --vm3-ip 10.50.0.30 \
  --campaign all --flood-packets 3000 --forge-epochs 25 --wait-ota
```
