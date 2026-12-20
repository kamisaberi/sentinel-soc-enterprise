### C1-Level Reformulation of Your Input
> *"Could you please furnish the precise commands required to dispatch the distribution packages and provisioning scripts to VM-2, VM-3, and VM-4, alongside the corresponding manual execution commands to be run directly on each respective virtual node for verification?"*

---

To adhere strictly to your preferred manual operational protocol and prevent interactive authentication stalls, the workflow below is structured into two distinct stages:
1. **Asset Dispatch from VM-1:** Transferring the newly generated `.deb` binaries, provisioning scripts, and adversary playbooks to the respective target nodes via secure copy (`scp`).
2. **Local Execution on Each Node:** Running the provisioning and evaluation commands interactively in the native shell of each virtual machine.

---

### Phase 1: Asset Dispatch (Execute from VM-1 Terminal)

Execute these commands from **VM-1** to distribute the updated enterprise binaries and orchestration assets across the cluster:

```bash
# Define asset base paths on VM-1
DIST="/home/kami/sentinel-soc-enterprise/packaging/dist"
PROV="/home/kami/sentinel-soc-enterprise/packaging/vmware_4vm"
KALI="/home/kami/sentinel-soc-enterprise/redteam_kali"

# 1. Dispatch updated client package and provisioning script to VM-2 (IT Client / Canary)
scp "${DIST}/sentinel-soc-client_1.0.0_amd64.deb" \
    "${PROV}/provision_vm2_client_it.sh" \
    kami@10.50.0.20:~/

# 2. Dispatch updated client package and provisioning script to VM-3 (OT/CPS Gateway)
scp "${DIST}/sentinel-soc-client_1.0.0_amd64.deb" \
    "${PROV}/provision_vm3_client_ot.sh" \
    kami@10.50.0.30:~/

# 3. Dispatch red-team campaigns and environment setup to VM-4 (Kali Adversary)
scp -r "${KALI}" "${PROV}/provision_vm4_kali_redteam.sh" \
    kami@10.50.0.40:~/
```

---

### Phase 2: Local Installation & Verification on VM-2 (IT / Canary — 10.50.0.20)

Open a terminal directly on **VM-2** and execute the following sequence to install the updated client package, restart the daemons, and empirically verify the newly implemented kernel determinism:

```bash
cd ~

# 1. Execute initial environment setup and package installation
chmod +x provision_vm2_client_it.sh
./provision_vm2_client_it.sh

# 2. Ensure systemd registers the updated unit configurations and restart services
sudo systemctl daemon-reload
sudo systemctl restart sentinel-agentd sentinel-vm2-it-target

# 3. Verify service vitality, active eBPF/XDP mode, and BPF-LSM enforcement status
sudo systemctl status sentinel-agentd --no-pager -n 10
sudo journalctl -u sentinel-agentd -n 15 --no-pager

# 4. Verify diagnostic probes locally on VM-2 (XDP, Attestation, and 1D-FNO Vibration)
sudo /opt/sentinel-soc/bin/sentinel-agent-ctl xdp-probe ens33
sudo /opt/sentinel-soc/bin/sentinel-agent-ctl attest-probe vm2-canary
```

---

### Phase 3: Local Installation & Verification on VM-3 (OT / CPS — 10.50.0.30)

Open a terminal directly on **VM-3** and execute the corresponding sequence to configure the physical plant simulator and multi-guard engine:

```bash
cd ~

# 1. Execute initial environment setup and package installation
chmod +x provision_vm3_client_ot.sh
./provision_vm3_client_ot.sh

# 2. Reload unit files and restart the plant simulator and sovereign agent
sudo systemctl daemon-reload
sudo systemctl restart sentinel-agentd sentinel-vm3-ot-plant

# 3. Inspect daemon telemetry and verify Modbus/IEC-104 guard attachment
sudo systemctl status sentinel-agentd --no-pager -n 10
sudo journalctl -u sentinel-agentd -n 15 --no-pager

# 4. Test the adaptive Online RLS Control Barrier Function and 1D-FNO Vibration Sentry
sudo /opt/sentinel-soc/bin/sentinel-agent-ctl cbf-adaptive-probe
sudo /opt/sentinel-soc/bin/sentinel-agent-ctl vibration-probe
```

---

### Phase 4: Full Multi-Stage Adversary Fire-Drill on VM-4 (Kali — 10.50.0.40)

Open a terminal directly on **VM-4** to execute the end-to-end multi-vector attack campaign against the sovereign cluster:

```bash
cd ~

# 1. Install prerequisites if provisioning for the first time
chmod +x provision_vm4_kali_redteam.sh
./provision_vm4_kali_redteam.sh 2>/dev/null || true

# 2. Ensure Python requirements are present
cd ~/redteam_kali
python3 -m pip install -r requirements.txt --break-system-packages 2>/dev/null || \
pip3 install -r requirements.txt 2>/dev/null || true

# 3. Launch the full 7-stage concurrent red-team campaign against VM-1, VM-2, and VM-3
python3 sentinel_redteam.py \
    --vm1-ip 10.50.0.10 \
    --vm2-ip 10.50.0.20 \
    --vm3-ip 10.50.0.30 \
    --https-port 8443 \
    --campaign all \
    --flood-packets 3000
```

---

### Phase 5: Live Governance & Audit Telemetry Verification (on VM-1)

Once the red-team script concludes on VM-4, run these inspection commands on **VM-1** to observe the aggregated kill-chain incidents, hardware attestation registry, and one-click regulatory PDF generation:

```bash
# 1. Inspect live incidents, Shapley XAI drivers, and Causal Provenance DAGs
curl -sk https://127.0.0.1:8443/api/v1/incidents | python3 -m json.tool

# 2. Verify hardware attestation registry (TPM 2.0 PCR sealing and IMA measurement)
curl -sk https://127.0.0.1:8443/api/v1/attestation/status | python3 -m json.tool

# 3. Verify ML-KEM-768 Federated Mesh status
curl -sk https://127.0.0.1:8443/api/v1/federation/status | python3 -m json.tool

# 4. Download and inspect the formal signed regulatory PDF audit report
curl -sk https://127.0.0.1:8443/api/v1/reports/regulatory.pdf -o /tmp/cluster_audit_dossier.pdf
ls -lh /tmp/cluster_audit_dossier.pdf
head -n 5 /tmp/cluster_audit_dossier.pdf
tail -n 5 /tmp/cluster_audit_dossier.pdf
```

Please execute the sequence across your terminals and share the scorecard output from VM-4 and the PDF verification from VM-1 once completed.