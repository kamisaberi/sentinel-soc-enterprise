# Blackbox Sentinel Sovereign SOC — 4-VM VMware Deployment Plan (Ubuntu 26.04 + Kali)

Create one **VMware Isolated LAN Segment** (or Host-Only adapter) on subnet `10.50.0.0/24` using `vmxnet3` NICs:

| VM Role | OS | Static IP | vCPU / RAM | Installed Package | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VM-1 Manager** | Ubuntu 26.04 Server | `10.50.0.10/24` | 10 vCPU / 24 GB | `sentinel-soc-manager_1.0.0_amd64.deb` | Headless gRPC `:50051`, HTTPS `:8443`, `.slab` Vault, Kill-Chain, `xinfer-forge` + NNCF INT8, TRiSM Copilot |
| **VM-2 Client #1** | Ubuntu 26.04 LTS | `10.50.0.20/24` | 4 vCPU / 8 GB | `sentinel-soc-client_1.0.0_amd64.deb` | IT/Kernel workload + eBPF/XDP + W^X `SIGKILL` + HoneyNet SSH `:2222` + **Canary Group** |
| **VM-3 Client #2** | Ubuntu 26.04 LTS | `10.50.0.30/24` | 4 vCPU / 8 GB | `sentinel-soc-client_1.0.0_amd64.deb` | OT/CPS Gateway (`ics`, `ccsds`, `net`, `motion`, `vision` guards + Nagumo CBF) + **Production Group** |
| **VM-4 Adversary** | Kali Linux | `10.50.0.40/24` | 4 vCPU / 8 GB | `redteam_kali/` | Automated 6-stage APT Kill-Chain, OT sabotage, W^X probe, Prompt Injection & Drift orchestrator |

* **Qt6 60 FPS Workstation:** Run `sentinel-studio-qt --manager 10.50.0.10:50051` from your host workstation or desktop VM.
* **Air-Gapped HTTPS Web Console:** Open `https://10.50.0.10:8443/` in any browser on the VMware network.
