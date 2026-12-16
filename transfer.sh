DIST="/home/kami/sentinel-soc-enterprise/packaging/dist"
PROV="/home/kami/sentinel-soc-enterprise/packaging/vmware_4vm"
KALI="/home/kami/sentinel-soc-enterprise/redteam_kali"

# 1. Transfer to VM-1 (Manager — 10.50.0.10) [Skip if your current host IS VM-1]
scp "${DIST}/sentinel-soc-manager_1.0.0_amd64.deb" \
    "${PROV}/provision_vm1_manager.sh" \
    kami@10.50.0.10:~/

# 2. Transfer to VM-2 (Client #1 IT/Canary — 10.50.0.20)
scp "${DIST}/sentinel-soc-client_1.0.0_amd64.deb" \
    "${PROV}/provision_vm2_client_it.sh" \
    kami@10.50.0.20:~/

# 3. Transfer to VM-3 (Client #2 OT/CPS — 10.50.0.30)
scp "${DIST}/sentinel-soc-client_1.0.0_amd64.deb" \
    "${PROV}/provision_vm3_client_ot.sh" \
    kami@10.50.0.30:~/

# 4. Transfer to VM-4 (Kali Linux Red-Team — 10.50.0.40)
scp -r "${KALI}" "${PROV}/provision_vm4_kali_redteam.sh" \
    kami@10.50.0.40:~/