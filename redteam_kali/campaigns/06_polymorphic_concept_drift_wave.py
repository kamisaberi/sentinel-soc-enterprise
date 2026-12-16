import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def run(manager_ip: str = "10.50.0.10", https_port: int = 8443, epochs: int = 25) -> dict:
    """Triggers autonomous xinfer-forge OpenVINO + NNCF 3.5.0 INT8 adaptation against concept drift."""
    url = f"https://{manager_ip}:{https_port}/api/v1/forge/start"
    r = requests.post(url, json={"profile": "accelerated_demo", "epochs": epochs}, verify=False, timeout=5).json()
    return {"campaign": "06_concept_drift_forge_trigger", **r}
