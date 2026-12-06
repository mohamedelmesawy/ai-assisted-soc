"""Create local credentials and provision the Manager's MCP reader."""

# 1. Imports
import argparse
from ipaddress import ip_address
import json
from pathlib import Path
import secrets
from stat import S_IMODE, S_IWUSR
import subprocess
from time import sleep
from datetime import UTC, datetime


# 2. Local files and settings
ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / ".lab"
REPLAY_INDEXES = ["soc-replay-alerts-v1", "soc-replay-events-v1"]


def settings():
    path = ROOT / ".env"
    if not path.exists():
        raise ValueError("Run python infrastructure/bootstrap.py init first.")
    return dict(
        line.split("=", 1)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if "=" in line and not line.lstrip().startswith("#")
    )


# 3. Generate secrets and local files
def initialize():
    import bcrypt

    path = ROOT / ".env"
    if not path.exists():
        keys = (
            "INDEXER_ADMIN_PASSWORD", "INDEXER_DASHBOARD_PASSWORD", "INDEXER_READER_PASSWORD",
            "WAZUH_DASHBOARD_API_PASSWORD", "WAZUH_ADMIN_PASSWORD", "WAZUH_READER_PASSWORD",
            "SOC_INDEXER_READER_PASSWORD", "SOC_INDEXER_WRITER_PASSWORD",
        )
        credentials = {key: f"Aa9-{secrets.token_hex(12)}" for key in keys}
        credentials.update(
            MCP_SIGNING_SECRET=secrets.token_hex(32), MCP_API_KEY="wazuh_" + secrets.token_urlsafe(32)
        )
        with path.open("x", encoding="utf-8") as handle:
            handle.write((ROOT / ".env.example").read_text(encoding="utf-8"))
            handle.writelines(f"{key}={value}\n" for key, value in credentials.items())

    config = settings()
    (LAB / "certs").mkdir(parents=True, exist_ok=True)
    (LAB / "endpoint/integrity").mkdir(parents=True, exist_ok=True)
    (LAB / "endpoint/auth.log").touch()
    prepare_target_configs()
    users = {
        "_meta": {"type": "internalusers", "config_version": 2},
    }
    for username, key, roles in (
        ("admin", "INDEXER_ADMIN_PASSWORD", ["admin"]),
        ("kibanaserver", "INDEXER_DASHBOARD_PASSWORD", []),
        ("socreader", "INDEXER_READER_PASSWORD", ["readall"]),
    ):
        password_hash = bcrypt.hashpw(config[key].encode(), bcrypt.gensalt()).decode()
        users[username] = {"hash": password_hash, "reserved": True, "backend_roles": roles}
    for name, value in (
        ("internal_users.yml", users),
        ("wazuh.yml", {"hosts": [{"1513629884013": {
            "url": "https://wazuh.manager", "port": 55000, "username": "wazuh-wui",
            "password": config["WAZUH_DASHBOARD_API_PASSWORD"], "run_as": True,
        }}]}),
    ):
        target = LAB / name
        if not target.exists():
            target.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    print("Local configuration is ready. Keep .env and .lab private.")


def prepare_target_configs():
    target = LAB / "archives"
    target.mkdir(exist_ok=True)
    manager = ROOT / "infrastructure/wazuh/config/wazuh_cluster/wazuh_manager.conf"
    agent = ROOT / "infrastructure/wazuh/agent.conf"
    work = manager.read_text(encoding="utf-8").replace("<logall_json>no</logall_json>", "<logall_json>yes</logall_json>")
    (target / "wazuh_manager.conf").write_text(work, encoding="utf-8", newline="\n")
    ssh_log = "<ossec_config><localfile><location>/var/log/target-ssh/auth.log</location>" \
              "<log_format>syslog</log_format></localfile></ossec_config>\n"
    (LAB / "target-agent.conf").write_text(agent.read_text(encoding="utf-8") + "\n" + ssh_log,
                                           encoding="utf-8", newline="\n")


def prepare_topology():
    for name in ("minimal-soc_monitoring", "minimal-soc_exercise"):
        check = subprocess.run(["docker", "network", "inspect", name], capture_output=True, text=True, timeout=12)
        if check.returncode:
            subprocess.run(["docker", "network", "create", "--internal", name], check=True, timeout=20)
        elif not json.loads(check.stdout)[0]["Internal"]:
            raise ValueError(f"The existing network {name} must be internal.")
    for suffix in ("endpoint_identity", "nginx_logs", "ssh_state", "ssh_logs"):
        subprocess.run(["docker", "volume", "create", "minimal-soc_" + suffix], check=True, timeout=12)


# 4. Internal administration requests
def lab_request(path, method="GET", token=None, basic=None, body=None, *,
                allow_unauthorized=False, indexer=False):
    # Curl reads secrets via stdin; Docker arguments carry only the constant endpoint path.
    options = [f'request = "{method}"', 'header = "Content-Type: application/json"']
    if token:
        options.append(f'header = "Authorization: Bearer {token}"')
    if basic:
        options.append(f'user = "{basic}"')
    if body:
        options.append("data = " + json.dumps(json.dumps(body)))
    service = "Indexer" if indexer else "Manager"
    base = "https://wazuh.indexer:9200" if indexer else "https://127.0.0.1:55000"
    tls = ["--cacert", "/etc/ssl/root-ca.pem"] if indexer else ["--insecure"]
    command = [
        "docker", "compose", "-p", "minimal-soc", "exec", "-T", "wazuh.manager", "curl", *tls,
        "--silent", "--show-error", "--max-time", "10", "--config", "-",
        "--write-out", "\n%{http_code}", base + path,
    ]
    result = subprocess.run(command, cwd=ROOT, input="\n".join(options), text=True, capture_output=True)
    if result.returncode:
        raise ValueError(f"{service} request failed for {path}: {result.stderr.strip()}")
    raw, _, status = result.stdout.rstrip().rpartition("\n")
    if status == "401" and allow_unauthorized:
        return None
    if status not in {"200", "201"}:
        raise ValueError(f"{service} returned HTTP {status} for {method} {path}")
    return json.loads(raw)


# 5. Provision the live MCP reader
def provision_reader():
    config = settings()
    auth = "/security/user/authenticate"
    password = config["WAZUH_ADMIN_PASSWORD"]
    login = lab_request(auth, "POST", basic="wazuh-wui:" + config["WAZUH_DASHBOARD_API_PASSWORD"])
    token = login["data"]["token"]
    users = lab_request("/security/users", token=token)["data"]["affected_items"]
    reader = next((item for item in users if item["username"] == "socreader"), None)
    role = next(
        item for item in lab_request("/security/roles", token=token)["data"]["affected_items"]
        if item["name"] == "readonly"
    )
    if reader is None:
        reader = lab_request("/security/users", "POST", token, body={
            "username": "socreader", "password": config["WAZUH_READER_PASSWORD"],
        })["data"]["affected_items"][0]
    if set(reader["roles"]) - {role["id"]}:
        raise ValueError("socreader has an unexpected role. Correct its Manager roles before starting MCP.")
    if role["id"] not in reader["roles"]:
        lab_request(f"/security/users/{reader['id']}/roles?role_ids={role['id']}", "POST", token)
        # Wazuh invalidates tokens issued in the same second as an RBAC change.
        sleep(1.1)
    login = lab_request(auth, "POST", basic="socreader:" + config["WAZUH_READER_PASSWORD"])
    lab_request("/agents?limit=1", token=login["data"]["token"])
    if lab_request(auth, "POST", basic=f"wazuh:{password}", allow_unauthorized=True) is None:
        admin = next(item for item in users if item["username"] == "wazuh")
        lab_request(f"/security/users/{admin['id']}", "PUT", token, body={"password": password})
    print("Verified the Wazuh Manager reader can read agent inventory.")

    admin_basic = "admin:" + config["INDEXER_ADMIN_PASSWORD"]
    security = "/_plugins/_security/api/"
    lab_request(security + "roles/soc_mcp_health", "PUT", basic=admin_basic, indexer=True, body={
        "cluster_permissions": ["cluster:monitor/health"], "index_permissions": [], "tenant_permissions": [],
    })
    lab_request(security + "rolesmapping/soc_mcp_health", "PUT", basic=admin_basic, indexer=True,
                body={"users": ["socreader"]})
    lab_request("/_cluster/health", basic="socreader:" + config["INDEXER_READER_PASSWORD"], indexer=True)
    print("Verified the Wazuh Indexer reader can check cluster health.")


# 6. Provision replay identities
def provision_replay():
    config = settings()
    admin = "admin:" + config["INDEXER_ADMIN_PASSWORD"]
    api = "/_plugins/_security/api/"
    for label, cluster, actions in (
        ("reader", [], ["get", "search"]),
        ("writer", ["indices:data/write/bulk"], ["index", "create_index"]),
    ):
        role = "soc_replay_" + label
        user = config[f"SOC_INDEXER_{label.upper()}_USER"]
        password = config[f"SOC_INDEXER_{label.upper()}_PASSWORD"]
        lab_request(api + "roles/" + role, "PUT", basic=admin, indexer=True, body={
            "cluster_permissions": cluster, "index_permissions": [{
                "index_patterns": REPLAY_INDEXES, "allowed_actions": actions,
            }],
        })
        lab_request(api + "internalusers/" + user, "PUT", basic=admin, indexer=True, body={"password": password})
        lab_request(api + "rolesmapping/" + role, "PUT", basic=admin, indexer=True, body={"users": [user]})
    print("Provisioned separate read and write identities for the two replay indexes.")


# 7. Prepare trust and loopback certificates
def prepare_mcp_trust():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    folder = LAB / "certs"
    ca = x509.load_pem_x509_certificate((folder / "root-ca.pem").read_bytes())
    # The official Wazuh generator omits CA keyUsage. OpenSSL strict verification
    # in the MCP image requires it. Preserve the issuer identity and existing leafs.
    key = serialization.load_pem_private_key((folder / "root-ca.key").read_bytes(), password=None)
    builder = (
        x509.CertificateBuilder().subject_name(ca.subject).issuer_name(ca.issuer)
        .public_key(ca.public_key()).serial_number(ca.serial_number)
        .not_valid_before(ca.not_valid_before_utc).not_valid_after(ca.not_valid_after_utc)
    )
    for extension in ca.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    if not any(isinstance(ext.value, x509.KeyUsage) for ext in ca.extensions):
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False,
        ), critical=True)
    anchor = builder.sign(key, hashes.SHA256())
    loopback_name = x509.IPAddress(ip_address("127.0.0.1"))
    for name in ("wazuh.indexer.pem", "wazuh.dashboard.pem"):
        path = folder / name
        certificate = x509.load_pem_x509_certificate(path.read_bytes())
        try:
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            names, critical = list(san.value), san.critical
        except x509.ExtensionNotFound:
            names, critical = [x509.DNSName(path.stem)], False
        if loopback_name not in names:
            leaf = (x509.CertificateBuilder().subject_name(certificate.subject).issuer_name(ca.subject)
                    .public_key(certificate.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(certificate.not_valid_before_utc).not_valid_after(certificate.not_valid_after_utc))
            for extension in certificate.extensions:
                if not isinstance(extension.value, x509.SubjectAlternativeName):
                    leaf = leaf.add_extension(extension.value, critical=extension.critical)
            leaf = leaf.add_extension(x509.SubjectAlternativeName([*names, loopback_name]), critical=critical)
            certificate = leaf.sign(key, hashes.SHA256())
            mode = S_IMODE(path.stat().st_mode)
            if not mode & S_IWUSR:
                path.chmod(mode | S_IWUSR)
            try:
                path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            finally:
                if not mode & S_IWUSR:
                    path.chmod(mode)
        certificate.verify_directly_issued_by(anchor)
    (folder / "mcp-root-ca.pem").write_bytes(anchor.public_bytes(serialization.Encoding.PEM))
    print("Prepared the CA and loopback TLS certificates for the Indexer and Dashboard.")


# 8. Optional benign marker
def emit_health_event():
    # Plain log marker. The Wazuh agent collects it from the monitored endpoint volume.
    marker = secrets.token_hex(6)
    now = datetime.now(UTC).strftime("%b %d %H:%M:%S")
    with (LAB / "endpoint/auth.log").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"{now} linux-endpoint soc-capstone: SOC-LAB-AUTH-PIPELINE marker={marker}\n")
    print(marker)


# 9. Command line
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init", "topology", "trust", "access", "replay", "event"))
    args = parser.parse_args()
    try:
        if args.command == "access":
            provision_reader()
        elif args.command == "replay":
            provision_replay()
        elif args.command == "trust":
            prepare_mcp_trust()
        elif args.command == "event":
            emit_health_event()
        elif args.command == "topology":
            prepare_topology()
        else:
            initialize()
    except (OSError, ValueError, StopIteration, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Lab setup failed: {error}\n")


if __name__ == "__main__":
    main()
