"""Package only source, documentation and approved fixture data for sharing."""

# 1. Explicit export surface
import os
from pathlib import Path
import re
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
DIRECTORIES = {"connectors", "data", "datasets", "docs", "evaluation", "experiments", "generation",
               "infrastructure", "knowledge", "lab", "models", "skills", "soar", "tests"}
SOURCE_SUFFIXES = {".py", ".json", ".jsonl", ".md", ".yml", ".yaml", ".xml", ".txt", ".sh", ".conf"}
ROOT_FILES = {".env.example", ".gitignore", ".gitattributes", "README.md", "requirements.txt", "connections.py", "evidence.py",
              "investigation_trace.py", "report.py", "prompts.py", "docker-compose.yml", "docker-compose.targets.yml", "docker-compose.attack.yml"}
SECRET_NAME = re.compile(r"(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY)$", re.I)
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----")


# 2. Reject local secrets and export known source paths
def main():
    values = dict(os.environ)
    if (ROOT / ".env").is_file():
        values.update(line.split("=", 1) for line in (ROOT / ".env").read_text(encoding="utf-8-sig").splitlines()
                      if "=" in line and not line.lstrip().startswith("#"))
    secrets = [value.encode() for name, value in values.items() if SECRET_NAME.search(name) and len(value) >= 12]
    names = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT)
    files = []
    for name in sorted(set(names.decode().split("\0")) - {""}):
        rel = Path(name)
        path = ROOT / rel
        if len(rel.parts) == 1:
            allowed = rel.name in ROOT_FILES
        else:
            allowed = (rel.parts[0] in DIRECTORIES and not any(part.startswith(".") for part in rel.parts)
                       and (rel.suffix in SOURCE_SUFFIXES or rel.name in {"Dockerfile", "LICENSE", "sshd_config"}))
        if (not allowed or not path.is_file() or path.is_symlink() or ROOT not in path.resolve().parents
                or rel.as_posix() == "knowledge/mitre/enterprise-attack.json"):
            continue
        contents = path.read_bytes()
        if PRIVATE_KEY.search(contents) or any(value in contents for value in secrets):
            raise ValueError(f"Export refused because source contains a private key or live credential: {rel}")
        files.append((rel.as_posix(), contents))
    output = ROOT / "outputs" / "minimal_soc_lab-shareable.zip"
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".tmp")
    with ZipFile(temporary, "w", ZIP_DEFLATED) as bundle:
        for name, contents in files:
            bundle.writestr("minimal_soc_lab/" + name, contents)
    temporary.replace(output)
    print(f"{len(files)} approved files in {output}")


if __name__ == "__main__":
    main()
