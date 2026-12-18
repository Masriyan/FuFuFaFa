"""
Container scanner: Dockerfiles, Kubernetes manifests and images (with Trivy).

Files are parsed, not searched line by line. A Dockerfile instruction may span several
lines, and a YAML comment such as "# privileged: true" is not a setting.
"""

import asyncio
import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from src.config import get_settings
from src.core.exceptions import FuFuFaFaError, ScanError
from src.core.logger import ScanLogger
from src.scanners.base import BaseScanner, Finding, Severity
from src.scanners.secrets.detector import is_placeholder
from src.utils.process import run_tool

SKIPPED_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", ".terraform"}
IMAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,510}\Z")
SECRET_NAME = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key)(?:$|_)"
)
WORKLOADS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
}
DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
}


@dataclass
class Instruction:
    """One Dockerfile instruction, with continuation lines joined."""

    name: str
    value: str
    line: int


def parse_dockerfile(text: str) -> list[Instruction]:
    """Split a Dockerfile into instructions."""
    result: list[Instruction] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        stripped = lines[i].strip()
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        parts = [stripped]
        while parts[-1].endswith("\\") and i < len(lines):
            parts[-1] = parts[-1][:-1]
            following = lines[i].strip()
            i += 1
            # Comments and blank lines inside a continuation are dropped by Docker.
            parts.append("\\" if not following or following.startswith("#") else following)
        joined = " ".join(p for p in parts if p != "\\").strip()
        # Here-documents: RUN <<EOF ... EOF
        marker = re.search(r"<<-?\s*[\"']?(\w+)[\"']?", joined)
        if marker and re.match(r"(?i)(run|copy|add)\b", joined):
            body = []
            while i < len(lines) and lines[i].strip() != marker[1]:
                body.append(lines[i].strip())
                i += 1
            i += 1
            joined += " ; " + " ; ".join(body)
        name, _, value = joined.partition(" ")
        result.append(Instruction(name.upper(), value.strip(), start + 1))
    return result


def image_is_unpinned(image: str) -> bool:
    """True without a tag or with :latest. Digests and variables are left alone."""
    if "@" in image or "$" in image:
        return False
    tag = image.rsplit("/", 1)[-1].partition(":")[2]
    return tag in ("", "latest")


class ContainerScanner(BaseScanner):
    """Scans images, Dockerfiles and Kubernetes manifests."""

    scanner_type = "container"
    default_confidence = 0.9  # a static check does not know the deployed state

    def __init__(self, trivy_severity: str = "CRITICAL,HIGH,MEDIUM,UNKNOWN"):
        """``trivy_severity``: severities that Trivy reports for images."""
        super().__init__()
        self.trivy_severity = trivy_severity
        self.timeout = get_settings().scan_timeout
        self._stats: dict[str, int] = {}
        self._log = ScanLogger("container", "")

    async def scan(self, target: str) -> dict[str, Any]:
        """Scan a Dockerfile, a manifest, a directory or an image name."""
        return await asyncio.to_thread(self._scan, target)

    def _scan(self, target: str) -> dict[str, Any]:
        started_at = datetime.now(timezone.utc)
        self.clear_findings()
        self._stats = {"images_scanned": 0, "manifests_scanned": 0, "dockerfiles_scanned": 0}
        self._log = ScanLogger("container", target)
        self._log.start()
        path = Path(target).expanduser()
        try:
            if path.is_dir():
                self._scan_directory(path.resolve())
            elif path.is_file():
                if not self._scan_file(path.resolve(), path.name):
                    raise ScanError(f"Not a Dockerfile or Kubernetes manifest: {target}")
            elif target.startswith((".", "/", "~")):
                raise ScanError(f"Target path does not exist: {target}")
            else:
                self._scan_image(target)
        except FuFuFaFaError:
            raise
        except Exception as e:
            raise ScanError(f"Container scan failed: {type(e).__name__}: {e}") from e
        if not any(self._stats.values()):
            self.add_error("container", "No Dockerfile or Kubernetes manifest was found")
        result = self.create_result(target=target, started_at=started_at, metadata=self._metadata())
        self._log.end(result.total_findings, len(result.errors))
        return result.to_dict()

    def _metadata(self) -> dict[str, Any]:
        if not self._stats["images_scanned"]:
            return dict(self._stats)
        return {**self._stats, "severities_included": self.trivy_severity.split(",")}

    def _scan_directory(self, root: Path) -> None:
        def failed(error: OSError) -> None:
            self.add_error("container", f"Directory not readable: {error.strerror}")

        for folder, dirs, names in os.walk(root, onerror=failed):
            dirs[:] = sorted(d for d in dirs if d not in SKIPPED_DIRS)
            for name in sorted(names):
                path = Path(folder) / name
                if path.is_file() and not path.is_symlink():
                    self._scan_file(path, path.relative_to(root).as_posix())

    def _scan_file(self, path: Path, shown: str) -> bool:
        """Returns False when the file is neither a Dockerfile nor a manifest."""
        name = path.name.lower()
        docker = (
            name in ("dockerfile", "containerfile")
            or name.endswith(".dockerfile")
            or (
                name.startswith("dockerfile.")
                and not name.endswith((".md", ".txt", ".dockerignore"))
            )
        )
        if not docker and path.suffix.lower() not in (".yaml", ".yml", ".json"):
            return False
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            self.add_error("container", "A file could not be read")
            return False
        if docker:
            self._stats["dockerfiles_scanned"] += 1
            self._check_dockerfile(text, shown)
            return True
        try:
            return self._check_manifest(text, shown)
        except (TypeError, AttributeError, ValueError) as e:
            # One malformed file must not stop the scan of the others.
            self.add_error("container", f"A manifest has an invalid structure: {type(e).__name__}")
            return True

    def _add(
        self,
        rule_id: str,
        severity: Severity,
        title: str,
        description: str,
        suggestion: str,
        path: str,
        line: Optional[int] = None,
        resource: Optional[str] = None,
        extra: str = "",
    ) -> None:
        self.add_finding(
            Finding(
                rule_id=rule_id,
                severity=severity,
                title=title,
                description=description,
                file_path=path,
                line_number=line,
                resource_id=resource,
                suggestion=suggestion,
                metadata={"discriminator": extra} if extra else {},
            )
        )
        self._log.finding(severity.value, title, resource or path)

    # -- Dockerfile --------------------------------------------------------------

    def _check_dockerfile(self, text: str, path: str) -> None:
        instructions = parse_dockerfile(text)
        stages: set[str] = set()
        user: Optional[Instruction] = None
        last_from: Optional[Instruction] = None
        for item in instructions:
            words = item.value.split()
            if item.name == "FROM" and words:
                image = next((w for w in words if not w.startswith("--")), "")
                last_from, user = item, None  # each stage starts with the user of its image
                if image.lower() not in stages and image != "scratch" and image_is_unpinned(image):
                    self._add(
                        "DOCKERFILE-UNPINNED-IMAGE",
                        Severity.MEDIUM,
                        "Base Image Not Pinned",
                        f"Base image {image} has no fixed version",
                        "Use a version tag, or better a digest",
                        path,
                        item.line,
                        extra=image,
                    )
                if len(words) >= 3 and words[-2].lower() == "as":
                    stages.add(words[-1].lower())
            elif item.name == "USER":
                user = item
            elif item.name == "ADD" and words:
                sources = [w for w in words if not w.startswith("--")][:-1]
                if any(s.startswith("http://") for s in sources):
                    self._add(
                        "DOCKERFILE-ADD-HTTP",
                        Severity.HIGH,
                        "File Added Over Plain HTTP",
                        "ADD downloads a file without encryption",
                        "Use https and --checksum",
                        path,
                        item.line,
                        extra=item.value,
                    )
                elif sources and not any(
                    s.startswith(("https://", "git@", "<<"))
                    or re.search(r"\.(?:tar|tgz|gz|bz2|xz|zst)\b", s)
                    for s in sources
                ):
                    self._add(
                        "DOCKERFILE-ADD-INSTEAD-OF-COPY",
                        Severity.LOW,
                        "ADD Used Instead of COPY",
                        "ADD is used for local files",
                        "Use COPY for local files",
                        path,
                        item.line,
                        extra=item.value,
                    )
            elif item.name == "RUN":
                if re.search(
                    r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:/\S+/)?(?:ba|z|da|a)?sh\b"
                    r"|\b(?:ba|z)sh\s+<\(\s*(?:curl|wget)\b"
                    r"|\b(?:ba|z|da|a)?sh\s+-c\s+[\x22\x27]?\$\(\s*(?:curl|wget)\b",
                    item.value,
                ):
                    self._add(
                        "DOCKERFILE-CURL-PIPE-SH",
                        Severity.HIGH,
                        "Downloaded Script Run Directly",
                        "A script is downloaded and passed straight to a shell",
                        "Download the script, check its hash, then run it",
                        path,
                        item.line,
                        extra=item.value,
                    )
                if re.search(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b", item.value):
                    self._add(
                        "DOCKERFILE-CHMOD-777",
                        Severity.MEDIUM,
                        "Files Writable by Everyone",
                        "chmod 777 lets any process change these files",
                        "Give write access only to the user that needs it",
                        path,
                        item.line,
                        extra=item.value,
                    )
            elif item.name == "EXPOSE" and any(w.split("/")[0] == "22" for w in words):
                self._add(
                    "DOCKERFILE-EXPOSE-SSH",
                    Severity.MEDIUM,
                    "SSH Port Exposed",
                    "The image exposes port 22",
                    "Use docker exec or kubectl exec",
                    path,
                    item.line,
                )
            elif item.name in ("ENV", "ARG"):
                self._check_env(item, path)
        if last_from is None:
            return
        name = user.value.split(":")[0].strip().lower() if user else None
        if name in (None, "root", "0"):
            self._add(
                "DOCKERFILE-ROOT-USER" if user else "DOCKERFILE-NO-USER",
                Severity.HIGH if user else Severity.MEDIUM,
                "Container Runs as Root",
                "The final stage "
                + (
                    "switches to root"
                    if user
                    else "sets no USER, so it uses the "
                    "user of the base image, which is normally root"
                ),
                "Create an unprivileged user and set it with USER",
                path,
                (user or last_from).line,
            )

    def _check_env(self, item: Instruction, path: str) -> None:
        pairs = re.findall(r"([A-Za-z_]\w*)=(\"[^\"]*\"|'[^']*'|\S*)", item.value)
        if not pairs and item.name == "ENV":  # old form: ENV NAME value
            name, _, value = item.value.partition(" ")
            pairs = [(name, value)]
        for name, value in pairs:
            value = value.strip("\"' ")
            file_reference = name.upper().endswith(("_FILE", "_PATH", "_URL", "_NAME"))
            if (
                SECRET_NAME.search(name)
                and not file_reference
                and len(value) >= 4
                and not is_placeholder(value)
            ):
                self._add(
                    "DOCKERFILE-SECRET-IN-ENV",
                    Severity.CRITICAL,
                    "Secret Stored in Image",
                    f"{item.name} {name} has a fixed value that stays readable in the image",
                    "Pass secrets at run time, or use RUN --mount=type=secret during the build",
                    path,
                    item.line,
                    extra=name,
                )

    # -- Kubernetes --------------------------------------------------------------

    def _check_manifest(self, text: str, path: str) -> bool:
        if "apiVersion" not in text or "kind" not in text:
            return False
        try:
            documents = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
        except (yaml.YAMLError, ValueError):
            self.add_error("container", "A manifest is not valid YAML (a Helm template?)")
            return False
        items = []
        for document in documents:
            nested = document.get("items") if document.get("kind") == "List" else None
            items += (
                [i for i in nested if isinstance(i, dict)]
                if isinstance(nested, list)
                else [document]
            )
        items = [i for i in items if i.get("apiVersion") and i.get("kind")]
        if not items:
            return False
        self._stats["manifests_scanned"] += 1
        for item in items:
            if item["kind"] in WORKLOADS:
                self._check_workload(item, path)
        return True

    def _check_workload(self, item: dict[str, Any], path: str) -> None:
        resource = f"{item['kind']}/{_dict(item.get('metadata')).get('name', 'unnamed')}"
        spec = _dict(item.get("spec"))
        if item["kind"] == "CronJob":
            spec = _dict(_dict(spec.get("jobTemplate")).get("spec"))
        if item["kind"] != "Pod":
            spec = _dict(_dict(spec.get("template")).get("spec"))

        def add(rule: str, severity: Severity, title: str, text: str, fix: str, extra: str) -> None:
            self._add(
                f"K8S-{rule}",
                severity,
                title,
                f"{resource}: {text}",
                fix,
                path,
                None,
                resource,
                extra,
            )

        for key, label in (("hostNetwork", "network"), ("hostPID", "process"), ("hostIPC", "IPC")):
            if spec.get(key) is True:
                add(
                    key.upper().replace("HOST", "HOST-"),
                    Severity.HIGH,
                    "Host Namespace Shared",
                    f"the pod shares the {label} namespace of the node",
                    f"Remove {key}",
                    key,
                )
        for volume in spec.get("volumes") or []:
            host = _dict(_dict(volume).get("hostPath")).get("path")
            if host:
                critical = (
                    host.rstrip("/") in ("", "/etc", "/root", "/var/run", "/proc")
                    or "docker.sock" in host
                    or "containerd.sock" in host
                )
                add(
                    "HOST-PATH",
                    Severity.CRITICAL if critical else Severity.MEDIUM,
                    "Host Directory Mounted",
                    f"mounts {host} from the node",
                    "Use a persistent volume instead",
                    host,
                )
        pod = _dict(spec.get("securityContext"))
        for name, container in _containers(spec):
            own = _dict(container.get("securityContext"))
            if own.get("privileged") is True:
                add(
                    "PRIVILEGED",
                    Severity.CRITICAL,
                    "Privileged Container",
                    f"container {name} has full access to the node",
                    "Remove privileged: true",
                    name,
                )
            elif own.get("allowPrivilegeEscalation") is not False:
                explicit = own.get("allowPrivilegeEscalation") is True
                add(
                    "PRIVILEGE-ESCALATION",
                    Severity.HIGH if explicit else Severity.MEDIUM,
                    "Privilege Escalation Allowed",
                    f"container {name} may gain more privileges than its parent process",
                    "Set allowPrivilegeEscalation: false",
                    name,
                )
            uid = own.get("runAsUser", pod.get("runAsUser"))
            if uid == 0:
                add(
                    "RUN-AS-ROOT",
                    Severity.HIGH,
                    "Container Runs as Root",
                    f"container {name} runs with user ID 0",
                    "Set a runAsUser above 10000",
                    name,
                )
            elif uid is None and own.get("runAsNonRoot", pod.get("runAsNonRoot")) is not True:
                add(
                    "NON-ROOT-NOT-ENFORCED",
                    Severity.MEDIUM,
                    "Non-Root User Not Enforced",
                    f"container {name} may run as root",
                    "Set runAsNonRoot: true",
                    name,
                )
            added = _dict(own.get("capabilities")).get("add") or []
            risky = sorted(
                {str(c).upper().removeprefix("CAP_") for c in added} & DANGEROUS_CAPABILITIES
            )
            if risky:
                add(
                    "CAPABILITIES",
                    Severity.HIGH,
                    "Dangerous Capabilities Added",
                    f"container {name} adds {', '.join(risky)}",
                    "Drop ALL, then add what is needed",
                    name,
                )
            limits = _dict(_dict(container.get("resources")).get("limits"))
            if "memory" not in limits:
                add(
                    "NO-MEMORY-LIMIT",
                    Severity.LOW,
                    "No Memory Limit",
                    f"container {name} can use all memory of the node",
                    "Set resources.limits.memory",
                    name,
                )
            image = str(container.get("image") or "")
            if image and image_is_unpinned(image):
                add(
                    "UNPINNED-IMAGE",
                    Severity.MEDIUM,
                    "Image Not Pinned",
                    f"container {name} uses {image} without a fixed version",
                    "Use a version tag or a digest",
                    name,
                )
            for env in container.get("env") or []:
                env = _dict(env)
                key, value = str(env.get("name", "")), env.get("value")
                if (
                    isinstance(value, str)
                    and len(value) >= 4
                    and SECRET_NAME.search(key)
                    and not is_placeholder(value)
                ):
                    add(
                        "SECRET-IN-ENV",
                        Severity.HIGH,
                        "Secret Written in Manifest",
                        f"container {name} sets {key} to a fixed value",
                        "Use a Secret with " "secretKeyRef, then rotate the value",
                        f"{name}/{key}",
                    )

    # -- images --------------------------------------------------------------------

    def _scan_image(self, image: str) -> None:
        if not IMAGE_NAME.match(image):
            raise ScanError("Invalid image name, or the path does not exist")
        trivy = shutil.which("trivy")
        if not trivy:
            raise ScanError("Trivy is needed to scan images: https://trivy.dev")
        try:
            run = run_tool(
                [
                    trivy,
                    "image",
                    "--quiet",
                    "--format",
                    "json",
                    "--scanners",
                    "vuln",
                    "--severity",
                    self.trivy_severity,
                    image,
                ],
                self.timeout,
            )
        except subprocess.TimeoutExpired:
            raise ScanError(f"Trivy did not finish within {self.timeout} seconds") from None
        try:
            if run.returncode != 0:
                raise ValueError
            report = json.loads(run.stdout)
        except ValueError:
            reason = (run.stderr.strip().splitlines() or ["no output"])[-1][:300]
            raise ScanError(f"Trivy failed (exit code {run.returncode}): {reason}") from None
        self._stats["images_scanned"] += 1
        self.process_trivy(report, image)

    def process_trivy(self, report: dict[str, Any], image: str) -> None:
        """Convert a Trivy JSON report. Trivy writes null for empty lists."""
        schema = report.get("SchemaVersion", 2)
        if schema != 2:
            raise ScanError(f"This Trivy version writes report format {schema}, 2 is supported")
        if not report.get("Results"):
            # Nothing was recognised, so there was nothing to check.
            self.add_error("container", "Trivy found no packages that it can check in the image")
        system = _dict(_dict(report.get("Metadata")).get("OS"))
        if system.get("EOSL"):
            name = f"{system.get('Family')} {system.get('Name')}"
            self.add_finding(
                Finding(
                    rule_id="IMAGE-OS-END-OF-LIFE",
                    severity=Severity.MEDIUM,
                    title="Operating System Is No Longer Supported",
                    description=f"The image uses {name}, which gets no security updates. "
                    "New vulnerabilities are not published for it, so this list is not complete",
                    resource_id=image,
                    resource_type="Container::Image",
                    suggestion="Move to a supported base image",
                    evidence=[{"source": "trivy", "resource": image, "observed": system}],
                )
            )
        for result in report.get("Results") or []:
            for vuln in result.get("Vulnerabilities") or []:
                try:
                    severity = Severity(str(vuln.get("Severity")).lower())
                except ValueError:
                    severity = Severity.INFO
                package, fixed = vuln.get("PkgName"), vuln.get("FixedVersion")
                self.add_finding(
                    Finding(
                        rule_id=vuln.get("VulnerabilityID") or "UNKNOWN",
                        severity=severity,
                        title=vuln.get("Title") or f"Vulnerability in {package}",
                        description=(vuln.get("Description") or "No description available")[:500],
                        resource_id=image,
                        resource_type="Container::Image",
                        category="vulnerability",
                        references=[vuln["PrimaryURL"]] if vuln.get("PrimaryURL") else [],
                        evidence=[
                            {
                                "source": "trivy",
                                "resource": result.get("Target"),
                                "observed": {
                                    "package": package,
                                    "installed_version": vuln.get("InstalledVersion"),
                                },
                            }
                        ],
                        identity=str(vuln.get("InstalledVersion")),
                        suggestion=(
                            f"Upgrade {package} to {fixed}"
                            if fixed
                            else f"No fixed version of {package} is available yet"
                        ),
                        metadata={
                            "package": package,
                            "installed_version": vuln.get("InstalledVersion"),
                            "fixed_version": fixed,
                            "discriminator": f"{result.get('Target')}|{package}",
                        },
                    )
                )


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _containers(spec: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for container in spec.get(key) or []:
            if isinstance(container, dict):
                yield str(container.get("name", "unnamed")), container
