import shutil
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from nexcve_api.ingestion.types import PermanentAdapterError, TransientAdapterError

OFFICIAL_REPOSITORY = "https://github.com/CVEProject/cvelistV5.git"


@dataclass(frozen=True)
class AcquisitionResult:
    checkout: Path
    revision: str
    acquired_at: datetime
    outcome: str = "SUCCESS"


class CveListAcquirer:
    """Acquire CVE List V5 only when explicitly called."""

    def __init__(
        self,
        checkout: Path,
        remote_enabled: bool = False,
        repository_url: str = OFFICIAL_REPOSITORY,
    ):
        self.checkout = checkout
        self.remote_enabled = remote_enabled
        self.repository_url = repository_url

    def discover_local(self) -> AcquisitionResult:
        if not self.checkout.is_dir() or not (self.checkout / "cves").is_dir():
            raise PermanentAdapterError("CVE List checkout must contain a cves directory")
        return AcquisitionResult(self.checkout, self._git_revision(), datetime.now(UTC), "LOCAL")

    def synchronize(self) -> AcquisitionResult:
        if not self.remote_enabled:
            return self.discover_local()
        if shutil.which("git") is None:
            raise PermanentAdapterError("git executable is required for remote synchronization")
        if self.checkout.exists() and not (self.checkout / ".git").is_dir():
            raise PermanentAdapterError("refusing to synchronize a non-git checkout")
        try:
            if (self.checkout / ".git").is_dir():
                self._git("fetch", "--no-tags", "origin", "main")
                self._git("pull", "--ff-only", "origin", "main")
            else:
                self.checkout.parent.mkdir(parents=True, exist_ok=True)
                self._git(
                    "clone",
                    "--depth",
                    "1",
                    self.repository_url,
                    str(self.checkout),
                    cwd=self.checkout.parent,
                )
        except subprocess.TimeoutExpired as exc:
            raise TransientAdapterError("CVE List synchronization timed out") from exc
        except subprocess.CalledProcessError as exc:
            raise TransientAdapterError(f"CVE List synchronization failed: {exc}") from exc
        return self.discover_local()

    def _git_revision(self) -> str:
        if not (self.checkout / ".git").is_dir() or shutil.which("git") is None:
            return "local"
        try:
            return self._git("rev-parse", "HEAD").strip()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise PermanentAdapterError("unable to determine CVE List source revision") from exc

    def _git(self, *args: str, cwd: Path | None = None) -> str:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd or self.checkout,
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        return result.stdout
