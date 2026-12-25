"""
CodeSentry - Repository Handler
Clones and manages repositories from GitHub, GitLab, Bitbucket, and generic Git URLs
By: 0xploitNinja
"""

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse


@dataclass
class RepoInfo:
    """Information about a cloned repository."""
    local_path: str
    repo_url: str
    branch: str
    commit_sha: Optional[str] = None
    platform: Optional[str] = None  # github, gitlab, bitbucket, generic
    owner: Optional[str] = None
    name: Optional[str] = None


class RepoHandler:
    """Handles cloning and cleanup of remote repositories."""

    PLATFORM_PATTERNS = {
        "github": r"(?:https?://)?(?:www\.)?github\.com/([^/]+)/([^/\s#?.]+)",
        "gitlab": r"(?:https?://)?(?:www\.)?gitlab\.com/([^/]+)/([^/\s#?.]+)",
        "bitbucket": r"(?:https?://)?(?:www\.)?bitbucket\.org/([^/]+)/([^/\s#?.]+)",
    }

    def __init__(self, token: Optional[str] = None):
        self.token = token or os.environ.get("CODESENTRY_TOKEN", "")
        self._temp_dir = None

    def is_remote(self, target: str) -> bool:
        """Check if the target is a remote repository URL."""
        if target.startswith(("http://", "https://", "git@", "ssh://")):
            return True
        for pattern in self.PLATFORM_PATTERNS.values():
            if re.match(pattern, target):
                return True
        return False

    def _detect_platform(self, url: str) -> tuple:
        """Detect the platform and extract owner/name from URL."""
        for platform, pattern in self.PLATFORM_PATTERNS.items():
            match = re.match(pattern, url)
            if match:
                owner = match.group(1)
                name = match.group(2).rstrip(".git")
                return platform, owner, name

        # Generic git URL
        parsed = urlparse(url)
        path_parts = parsed.path.strip("/").split("/")
        if len(path_parts) >= 2:
            return "generic", path_parts[-2], path_parts[-1].rstrip(".git")
        return "generic", None, None

    def _build_clone_url(self, url: str, platform: str) -> str:
        """Build the authenticated clone URL."""
        if not self.token:
            # Ensure URL ends with .git for HTTPS cloning
            if not url.endswith(".git"):
                url = url.rstrip("/") + ".git"
            return url

        parsed = urlparse(url)
        host = parsed.hostname or ""
        path = parsed.path.rstrip("/")
        if not path.endswith(".git"):
            path += ".git"

        if platform == "github":
            return f"https://x-access-token:{self.token}@{host}{path}"
        elif platform == "gitlab":
            return f"https://oauth2:{self.token}@{host}{path}"
        elif platform == "bitbucket":
            return f"https://x-token-auth:{self.token}@{host}{path}"
        else:
            # Generic: try token as username
            return f"https://{self.token}@{host}{path}"

    def _get_commit_sha(self, repo_path: str) -> Optional[str]:
        """Get the current commit SHA of the cloned repo."""
        try:
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode == 0:
                return result.stdout.strip()[:12]
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        return None

    def _get_branch(self, repo_path: str) -> Optional[str]:
        """Get the current branch name."""
        try:
            result = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        return None

    def clone(self, url: str, branch: Optional[str] = None,
              sub_path: Optional[str] = None) -> RepoInfo:
        """
        Clone a remote repository to a temporary directory.

        Args:
            url: Repository URL
            branch: Branch to clone (default: repo's default branch)
            sub_path: Sub-directory within the repo to scan

        Returns:
            RepoInfo with the local path and metadata
        """
        platform, owner, name = self._detect_platform(url)
        clone_url = self._build_clone_url(url, platform)

        # Create temp directory
        self._temp_dir = tempfile.mkdtemp(prefix="codesentry_")
        repo_path = os.path.join(self._temp_dir, name or "repo")

        # Build clone command
        cmd = ["git", "clone", "--depth", "1"]
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend([clone_url, repo_path])

        try:
            print(f"  Cloning {url}...")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            )
            if result.returncode != 0:
                error_msg = result.stderr.strip()
                # Scrub token from error messages
                if self.token:
                    error_msg = error_msg.replace(self.token, "<REDACTED>")
                raise RuntimeError(f"Git clone failed: {error_msg}")

        except subprocess.TimeoutExpired:
            raise RuntimeError("Git clone timed out after 120 seconds")

        # Get metadata
        commit_sha = self._get_commit_sha(repo_path)
        actual_branch = branch or self._get_branch(repo_path)

        # If sub_path specified, point to that subdirectory
        scan_path = repo_path
        if sub_path:
            scan_path = os.path.join(repo_path, sub_path)
            if not os.path.isdir(scan_path):
                raise RuntimeError(f"Sub-path not found in repository: {sub_path}")

        return RepoInfo(
            local_path=scan_path,
            repo_url=url,
            branch=actual_branch,
            commit_sha=commit_sha,
            platform=platform,
            owner=owner,
            name=name,
        )

    def cleanup(self):
        """Remove the temporary clone directory."""
        if self._temp_dir and os.path.exists(self._temp_dir):
            try:
                shutil.rmtree(self._temp_dir)
            except OSError:
                pass
            self._temp_dir = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.cleanup()
        return False
