"""GitHub email intelligence — search commits and users by email."""

from dataclasses import dataclass, field
from urllib.parse import quote

from scanner.osint.common import require_status
from utils.safe_http import safe_session

TIMEOUT = 10
UA = "ParthAI-SecurityDashboard/1.0"


@dataclass
class GitHubEmailResult:
    found: bool = False
    commit_repos: list[str] = field(default_factory=list)
    commit_names: list[str] = field(default_factory=list)
    total_commits: int = 0
    organizations: list[str] = field(default_factory=list)
    avatar_url: str = ""
    profile_url: str = ""


async def search_github_email(email: str) -> GitHubEmailResult:
    """Search GitHub for commits and repos linked to an email address."""
    result = GitHubEmailResult()
    async with safe_session() as session:
        headers = {"User-Agent": UA, "Accept": "application/vnd.github.v3+json"}

        # 1. Search commits by author email
        url = f"https://api.github.com/search/commits?q=author-email:{quote(email)}&per_page=30&sort=author-date"
        async with session.get(url, headers={**headers, "Accept": "application/vnd.github.cloak-preview+json"}, timeout=TIMEOUT) as r:
            require_status(r, 200)
            data = await r.json()
            result.total_commits = data.get("total_count", 0)
            if result.total_commits > 0:
                result.found = True
            seen_repos = set()
            seen_names = set()
            for item in data.get("items", []):
                repo = item.get("repository", {}).get("full_name", "")
                if repo and repo not in seen_repos:
                    seen_repos.add(repo)
                    result.commit_repos.append(repo)
                commit = item.get("commit", {})
                author = commit.get("author", {})
                name = author.get("name", "")
                if name and name not in seen_names:
                    seen_names.add(name)
                    result.commit_names.append(name)

        # 2. Search users by email
        url2 = f"https://api.github.com/search/users?q={quote(email)}+in:email&per_page=5"
        async with session.get(url2, headers=headers, timeout=TIMEOUT) as r:
            require_status(r, 200)
            data = await r.json()
            for user in data.get("items", []):
                if not result.avatar_url and user.get("avatar_url"):
                    result.avatar_url = user["avatar_url"]
                if not result.profile_url and user.get("html_url"):
                    result.profile_url = user["html_url"]
                    result.found = True

                # Get orgs for first matched user
                login = user.get("login", "")
                if login and not result.organizations:
                    org_url = f"https://api.github.com/users/{login}/orgs"
                    async with session.get(org_url, headers=headers, timeout=TIMEOUT) as r2:
                        if r2.status == 200:
                            orgs = await r2.json()
                            result.organizations = [o.get("login", "") for o in orgs[:10]]

    return result
