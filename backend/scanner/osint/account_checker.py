"""Check if a username exists on 25+ platforms via public APIs and profile pages."""

import asyncio
from dataclasses import dataclass, field
from utils.safe_http import safe_session

TIMEOUT = 8
MAX_CONCURRENT = 12
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


@dataclass
class AccountHit:
    platform: str
    category: str
    profile_url: str
    details: dict = field(default_factory=dict)


# Each entry: (name, category, url_template, profile_template, check_fn_name)
# {u} is replaced with the username.
# check_fn_name: "status200" means 200=found; "json_array" means non-empty JSON array;
# "json_not_null" means response is not null; custom names handled below.
PLATFORMS = [
    # --- Developer ---
    ("GitHub", "Developer", "https://api.github.com/users/{u}", "https://github.com/{u}", "github_api"),
    ("GitLab", "Developer", "https://gitlab.com/api/v4/users?username={u}", "https://gitlab.com/{u}", "json_array"),
    ("Bitbucket", "Developer", "https://bitbucket.org/api/2.0/users/{u}", "https://bitbucket.org/{u}", "status200"),
    ("Dev.to", "Developer", "https://dev.to/api/users/by_username?url={u}", "https://dev.to/{u}", "status200"),
    ("npm", "Developer", "https://www.npmjs.com/~{u}", "https://www.npmjs.com/~{u}", "status200"),
    ("PyPI", "Developer", "https://pypi.org/user/{u}/", "https://pypi.org/user/{u}/", "status200"),
    ("Replit", "Developer", "https://replit.com/@{u}", "https://replit.com/@{u}", "status200"),
    ("CodePen", "Developer", "https://codepen.io/{u}", "https://codepen.io/{u}", "status200"),
    ("SourceForge", "Developer", "https://sourceforge.net/u/{u}/", "https://sourceforge.net/u/{u}/", "status200"),
    ("HackerNews", "Developer", "https://hacker-news.firebaseio.com/v0/user/{u}.json", "https://news.ycombinator.com/user?id={u}", "json_not_null"),
    # --- Social / Content ---
    ("Reddit", "Social", "https://www.reddit.com/user/{u}/about.json", "https://www.reddit.com/user/{u}", "reddit_api"),
    ("Medium", "Blog", "https://medium.com/@{u}", "https://medium.com/@{u}", "status200"),
    ("WordPress", "Blog", "https://profiles.wordpress.org/{u}/", "https://profiles.wordpress.org/{u}/", "status200"),
    ("Keybase", "Security", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "https://keybase.io/{u}", "keybase_api"),
    ("About.me", "Personal", "https://about.me/{u}", "https://about.me/{u}", "status200"),
    ("Imgur", "Media", "https://imgur.com/user/{u}", "https://imgur.com/user/{u}", "status200"),
    ("Pastebin", "Developer", "https://pastebin.com/u/{u}", "https://pastebin.com/u/{u}", "status200"),
    # --- Creative ---
    ("Dribbble", "Creative", "https://dribbble.com/{u}", "https://dribbble.com/{u}", "status200"),
    ("Behance", "Creative", "https://www.behance.net/{u}", "https://www.behance.net/{u}", "status200"),
    ("SoundCloud", "Media", "https://soundcloud.com/{u}", "https://soundcloud.com/{u}", "status200"),
    ("Vimeo", "Media", "https://vimeo.com/{u}", "https://vimeo.com/{u}", "status200"),
    ("Flickr", "Media", "https://www.flickr.com/people/{u}/", "https://www.flickr.com/people/{u}/", "status200"),
    ("Last.fm", "Media", "https://www.last.fm/user/{u}", "https://www.last.fm/user/{u}", "status200"),
    ("Slideshare", "Professional", "https://www.slideshare.net/{u}", "https://www.slideshare.net/{u}", "status200"),
    # --- Gaming ---
    ("Steam", "Gaming", "https://steamcommunity.com/id/{u}", "https://steamcommunity.com/id/{u}", "steam_check"),
]


async def check_accounts(username: str) -> list[AccountHit]:
    """Check all platforms in parallel and return accounts where the username was found."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    results: list[AccountHit | None] = []

    async def _check(session, name, category, url, profile_url, method):
        async with sem:
            try:
                headers = {"User-Agent": UA, "Accept": "application/json"}
                async with session.get(url, headers=headers, timeout=TIMEOUT, allow_redirects=False) as r:
                    return await _evaluate(r, name, category, profile_url, method)
            except Exception:
                return None

    async with safe_session() as session:
        tasks = [
            _check(session, name, cat, url.replace("{u}", username), prof.replace("{u}", username), method)
            for name, cat, url, prof, method in PLATFORMS
        ]
        results = await asyncio.gather(*tasks)

    return [r for r in results if r is not None]


async def _evaluate(response, name, category, profile_url, method) -> AccountHit | None:
    """Evaluate a single platform response to determine if the account exists."""

    if method == "status200":
        if response.status == 200:
            return AccountHit(name, category, profile_url)

    elif method == "github_api":
        if response.status == 200:
            try:
                data = await response.json()
                details = {}
                if data.get("bio"):
                    details["bio"] = data["bio"][:200]
                if data.get("public_repos"):
                    details["repos"] = data["public_repos"]
                if data.get("followers"):
                    details["followers"] = data["followers"]
                if data.get("location"):
                    details["location"] = data["location"]
                if data.get("company"):
                    details["company"] = data["company"]
                if data.get("created_at"):
                    details["joined"] = data["created_at"][:10]
                return AccountHit(name, category, profile_url, details)
            except Exception:
                return AccountHit(name, category, profile_url)

    elif method == "json_array":
        if response.status == 200:
            try:
                data = await response.json()
                if isinstance(data, list) and len(data) > 0:
                    return AccountHit(name, category, profile_url)
            except Exception:
                pass

    elif method == "json_not_null":
        if response.status == 200:
            try:
                data = await response.json()
                if data is not None:
                    details = {}
                    if isinstance(data, dict):
                        if data.get("karma"):
                            details["karma"] = data["karma"]
                        if data.get("about"):
                            details["about"] = data["about"][:200]
                    return AccountHit(name, category, profile_url, details)
            except Exception:
                pass

    elif method == "reddit_api":
        if response.status == 200:
            try:
                data = await response.json()
                d = data.get("data", {})
                if d and not d.get("is_suspended"):
                    details = {}
                    if d.get("link_karma"):
                        details["karma"] = d["link_karma"] + d.get("comment_karma", 0)
                    if d.get("created_utc"):
                        from datetime import datetime, timezone
                        details["joined"] = datetime.fromtimestamp(d["created_utc"], tz=timezone.utc).strftime("%Y-%m-%d")
                    return AccountHit(name, "Social", profile_url, details)
            except Exception:
                pass

    elif method == "keybase_api":
        if response.status == 200:
            try:
                data = await response.json()
                if data.get("them") and len(data["them"]) > 0 and data["them"][0]:
                    return AccountHit(name, category, profile_url)
            except Exception:
                pass

    elif method == "steam_check":
        if response.status == 200:
            try:
                text = await response.text()
                if "The specified profile could not be found" not in text:
                    return AccountHit(name, category, profile_url)
            except Exception:
                pass

    return None
