"""Check if a username exists on many platforms via public APIs and profile pages."""

import asyncio
import html
import re
import secrets
from urllib.parse import quote
from dataclasses import dataclass, field

from scanner.osint.common import CheckUnavailable, require_status
from utils.safe_http import safe_session

TIMEOUT = 8
MAX_CONCURRENT = 15
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


@dataclass
class AccountHit:
    platform: str
    category: str
    profile_url: str
    details: dict = field(default_factory=dict)


# Each entry: (name, category, url_template, profile_template, check_fn_name)
# {u} is replaced with the username.
PLATFORMS = [
    # --- Developer / Tech ---
    ("GitHub", "Developer", "https://api.github.com/users/{u}", "https://github.com/{u}", "github_api"),
    ("GitLab", "Developer", "https://gitlab.com/api/v4/users?username={u}", "https://gitlab.com/{u}", "json_array"),
    ("Bitbucket", "Developer", "https://bitbucket.org/api/2.0/users/{u}", "https://bitbucket.org/{u}", "status200"),
    ("Dev.to", "Developer", "https://dev.to/api/users/by_username?url={u}", "https://dev.to/{u}", "status200"),
    ("npm", "Developer", "https://www.npmjs.com/~{u}", "https://www.npmjs.com/~{u}", "status200"),
    ("PyPI", "Developer", "https://pypi.org/user/{u}/", "https://pypi.org/user/{u}/", "title:Profile of {u}"),
    ("Replit", "Developer", "https://replit.com/@{u}", "https://replit.com/@{u}", "status200"),
    ("CodePen", "Developer", "https://codepen.io/{u}", "https://codepen.io/{u}", "status200"),
    ("SourceForge", "Developer", "https://sourceforge.net/u/{u}/", "https://sourceforge.net/u/{u}/", "status200"),
    ("HackerNews", "Developer", "https://hacker-news.firebaseio.com/v0/user/{u}.json", "https://news.ycombinator.com/user?id={u}", "json_not_null"),
    ("Pastebin", "Developer", "https://pastebin.com/u/{u}", "https://pastebin.com/u/{u}", "status200"),
    ("StackOverflow", "Developer", "https://api.stackexchange.com/2.3/users?inname={u}&site=stackoverflow", "https://stackoverflow.com/users?tab=Reputation&filter={u}", "stackexchange_api"),
    ("HackerRank", "Developer", "https://www.hackerrank.com/rest/contests/master/hackers/{u}/profile", "https://www.hackerrank.com/profile/{u}", "status200"),
    ("LeetCode", "Developer", "https://leetcode.com/{u}/", "https://leetcode.com/{u}/", "status200"),
    ("Kaggle", "Developer", "https://www.kaggle.com/{u}", "https://www.kaggle.com/{u}", "status200"),
    ("Codewars", "Developer", "https://www.codewars.com/api/v1/users/{u}", "https://www.codewars.com/users/{u}", "status200"),
    ("Codeforces", "Developer", "https://codeforces.com/api/user.info?handles={u}", "https://codeforces.com/profile/{u}", "codeforces_api"),
    ("RubyGems", "Developer", "https://rubygems.org/api/v1/profiles/{u}.json", "https://rubygems.org/profiles/{u}", "status200"),
    ("Docker Hub", "Developer", "https://hub.docker.com/v2/users/{u}", "https://hub.docker.com/u/{u}", "status200"),
    ("Hackster.io", "Developer", "https://www.hackster.io/{u}", "https://www.hackster.io/{u}", "status200"),
    ("Gitee", "Developer", "https://gitee.com/{u}", "https://gitee.com/{u}", "status200"),
    ("Launchpad", "Developer", "https://launchpad.net/~{u}", "https://launchpad.net/~{u}", "status200"),

    # --- Social / Content ---
    ("Reddit", "Social", "https://www.reddit.com/user/{u}/about.json", "https://www.reddit.com/user/{u}", "reddit_api"),
    ("Medium", "Blog", "https://medium.com/@{u}", "https://medium.com/@{u}", "status200"),
    ("WordPress", "Blog", "https://profiles.wordpress.org/{u}/", "https://profiles.wordpress.org/{u}/", "status200"),
    ("About.me", "Personal", "https://about.me/{u}", "https://about.me/{u}", "status200"),
    ("Linktree", "Personal", "https://linktr.ee/{u}", "https://linktr.ee/{u}", "status200"),
    ("Mastodon", "Social", "https://mastodon.social/api/v1/accounts/lookup?acct={u}", "https://mastodon.social/@{u}", "mastodon_api"),
    ("Threads", "Social", "https://www.threads.net/@{u}", "https://www.threads.net/@{u}", "status200"),
    ("Telegram", "Messaging", "https://t.me/{u}", "https://t.me/{u}", "telegram_check"),
    ("Product Hunt", "Tech", "https://www.producthunt.com/@{u}", "https://www.producthunt.com/@{u}", "status200"),
    ("Quora", "Social", "https://www.quora.com/profile/{u}", "https://www.quora.com/profile/{u}", "status200"),
    ("Substack", "Blog", "https://{u}.substack.com", "https://{u}.substack.com", "status200"),
    ("Hashnode", "Blog", "https://hashnode.com/@{u}", "https://hashnode.com/@{u}", "title:(@{u})"),

    # --- Security / Crypto ---
    ("Keybase", "Security", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "https://keybase.io/{u}", "keybase_api"),
    ("BugCrowd", "Security", "https://bugcrowd.com/{u}", "https://bugcrowd.com/{u}", "status200"),
    ("HackerOne", "Security", "https://hackerone.com/{u}", "https://hackerone.com/{u}", "status200"),

    # --- Creative / Media ---
    ("Dribbble", "Creative", "https://dribbble.com/{u}", "https://dribbble.com/{u}", "status200"),
    ("Behance", "Creative", "https://www.behance.net/{u}", "https://www.behance.net/{u}", "status200"),
    ("SoundCloud", "Media", "https://soundcloud.com/{u}", "https://soundcloud.com/{u}", "status200"),
    ("Vimeo", "Media", "https://vimeo.com/{u}", "https://vimeo.com/{u}", "status200"),
    ("Flickr", "Media", "https://www.flickr.com/people/{u}/", "https://www.flickr.com/people/{u}/", "status200"),
    ("DeviantArt", "Creative", "https://www.deviantart.com/{u}", "https://www.deviantart.com/{u}", "status200"),
    ("ArtStation", "Creative", "https://www.artstation.com/{u}", "https://www.artstation.com/{u}", "status200"),
    ("Mixcloud", "Media", "https://www.mixcloud.com/{u}/", "https://www.mixcloud.com/{u}/", "status200"),
    ("Twitch", "Gaming", "https://www.twitch.tv/{u}", "https://www.twitch.tv/{u}", "title:{u} - twitch"),
    ("YouTube", "Media", "https://www.youtube.com/@{u}", "https://www.youtube.com/@{u}", "status200"),
    ("TikTok", "Social", "https://www.tiktok.com/@{u}", "https://www.tiktok.com/@{u}", "status200"),
    ("Pinterest", "Social", "https://www.pinterest.com/{u}/", "https://www.pinterest.com/{u}/", "title:({u})"),
    ("Snapchat", "Social", "https://www.snapchat.com/add/{u}", "https://www.snapchat.com/add/{u}", "status200"),

    # --- Gaming ---
    ("Steam", "Gaming", "https://steamcommunity.com/id/{u}", "https://steamcommunity.com/id/{u}", "steam_check"),
    ("Chess.com", "Gaming", "https://api.chess.com/pub/player/{u}", "https://www.chess.com/member/{u}", "status200"),
    ("Lichess", "Gaming", "https://lichess.org/api/user/{u}", "https://lichess.org/@/{u}", "status200"),
    ("Roblox", "Gaming", "https://www.roblox.com/user.aspx?username={u}", "https://www.roblox.com/user.aspx?username={u}", "status200"),
    ("Xbox Gamertag", "Gaming", "https://xboxgamertag.com/search/{u}", "https://xboxgamertag.com/search/{u}", "status200"),

    # --- Professional ---
    ("Gravatar", "Professional", "https://en.gravatar.com/{u}.json", "https://en.gravatar.com/{u}", "status200"),
    ("Trello", "Professional", "https://trello.com/1/Members/{u}", "https://trello.com/{u}", "status200"),

    # --- Finance / Shopping ---
    ("Duolingo", "Education", "https://www.duolingo.com/2017-06-30/users?username={u}", "https://www.duolingo.com/profile/{u}", "duolingo_api"),
    ("Fiverr", "Freelance", "https://www.fiverr.com/{u}", "https://www.fiverr.com/{u}", "status200"),
    ("Freelancer", "Freelance", "https://www.freelancer.com/u/{u}", "https://www.freelancer.com/u/{u}", "status200"),

    # --- Forums / Community ---
    ("Instructables", "Community", "https://www.instructables.com/member/{u}/", "https://www.instructables.com/member/{u}/", "status200"),
    ("Kongregate", "Gaming", "https://www.kongregate.com/accounts/{u}", "https://www.kongregate.com/accounts/{u}", "status200"),
    ("MyAnimeList", "Community", "https://myanimelist.net/profile/{u}", "https://myanimelist.net/profile/{u}", "status200"),
    ("Letterboxd", "Media", "https://letterboxd.com/{u}/", "https://letterboxd.com/{u}/", "status200"),
    ("Goodreads", "Community", "https://www.goodreads.com/{u}", "https://www.goodreads.com/{u}", "status200"),
    ("Wattpad", "Community", "https://www.wattpad.com/user/{u}", "https://www.wattpad.com/user/{u}", "status200"),
]


@dataclass
class AccountReport:
    hits: list[AccountHit] = field(default_factory=list)
    not_found: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)


# Bot-protection pages answer 200 for any username.
CHALLENGE_MARKERS = ("client challenge", "just a moment", "attention required", "verify you are human")


async def check_accounts(username: str) -> AccountReport:
    """Check all platforms in parallel.

    Every hit is repeated with a random username. A platform that "finds" that
    one too cannot tell users apart, so it is reported as unchecked.
    """
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    control = "zq" + secrets.token_hex(6)
    report = AccountReport()

    async def _probe(session, platform, user):
        name, category, url, profile_url, method = platform
        headers = {"User-Agent": UA, "Accept": "application/json, text/html;q=0.9"}
        async with sem, session.get(
            url.replace("{u}", quote(user, safe="")), headers=headers, timeout=TIMEOUT, allow_redirects=False,
        ) as r:
            return await _evaluate(r, name, category, profile_url.replace("{u}", user), method, user)

    async def _check(session, platform):
        name = platform[0]
        try:
            hit = await _probe(session, platform, username)
            if hit is None:
                report.not_found.append(name)
            elif await _probe(session, platform, control) is not None:
                report.unchecked.append(name)
            else:
                report.hits.append(hit)
        except Exception:
            report.unchecked.append(name)

    async with safe_session() as session:
        await asyncio.gather(*(_check(session, p) for p in PLATFORMS))

    order = {p[0]: i for i, p in enumerate(PLATFORMS)}
    report.hits.sort(key=lambda h: order[h.platform])
    report.not_found.sort(key=order.get)
    report.unchecked.sort(key=order.get)
    return report


async def _evaluate(response, name, category, profile_url, method, username="") -> AccountHit | None:
    """Return a hit, None if the account does not exist, or raise if unclear."""
    if response.status in (404, 410):
        return None
    if method == "codeforces_api" and response.status == 400:
        return None  # Codeforces answers 400 for an unknown handle
    require_status(response, 200)

    if method == "status200" or method.startswith("title:"):
        text = await response.text(errors="ignore")
        match = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
        title = html.unescape(match.group(1)).strip().lower() if match else ""
        if any(marker in title for marker in CHALLENGE_MARKERS):
            raise CheckUnavailable("bot protection page")
        if method == "status200":
            return AccountHit(name, category, profile_url)
        wanted = method[len("title:"):].replace("{u}", username).lower()
        return AccountHit(name, category, profile_url) if wanted in title else None

    elif method == "duolingo_api":
        data = await response.json()
        if data.get("users"):
            user = data["users"][0]
            details = {"name": user["name"]} if user.get("name") else {}
            return AccountHit(name, category, profile_url, details)

    elif method == "github_api":
        data = await response.json()
        details = {}
        if data.get("name"):
            details["name"] = data["name"]
        if data.get("bio"):
            details["bio"] = data["bio"][:200]
        if data.get("public_repos"):
            details["repos"] = data["public_repos"]
        if data.get("public_gists"):
            details["gists"] = data["public_gists"]
        if data.get("followers"):
            details["followers"] = data["followers"]
        if data.get("following"):
            details["following"] = data["following"]
        if data.get("location"):
            details["location"] = data["location"]
        if data.get("company"):
            details["company"] = data["company"]
        if data.get("blog"):
            details["website"] = data["blog"]
        if data.get("twitter_username"):
            details["twitter"] = data["twitter_username"]
        if data.get("created_at"):
            details["joined"] = data["created_at"][:10]
        if data.get("avatar_url"):
            details["avatar"] = data["avatar_url"]
        return AccountHit(name, category, profile_url, details)

    elif method == "json_array":
        data = await response.json()
        if isinstance(data, list) and len(data) > 0:
            return AccountHit(name, category, profile_url)

    elif method == "json_not_null":
        data = await response.json()
        if data is not None:
            details = {}
            if isinstance(data, dict):
                if data.get("karma"):
                    details["karma"] = data["karma"]
                if data.get("about"):
                    details["about"] = data["about"][:200]
                if data.get("created"):
                    from datetime import datetime, timezone
                    details["joined"] = datetime.fromtimestamp(data["created"], tz=timezone.utc).strftime("%Y-%m-%d")
            return AccountHit(name, category, profile_url, details)

    elif method == "reddit_api":
        data = await response.json()
        d = data.get("data", {})
        if d and not d.get("is_suspended"):
            details = {}
            if d.get("link_karma"):
                details["karma"] = d["link_karma"] + d.get("comment_karma", 0)
            if d.get("created_utc"):
                from datetime import datetime, timezone
                details["joined"] = datetime.fromtimestamp(d["created_utc"], tz=timezone.utc).strftime("%Y-%m-%d")
            if d.get("icon_img"):
                details["avatar"] = d["icon_img"].split("?")[0]
            return AccountHit(name, "Social", profile_url, details)

    elif method == "keybase_api":
        data = await response.json()
        if data.get("them") and len(data["them"]) > 0 and data["them"][0]:
            details = {}
            them = data["them"][0]
            if them.get("profile", {}).get("full_name"):
                details["name"] = them["profile"]["full_name"]
            if them.get("profile", {}).get("location"):
                details["location"] = them["profile"]["location"]
            proofs = them.get("proofs_summary", {}).get("all", [])
            if proofs:
                details["proofs"] = ", ".join(p.get("service_name", "") for p in proofs[:5])
            return AccountHit(name, category, profile_url, details)

    elif method == "steam_check":
        text = await response.text()
        if "The specified profile could not be found" not in text:
            return AccountHit(name, category, profile_url)

    elif method == "stackexchange_api":
        data = await response.json()
        items = data.get("items", [])
        # "inname" is a fuzzy search, so accept only an exact display name
        items = [i for i in items if i.get("display_name", "").lower() == username.lower()]
        if items:
            best = items[0]
            details = {}
            if best.get("reputation"):
                details["reputation"] = best["reputation"]
            if best.get("display_name"):
                details["name"] = best["display_name"]
            if best.get("badge_counts"):
                bc = best["badge_counts"]
                details["badges"] = f"🥇{bc.get('gold',0)} 🥈{bc.get('silver',0)} 🥉{bc.get('bronze',0)}"
            if best.get("profile_image"):
                details["avatar"] = best["profile_image"]
            return AccountHit(name, category, f"https://stackoverflow.com/users/{best['user_id']}", details)

    elif method == "codeforces_api":
        data = await response.json()
        if data.get("status") == "OK" and data.get("result"):
            user = data["result"][0]
            details = {}
            if user.get("rating"):
                details["rating"] = user["rating"]
            if user.get("rank"):
                details["rank"] = user["rank"]
            if user.get("maxRating"):
                details["max_rating"] = user["maxRating"]
            return AccountHit(name, category, profile_url, details)

    elif method == "mastodon_api":
        data = await response.json()
        if data.get("id"):
            details = {}
            if data.get("display_name"):
                details["name"] = data["display_name"]
            if data.get("followers_count"):
                details["followers"] = data["followers_count"]
            if data.get("statuses_count"):
                details["posts"] = data["statuses_count"]
            if data.get("avatar"):
                details["avatar"] = data["avatar"]
            return AccountHit(name, category, data.get("url", profile_url), details)

    elif method == "telegram_check":
        text = await response.text()
        # Telegram returns 200 for existing users with profile content
        if "tgme_page_title" in text or "tgme_page_photo" in text:
            return AccountHit(name, "Messaging", profile_url)

    return None
