import asyncio
import aiohttp
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from typing import Set

class WebCrawler:
    def __init__(self, max_urls: int = 5, timeout: int = 10):
        self.max_urls = max_urls
        self.timeout = timeout

    async def crawl(self, base_url: str) -> Set[str]:
        """
        Crawls a website starting from base_url to find internal links.
        Returns a set of unique internal URLs (including the base_url).
        Respects the max_urls limit to ensure scans remain fast.
        """
        visited = set()
        to_visit = {base_url}
        internal_urls = set()
        
        base_domain = urlparse(base_url).netloc

        async with aiohttp.ClientSession() as session:
            while to_visit and len(internal_urls) < self.max_urls:
                current_url = to_visit.pop()
                
                if current_url in visited:
                    continue
                    
                visited.add(current_url)
                internal_urls.add(current_url)
                
                # If we've reached our limit, stop crawling further
                if len(internal_urls) >= self.max_urls:
                    break

                try:
                    async with session.get(current_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=self.timeout) as response:
                        if response.status != 200:
                            continue
                            
                        # Only parse HTML pages
                        content_type = response.headers.get('Content-Type', '')
                        if 'text/html' not in content_type:
                            continue
                            
                        text = await response.text()
                        soup = BeautifulSoup(text, 'lxml')
                        
                        # Find all links on the page
                        for link in soup.find_all('a', href=True):
                            href = link['href']
                            full_url = urljoin(current_url, href)
                            parsed_url = urlparse(full_url)
                            
                            # Normalize URL (remove fragments like #section)
                            clean_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
                            if parsed_url.query:
                                clean_url += f"?{parsed_url.query}"
                            
                            # Only add internal links that we haven't visited yet
                            if parsed_url.netloc == base_domain and clean_url not in visited:
                                # Avoid static assets
                                if not clean_url.lower().endswith(('.pdf', '.jpg', '.png', '.css', '.js', '.svg')):
                                    to_visit.add(clean_url)
                                    
                except Exception:
                    # Silently ignore connection errors during crawling to prevent scan failure
                    continue

        return internal_urls
