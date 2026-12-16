"""
Provider to perform reverse IP lookup via NetAPI.
See https://netapi.com/help/api/#json-api
"""

import httpx

from wpr.common import OSINTProvider, OSINTProviderData
from wpr.constants import DEFAULT_CALL_TIMEOUT, USER_AGENT


class NetAPI(OSINTProvider):
    def __init__(self, api_key: str, ip_or_domain: str):
        super().__init__(name="NetAPI", target_ip_or_domain=ip_or_domain, api_key=api_key)

    def call(self, req_timeout: int = DEFAULT_CALL_TIMEOUT) -> OSINTProviderData:
        vhosts = set()
        information_lines = {"VHOSTS": []}
        request_headers = {"User-Agent": USER_AGENT, "Authorization": f"Bearer {self.api_key}"}
        service_url = "https://netapi.com/api-json/"
        response = httpx.get(service_url, params={"method": "lookup-ip", "ip": self.target_ip_or_domain}, headers=request_headers, timeout=req_timeout)
        response.raise_for_status()
        results = response.json()
        for result in results.get("domains", []):
            vhosts.add(result["domain"])
        for vhost in sorted(vhosts):
            information_lines["VHOSTS"].append(vhost)
        return OSINTProviderData(information_lines=information_lines, description_of_data_type="Hosts shared by IP address (recent active DNS)")
