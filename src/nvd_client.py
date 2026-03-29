"""NVD API v2.0 client for fetching CVE vulnerability data.

Handles rate limiting, local caching, and clean data extraction.
API docs: https://nvd.nist.gov/developers/vulnerabilities
"""

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests

from .config import Config


class NVDClient:
    """Client for the NIST National Vulnerability Database API v2.0.

    Features:
        - Fetches single CVEs or searches by keyword
        - Extracts clean, structured data from raw API responses
        - Local JSON file cache to avoid redundant API calls
        - Automatic rate limiting (5 req / 30s without key, 50 req / 30s with key)
        - CISA KEV catalog cross-reference for known-exploited status
    """

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self, config: Config) -> None:
        """Initialize NVD client.

        Args:
            config: Application configuration with optional NVD API key.
        """
        self.api_key = config.nvd_api_key if config.nvd_api_key and config.nvd_api_key != "optional-for-higher-rate-limits" else ""
        self.cache_dir = config.cache_dir / "nvd"
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # Rate limiting: 5 requests per 30s without key, 50 with key
        self._request_interval = 6.0 if not self.api_key else 0.6
        self._last_request_time: float = 0

        # CISA KEV cache
        self._kev_cves: set[str] | None = None

    # ------------------------------------------------------------------ #
    #  Public API                                                         #
    # ------------------------------------------------------------------ #

    def get_cve(self, cve_id: str) -> dict[str, Any]:
        """Fetch a single CVE by ID.

        Args:
            cve_id: CVE identifier (e.g., 'CVE-2024-3094').

        Returns:
            Structured dict with extracted vulnerability data.

        Raises:
            ValueError: If the CVE is not found.
            requests.RequestException: On network errors.
        """
        cve_id = cve_id.upper().strip()

        # Check cache first
        cached = self._load_cache(cve_id)
        if cached is not None:
            return cached

        self._rate_limit()
        params = {"cveId": cve_id}
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        response = requests.get(self.BASE_URL, params=params, headers=headers, timeout=30)
        response.raise_for_status()

        data = response.json()
        if data.get("totalResults", 0) == 0:
            raise ValueError(f"CVE {cve_id} not found in NVD")

        raw_cve = data["vulnerabilities"][0]["cve"]
        result = self._extract_cve_data(raw_cve)

        # Check CISA KEV
        result["known_exploited"] = self._is_known_exploited(cve_id)

        # Cache the result
        self._save_cache(cve_id, result)
        return result

    def search_cves(self, keyword: str, limit: int = 10) -> list[dict[str, Any]]:
        """Search CVEs by keyword.

        Args:
            keyword: Search term.
            limit: Maximum number of results.

        Returns:
            List of structured CVE dicts.
        """
        self._rate_limit()
        params = {"keywordSearch": keyword, "resultsPerPage": limit}
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        response = requests.get(self.BASE_URL, params=params, headers=headers, timeout=30)
        response.raise_for_status()

        data = response.json()
        results = []
        for vuln in data.get("vulnerabilities", []):
            extracted = self._extract_cve_data(vuln["cve"])
            extracted["known_exploited"] = self._is_known_exploited(extracted["cve_id"])
            results.append(extracted)

        return results

    def get_recent_critical(self, days: int = 7, limit: int = 20) -> list[dict[str, Any]]:
        """Fetch recent critical CVEs from the last N days.

        Args:
            days: Number of days to look back.
            limit: Maximum number of results.

        Returns:
            List of structured CVE dicts with CRITICAL severity.
        """
        self._rate_limit()

        end_date = datetime.now(timezone.utc)
        start_date = end_date - timedelta(days=days)

        params = {
            "pubStartDate": start_date.strftime("%Y-%m-%dT00:00:00.000"),
            "pubEndDate": end_date.strftime("%Y-%m-%dT23:59:59.999"),
            "cvssV3Severity": "CRITICAL",
            "resultsPerPage": limit,
        }
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        response = requests.get(self.BASE_URL, params=params, headers=headers, timeout=30)
        response.raise_for_status()

        data = response.json()
        results = []
        for vuln in data.get("vulnerabilities", []):
            extracted = self._extract_cve_data(vuln["cve"])
            extracted["known_exploited"] = self._is_known_exploited(extracted["cve_id"])
            results.append(extracted)

        return results

    # ------------------------------------------------------------------ #
    #  Data Extraction                                                    #
    # ------------------------------------------------------------------ #

    def _extract_cve_data(self, raw: dict) -> dict[str, Any]:
        """Extract clean, structured data from a raw NVD API CVE object.

        Args:
            raw: Raw CVE object from NVD API response.

        Returns:
            Structured dict with all relevant fields.
        """
        # Description (prefer English)
        description = ""
        for desc in raw.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        if not description and raw.get("descriptions"):
            description = raw["descriptions"][0].get("value", "")

        # CVSS v3.1 data
        cvss_score = None
        cvss_vector = ""
        cvss_severity = "UNKNOWN"
        metrics = raw.get("metrics", {})

        # Try CVSS v3.1, then v3.0
        for version_key in ("cvssMetricV31", "cvssMetricV30"):
            if version_key in metrics and metrics[version_key]:
                metric = metrics[version_key][0]
                cvss_data = metric.get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                cvss_vector = cvss_data.get("vectorString", "")
                cvss_severity = cvss_data.get("baseSeverity", "UNKNOWN")
                break

        # CWE IDs
        cwes = []
        for weakness in raw.get("weaknesses", []):
            for desc in weakness.get("description", []):
                cwe_val = desc.get("value", "")
                if cwe_val.startswith("CWE-"):
                    cwes.append(cwe_val)

        # Affected products (CPE matches)
        affected_products = []
        for config in raw.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria", "")
                    if criteria:
                        # Parse CPE string to human-readable
                        parts = criteria.split(":")
                        if len(parts) >= 5:
                            vendor = parts[3]
                            product = parts[4]
                            version = parts[5] if len(parts) > 5 else "*"
                            affected_products.append(f"{vendor}:{product}:{version}")

        # References
        references = []
        for ref in raw.get("references", []):
            references.append({
                "url": ref.get("url", ""),
                "source": ref.get("source", ""),
                "tags": ref.get("tags", []),
            })

        return {
            "cve_id": raw.get("id", ""),
            "description": description,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "cvss_severity": cvss_severity,
            "cwes": cwes,
            "affected_products": affected_products,
            "published_date": raw.get("published", ""),
            "last_modified_date": raw.get("lastModified", ""),
            "references": references,
            "known_exploited": False,  # Will be updated after extraction
        }

    # ------------------------------------------------------------------ #
    #  CISA KEV Catalog                                                   #
    # ------------------------------------------------------------------ #

    def _is_known_exploited(self, cve_id: str) -> bool:
        """Check if a CVE is on the CISA Known Exploited Vulnerabilities list.

        Args:
            cve_id: CVE identifier.

        Returns:
            True if the CVE is on the KEV list.
        """
        if self._kev_cves is None:
            self._load_kev_catalog()
        return cve_id in (self._kev_cves or set())

    def _load_kev_catalog(self) -> None:
        """Load the CISA KEV catalog, with local caching."""
        kev_cache = self.cache_dir / "kev_catalog.json"

        # Use cached version if less than 24 hours old
        if kev_cache.exists():
            age = time.time() - kev_cache.stat().st_mtime
            if age < 86400:  # 24 hours
                try:
                    with open(kev_cache, "r") as f:
                        data = json.load(f)
                    self._kev_cves = {v["cveID"] for v in data.get("vulnerabilities", [])}
                    return
                except (json.JSONDecodeError, KeyError):
                    pass

        # Fetch fresh catalog
        try:
            response = requests.get(self.KEV_URL, timeout=30)
            response.raise_for_status()
            data = response.json()

            # Cache locally
            with open(kev_cache, "w") as f:
                json.dump(data, f)

            self._kev_cves = {v["cveID"] for v in data.get("vulnerabilities", [])}
        except Exception:
            # If we can't fetch KEV, just use empty set
            self._kev_cves = set()

    # ------------------------------------------------------------------ #
    #  Caching & Rate Limiting                                            #
    # ------------------------------------------------------------------ #

    def _rate_limit(self) -> None:
        """Enforce rate limiting between API requests."""
        elapsed = time.time() - self._last_request_time
        if elapsed < self._request_interval:
            time.sleep(self._request_interval - elapsed)
        self._last_request_time = time.time()

    def _load_cache(self, cve_id: str) -> dict | None:
        """Load cached CVE data if available.

        Args:
            cve_id: CVE identifier.

        Returns:
            Cached dict or None if not cached.
        """
        cache_file = self.cache_dir / f"{cve_id}.json"
        if cache_file.exists():
            try:
                with open(cache_file, "r") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return None
        return None

    def _save_cache(self, cve_id: str, data: dict) -> None:
        """Save CVE data to local cache.

        Args:
            cve_id: CVE identifier.
            data: Structured CVE data dict.
        """
        cache_file = self.cache_dir / f"{cve_id}.json"
        try:
            with open(cache_file, "w") as f:
                json.dump(data, f, indent=2, default=str)
        except IOError:
            pass  # Caching is best-effort
