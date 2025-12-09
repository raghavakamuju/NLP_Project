"""
Data Retrieval Module for NIST NVD (National Vulnerability Database)
Handles API requests to fetch CVE (Common Vulnerabilities and Exposures) data
"""
import requests
import time
import json
import os
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Any
from ratelimit import limits, sleep_and_retry
from tqdm import tqdm

import config


class NVDAPIClient:
    """
    Client for interacting with the NIST National Vulnerability Database API
    
    The NVD provides a RESTful API for accessing CVE data including:
    - Vulnerability descriptions
    - CVSS scores and metrics
    - Affected products/configurations
    - References and solutions
    """
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Initialize the NVD API client
        
        Args:
            api_key: Optional NIST API key for increased rate limits
        """
        self.base_url = config.NIST_NVD_API_BASE_URL
        self.api_key = api_key or config.NIST_API_KEY
        self.headers = {}
        
        if self.api_key:
            self.headers["apiKey"] = self.api_key
            print("✓ Using NIST API key - Enhanced rate limits enabled")
        else:
            print("⚠ No API key provided - Using default rate limits (5 requests/30s)")
            print("  Get a free API key at: https://nvd.nist.gov/developers/request-an-api-key")
        
        # Create cache directory
        os.makedirs(config.CACHE_DIR, exist_ok=True)
    
    @sleep_and_retry
    @limits(calls=config.RATE_LIMIT_CALLS, period=config.RATE_LIMIT_PERIOD)
    def _make_request(self, params: Dict[str, Any]) -> Optional[Dict]:
        """
        Make a rate-limited request to the NVD API
        
        Args:
            params: Query parameters for the API request
            
        Returns:
            JSON response data or None if request fails
        """
        try:
            response = requests.get(
                self.base_url,
                params=params,
                headers=self.headers,
                timeout=30
            )
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            print(f"API request failed: {e}")
            return None
    
    def get_cve_by_id(self, cve_id: str) -> Optional[Dict]:
        """
        Fetch a specific CVE by its ID
        
        Args:
            cve_id: CVE identifier (e.g., "CVE-2021-44228")
            
        Returns:
            CVE data dictionary or None
        """
        params = {"cveId": cve_id}
        data = self._make_request(params)
        
        if data and "vulnerabilities" in data and len(data["vulnerabilities"]) > 0:
            return data["vulnerabilities"][0]
        return None
    
    def search_cves(
        self,
        keyword: Optional[str] = None,
        cpe_name: Optional[str] = None,
        cvss_v3_severity: Optional[str] = None,
        pub_start_date: Optional[str] = None,
        pub_end_date: Optional[str] = None,
        results_per_page: int = 100,
        start_index: int = 0
    ) -> Dict:
        """
        Search CVEs with various filters
        
        Args:
            keyword: Keyword to search in CVE descriptions
            cpe_name: CPE (Common Platform Enumeration) name to filter by product
            cvss_v3_severity: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
            pub_start_date: Start date for publication (ISO format)
            pub_end_date: End date for publication (ISO format)
            results_per_page: Number of results per page (max 2000)
            start_index: Starting index for pagination
            
        Returns:
            Dictionary with vulnerabilities and metadata
        """
        params = {
            "resultsPerPage": min(results_per_page, 2000),
            "startIndex": start_index
        }
        
        if keyword:
            params["keywordSearch"] = keyword
        if cpe_name:
            params["cpeName"] = cpe_name
        if cvss_v3_severity:
            params["cvssV3Severity"] = cvss_v3_severity
        if pub_start_date:
            params["pubStartDate"] = pub_start_date
        if pub_end_date:
            params["pubEndDate"] = pub_end_date
        
        return self._make_request(params) or {"vulnerabilities": [], "totalResults": 0}
    
    def get_recent_cves(self, days: int = 7, max_results: int = 100) -> List[Dict]:
        """
        Fetch CVEs published in the last N days
        
        Args:
            days: Number of days to look back
            max_results: Maximum number of results to fetch
            
        Returns:
            List of CVE data dictionaries
        """
        end_date = datetime.utcnow()
        start_date = end_date - timedelta(days=days)
        
        pub_start = start_date.strftime("%Y-%m-%dT00:00:00.000")
        pub_end = end_date.strftime("%Y-%m-%dT23:59:59.999")
        
        all_cves = []
        start_index = 0
        
        print(f"Fetching CVEs from {start_date.date()} to {end_date.date()}...")
        
        with tqdm(total=max_results, desc="Fetching CVEs") as pbar:
            while len(all_cves) < max_results:
                data = self.search_cves(
                    pub_start_date=pub_start,
                    pub_end_date=pub_end,
                    results_per_page=min(100, max_results - len(all_cves)),
                    start_index=start_index
                )
                
                if not data or "vulnerabilities" not in data:
                    break
                
                vulnerabilities = data.get("vulnerabilities", [])
                if not vulnerabilities:
                    break
                
                all_cves.extend(vulnerabilities)
                pbar.update(len(vulnerabilities))
                
                total_results = data.get("totalResults", 0)
                if start_index + len(vulnerabilities) >= total_results:
                    break
                
                start_index += len(vulnerabilities)
        
        return all_cves[:max_results]
    
    def get_cves_by_severity(self, severity: str, max_results: int = 50) -> List[Dict]:
        """
        Fetch CVEs by CVSS v3 severity level
        
        Args:
            severity: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
            max_results: Maximum number of results
            
        Returns:
            List of CVE data dictionaries
        """
        data = self.search_cves(
            cvss_v3_severity=severity.upper(),
            results_per_page=min(max_results, 100)
        )
        return data.get("vulnerabilities", [])[:max_results]
    
    def get_cves_by_keyword(self, keyword: str, max_results: int = 50) -> List[Dict]:
        """
        Search CVEs by keyword
        
        Args:
            keyword: Search keyword (e.g., "remote code execution", "SQL injection")
            max_results: Maximum number of results
            
        Returns:
            List of CVE data dictionaries
        """
        all_cves = []
        start_index = 0
        
        print(f"Searching CVEs with keyword: '{keyword}'...")
        
        while len(all_cves) < max_results:
            data = self.search_cves(
                keyword=keyword,
                results_per_page=min(100, max_results - len(all_cves)),
                start_index=start_index
            )
            
            if not data or "vulnerabilities" not in data:
                break
            
            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                break
            
            all_cves.extend(vulnerabilities)
            
            total_results = data.get("totalResults", 0)
            if start_index + len(vulnerabilities) >= total_results:
                break
            
            start_index += len(vulnerabilities)
        
        return all_cves[:max_results]
    
    def cache_cves(self, cves: List[Dict], filename: str) -> str:
        """
        Cache CVE data to a JSON file
        
        Args:
            cves: List of CVE data dictionaries
            filename: Name of the cache file
            
        Returns:
            Path to the cached file
        """
        filepath = os.path.join(config.CACHE_DIR, filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump({
                "timestamp": datetime.utcnow().isoformat(),
                "count": len(cves),
                "vulnerabilities": cves
            }, f, indent=2)
        print(f"✓ Cached {len(cves)} CVEs to {filepath}")
        return filepath
    
    def load_cached_cves(self, filename: str) -> Optional[List[Dict]]:
        """
        Load CVE data from cache
        
        Args:
            filename: Name of the cache file
            
        Returns:
            List of CVE data dictionaries or None
        """
        filepath = os.path.join(config.CACHE_DIR, filename)
        if os.path.exists(filepath):
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
                print(f"✓ Loaded {data['count']} CVEs from cache (timestamp: {data['timestamp']})")
                return data.get("vulnerabilities", [])
        return None


def extract_cve_text_data(cve_data: Dict) -> Dict[str, Any]:
    """
    Extract text content and metadata from raw CVE data
    
    Args:
        cve_data: Raw CVE data from NVD API
        
    Returns:
        Structured dictionary with extracted text and metadata
    """
    cve = cve_data.get("cve", {})
    
    # Extract CVE ID
    cve_id = cve.get("id", "Unknown")
    
    # Extract descriptions (English preferred)
    descriptions = cve.get("descriptions", [])
    description_text = ""
    for desc in descriptions:
        if desc.get("lang") == "en":
            description_text = desc.get("value", "")
            break
    if not description_text and descriptions:
        description_text = descriptions[0].get("value", "")
    
    # Extract CVSS metrics
    cvss_data = {}
    metrics = cve.get("metrics", {})
    
    # Try CVSS v3.1 first, then v3.0, then v2.0
    for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if version in metrics and metrics[version]:
            cvss_metric = metrics[version][0]
            cvss_data = {
                "version": version.replace("cvssMetric", "CVSS "),
                "base_score": cvss_metric.get("cvssData", {}).get("baseScore"),
                "base_severity": cvss_metric.get("cvssData", {}).get("baseSeverity"),
                "vector_string": cvss_metric.get("cvssData", {}).get("vectorString"),
                "attack_vector": cvss_metric.get("cvssData", {}).get("attackVector"),
                "attack_complexity": cvss_metric.get("cvssData", {}).get("attackComplexity"),
                "privileges_required": cvss_metric.get("cvssData", {}).get("privilegesRequired"),
                "user_interaction": cvss_metric.get("cvssData", {}).get("userInteraction"),
                "scope": cvss_metric.get("cvssData", {}).get("scope"),
                "confidentiality_impact": cvss_metric.get("cvssData", {}).get("confidentialityImpact"),
                "integrity_impact": cvss_metric.get("cvssData", {}).get("integrityImpact"),
                "availability_impact": cvss_metric.get("cvssData", {}).get("availabilityImpact"),
                "exploitability_score": cvss_metric.get("exploitabilityScore"),
                "impact_score": cvss_metric.get("impactScore")
            }
            break
    
    # Extract affected configurations (CPE)
    configurations = cve.get("configurations", [])
    affected_products = []
    
    for config_node in configurations:
        nodes = config_node.get("nodes", [])
        for node in nodes:
            cpe_matches = node.get("cpeMatch", [])
            for cpe in cpe_matches:
                if cpe.get("vulnerable", False):
                    cpe_uri = cpe.get("criteria", "")
                    affected_products.append({
                        "cpe": cpe_uri,
                        "version_start": cpe.get("versionStartIncluding"),
                        "version_end": cpe.get("versionEndIncluding") or cpe.get("versionEndExcluding")
                    })
    
    # Extract weaknesses (CWE)
    weaknesses = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            if desc.get("lang") == "en":
                weaknesses.append(desc.get("value", ""))
    
    # Extract references
    references = []
    for ref in cve.get("references", []):
        references.append({
            "url": ref.get("url"),
            "source": ref.get("source"),
            "tags": ref.get("tags", [])
        })
    
    # Extract dates
    published = cve.get("published", "")
    last_modified = cve.get("lastModified", "")
    
    return {
        "cve_id": cve_id,
        "description": description_text,
        "cvss": cvss_data,
        "affected_products": affected_products,
        "weaknesses": weaknesses,
        "references": references,
        "published": published,
        "last_modified": last_modified,
        "raw_data": cve_data
    }


if __name__ == "__main__":
    # Example usage
    client = NVDAPIClient()
    
    # Fetch a specific CVE (Log4Shell as example)
    print("\n" + "="*60)
    print("Fetching CVE-2021-44228 (Log4Shell)...")
    print("="*60)
    
    cve = client.get_cve_by_id("CVE-2021-44228")
    if cve:
        extracted = extract_cve_text_data(cve)
        print(f"\nCVE ID: {extracted['cve_id']}")
        print(f"Description: {extracted['description'][:200]}...")
        print(f"CVSS Score: {extracted['cvss'].get('base_score')}")
        print(f"Severity: {extracted['cvss'].get('base_severity')}")
        print(f"Attack Vector: {extracted['cvss'].get('attack_vector')}")
        print(f"Weaknesses: {', '.join(extracted['weaknesses'])}")

