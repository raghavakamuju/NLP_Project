"""
Information Extraction Module for NIST NVD
Combines all components to extract structured security information from CVE data
"""
import json
import os
from typing import List, Dict, Any, Optional
from datetime import datetime
from collections import defaultdict

from data_retrieval import NVDAPIClient, extract_cve_text_data
from preprocessing import TextPreprocessor, CVETextExtractor
from nlp_model import SecurityEntityRecognizer, CVSSAnalyzer
import config


class NISTInformationExtractor:
    """
    Main class for extracting structured security information from NIST NVD data
    
    Combines:
    - Data retrieval from NIST NVD API
    - Text preprocessing
    - NLP-based entity extraction
    - CVSS analysis
    """
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Initialize the information extractor
        
        Args:
            api_key: Optional NIST API key for increased rate limits
        """
        print("="*60)
        print("Initializing NIST Information Extractor")
        print("="*60)
        
        # Initialize components
        self.api_client = NVDAPIClient(api_key)
        self.preprocessor = TextPreprocessor()
        self.text_extractor = CVETextExtractor()
        self.entity_recognizer = SecurityEntityRecognizer()
        self.cvss_analyzer = CVSSAnalyzer()
        
        # Create output directory
        os.makedirs(config.OUTPUT_DIR, exist_ok=True)
        
        print("✓ All components initialized successfully")
    
    def extract_from_cve(self, cve_data: Dict) -> Dict[str, Any]:
        """
        Extract all structured information from a single CVE
        
        Args:
            cve_data: Raw CVE data from NVD API
            
        Returns:
            Comprehensive extracted information dictionary
        """
        # Extract basic text data
        basic_data = extract_cve_text_data(cve_data)
        
        # Preprocess description
        preprocessed = self.preprocessor.preprocess(basic_data['description'])
        
        # Extract attack-related information from description
        attack_info = self.text_extractor.extract_attack_description(basic_data['description'])
        
        # Extract product information from CPE
        product_info = self.text_extractor.extract_product_info(basic_data['affected_products'])
        
        # NLP-based entity extraction
        nlp_entities = self.entity_recognizer.analyze_text(basic_data['description'])
        
        # CVSS analysis
        cvss_analysis = self.cvss_analyzer.analyze_cvss(basic_data['cvss'])
        
        # Compile comprehensive extraction result
        return {
            'metadata': {
                'cve_id': basic_data['cve_id'],
                'published': basic_data['published'],
                'last_modified': basic_data['last_modified'],
                'extraction_timestamp': datetime.utcnow().isoformat()
            },
            'description': {
                'original': basic_data['description'],
                'preprocessed': preprocessed
            },
            'environments_and_os': {
                'detected': nlp_entities.get('operating_systems', {}),
                'from_cpe': self._extract_os_from_products(product_info)
            },
            'attack_vectors': {
                'from_cvss': {
                    'vector': basic_data['cvss'].get('attack_vector'),
                    'complexity': basic_data['cvss'].get('attack_complexity')
                },
                'from_description': nlp_entities.get('attack_vectors', {}),
                'summary': cvss_analysis.get('attack_summary', '')
            },
            'prerequisites': {
                'from_cvss': {
                    'privileges_required': basic_data['cvss'].get('privileges_required'),
                    'user_interaction': basic_data['cvss'].get('user_interaction')
                },
                'from_description': nlp_entities.get('prerequisites', {}),
                'summary': cvss_analysis.get('prerequisites_summary', '')
            },
            'potential_outputs': {
                'from_cvss': {
                    'confidentiality_impact': basic_data['cvss'].get('confidentiality_impact'),
                    'integrity_impact': basic_data['cvss'].get('integrity_impact'),
                    'availability_impact': basic_data['cvss'].get('availability_impact'),
                    'scope': basic_data['cvss'].get('scope')
                },
                'from_description': nlp_entities.get('potential_impacts', {}),
                'summary': cvss_analysis.get('impact_summary', '')
            },
            'vulnerability_types': {
                'from_cwe': basic_data['weaknesses'],
                'from_description': nlp_entities.get('vulnerability_types', {}),
                'attack_info': attack_info
            },
            'affected_products': product_info,
            'cvss_analysis': {
                'score': basic_data['cvss'].get('base_score'),
                'severity': basic_data['cvss'].get('base_severity'),
                'vector_string': basic_data['cvss'].get('vector_string'),
                'exploitability_score': basic_data['cvss'].get('exploitability_score'),
                'impact_score': basic_data['cvss'].get('impact_score'),
                'risk_summary': cvss_analysis.get('risk_summary', ''),
                'metrics_analysis': cvss_analysis.get('metrics_analysis', {})
            },
            'references': basic_data['references']
        }
    
    def _extract_os_from_products(self, products: List[Dict]) -> Dict[str, List[str]]:
        """Extract OS information from CPE product data"""
        os_info = defaultdict(list)
        
        for product in products:
            part_type = product.get('part', '')
            vendor = product.get('vendor', '')
            product_name = product.get('product', '')
            
            if part_type == 'Operating System':
                os_key = vendor.title() if vendor else 'Other'
                os_info[os_key].append(product_name)
            elif 'windows' in vendor.lower() or 'windows' in product_name.lower():
                os_info['Windows'].append(product_name)
            elif 'linux' in vendor.lower() or 'linux' in product_name.lower():
                os_info['Linux'].append(product_name)
            elif 'apple' in vendor.lower() or 'macos' in product_name.lower():
                os_info['macOS'].append(product_name)
            elif 'android' in vendor.lower() or 'android' in product_name.lower():
                os_info['Android'].append(product_name)
        
        return {k: list(set(v)) for k, v in os_info.items()}
    
    def extract_by_cve_id(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """
        Extract information for a specific CVE by ID
        
        Args:
            cve_id: CVE identifier (e.g., "CVE-2021-44228")
            
        Returns:
            Extracted information or None if CVE not found
        """
        print(f"\nFetching CVE: {cve_id}")
        cve_data = self.api_client.get_cve_by_id(cve_id)
        
        if not cve_data:
            print(f"✗ CVE {cve_id} not found")
            return None
        
        print(f"✓ CVE {cve_id} retrieved successfully")
        return self.extract_from_cve(cve_data)
    
    def extract_by_keyword(self, keyword: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Extract information from CVEs matching a keyword search
        
        Args:
            keyword: Search keyword
            max_results: Maximum number of CVEs to process
            
        Returns:
            List of extracted information dictionaries
        """
        print(f"\nSearching for CVEs with keyword: '{keyword}'")
        cves = self.api_client.get_cves_by_keyword(keyword, max_results)
        
        results = []
        for i, cve_data in enumerate(cves):
            print(f"Processing {i+1}/{len(cves)}...")
            extraction = self.extract_from_cve(cve_data)
            results.append(extraction)
        
        print(f"✓ Extracted information from {len(results)} CVEs")
        return results
    
    def extract_recent(self, days: int = 7, max_results: int = 20) -> List[Dict[str, Any]]:
        """
        Extract information from recently published CVEs
        
        Args:
            days: Number of days to look back
            max_results: Maximum number of CVEs to process
            
        Returns:
            List of extracted information dictionaries
        """
        print(f"\nFetching CVEs from the last {days} days")
        cves = self.api_client.get_recent_cves(days, max_results)
        
        results = []
        for i, cve_data in enumerate(cves):
            print(f"Processing {i+1}/{len(cves)}...")
            extraction = self.extract_from_cve(cve_data)
            results.append(extraction)
        
        print(f"✓ Extracted information from {len(results)} CVEs")
        return results
    
    def extract_by_severity(self, severity: str, max_results: int = 10) -> List[Dict[str, Any]]:
        """
        Extract information from CVEs of a specific severity level
        
        Args:
            severity: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
            max_results: Maximum number of CVEs to process
            
        Returns:
            List of extracted information dictionaries
        """
        print(f"\nFetching {severity} severity CVEs")
        cves = self.api_client.get_cves_by_severity(severity, max_results)
        
        results = []
        for i, cve_data in enumerate(cves):
            print(f"Processing {i+1}/{len(cves)}...")
            extraction = self.extract_from_cve(cve_data)
            results.append(extraction)
        
        print(f"✓ Extracted information from {len(results)} CVEs")
        return results
    
    def generate_summary_report(self, extractions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate a summary report from multiple CVE extractions
        
        Args:
            extractions: List of extraction results
            
        Returns:
            Summary statistics and aggregated data
        """
        if not extractions:
            return {'error': 'No extractions to summarize'}
        
        # Aggregate statistics
        severity_counts = defaultdict(int)
        os_counts = defaultdict(int)
        attack_vector_counts = defaultdict(int)
        vulnerability_type_counts = defaultdict(int)
        impact_counts = defaultdict(int)
        
        for ext in extractions:
            # Count severities
            severity = ext.get('cvss_analysis', {}).get('severity', 'Unknown')
            severity_counts[severity] += 1
            
            # Count operating systems
            for os_cat, os_list in ext.get('environments_and_os', {}).get('detected', {}).items():
                os_counts[os_cat] += len(os_list)
            
            # Count attack vectors
            attack_vector = ext.get('attack_vectors', {}).get('from_cvss', {}).get('vector', 'Unknown')
            attack_vector_counts[attack_vector] += 1
            
            # Count vulnerability types
            for vuln_type in ext.get('vulnerability_types', {}).get('from_cwe', []):
                vulnerability_type_counts[vuln_type] += 1
            for vuln_cat in ext.get('vulnerability_types', {}).get('from_description', {}).keys():
                vulnerability_type_counts[vuln_cat] += 1
            
            # Count impacts
            for impact_cat in ext.get('potential_outputs', {}).get('from_description', {}).keys():
                impact_counts[impact_cat] += 1
        
        return {
            'total_cves': len(extractions),
            'severity_distribution': dict(severity_counts),
            'operating_systems': dict(os_counts),
            'attack_vectors': dict(attack_vector_counts),
            'vulnerability_types': dict(vulnerability_type_counts),
            'potential_impacts': dict(impact_counts),
            'generated_at': datetime.utcnow().isoformat()
        }
    
    def save_results(self, data: Any, filename: str, format: str = 'json') -> str:
        """
        Save extraction results to file
        
        Args:
            data: Data to save
            filename: Output filename (without extension)
            format: Output format ('json' or 'txt')
            
        Returns:
            Path to saved file
        """
        filepath = os.path.join(config.OUTPUT_DIR, f"{filename}.{format}")
        
        if format == 'json':
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        else:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(self._format_as_text(data))
        
        print(f"✓ Results saved to {filepath}")
        return filepath
    
    def _format_as_text(self, data: Any, indent: int = 0) -> str:
        """Format data as readable text"""
        if isinstance(data, dict):
            lines = []
            for key, value in data.items():
                prefix = "  " * indent
                if isinstance(value, (dict, list)):
                    lines.append(f"{prefix}{key}:")
                    lines.append(self._format_as_text(value, indent + 1))
                else:
                    lines.append(f"{prefix}{key}: {value}")
            return "\n".join(lines)
        elif isinstance(data, list):
            lines = []
            for item in data:
                if isinstance(item, (dict, list)):
                    lines.append(self._format_as_text(item, indent))
                else:
                    prefix = "  " * indent
                    lines.append(f"{prefix}- {item}")
            return "\n".join(lines)
        else:
            return str(data)
    
    def format_extraction_display(self, extraction: Dict[str, Any]) -> str:
        """
        Format extraction result for console display
        
        Args:
            extraction: Extraction result dictionary
            
        Returns:
            Formatted string for display
        """
        lines = []
        lines.append("=" * 70)
        lines.append(f"CVE: {extraction['metadata']['cve_id']}")
        lines.append("=" * 70)
        
        # CVSS Score
        cvss = extraction.get('cvss_analysis', {})
        score = cvss.get('score', 'N/A')
        severity = cvss.get('severity', 'N/A')
        lines.append(f"\n📊 CVSS Score: {score} ({severity})")
        if cvss.get('risk_summary'):
            lines.append(f"   {cvss['risk_summary']}")
        
        # Description (truncated)
        desc = extraction.get('description', {}).get('original', '')[:300]
        lines.append(f"\n📝 Description:\n   {desc}...")
        
        # Environments/OS
        lines.append("\n🖥️  Environments/Operating Systems:")
        envs = extraction.get('environments_and_os', {})
        detected = envs.get('detected', {})
        if detected:
            for cat, items in detected.items():
                lines.append(f"   • {cat}: {', '.join(items)}")
        else:
            lines.append("   • No specific OS detected in description")
        
        # Attack Vectors
        lines.append("\n🎯 Attack Vectors:")
        attack = extraction.get('attack_vectors', {})
        cvss_attack = attack.get('from_cvss', {})
        if cvss_attack.get('vector'):
            lines.append(f"   • CVSS Vector: {cvss_attack['vector']}")
            lines.append(f"   • Complexity: {cvss_attack.get('complexity', 'N/A')}")
        desc_attack = attack.get('from_description', {})
        for cat, items in desc_attack.items():
            lines.append(f"   • {cat}: {', '.join(items[:3])}")
        if attack.get('summary'):
            lines.append(f"   Summary: {attack['summary']}")
        
        # Prerequisites
        lines.append("\n🔐 Prerequisites:")
        prereqs = extraction.get('prerequisites', {})
        cvss_prereq = prereqs.get('from_cvss', {})
        if cvss_prereq.get('privileges_required'):
            lines.append(f"   • Privileges Required: {cvss_prereq['privileges_required']}")
        if cvss_prereq.get('user_interaction'):
            lines.append(f"   • User Interaction: {cvss_prereq['user_interaction']}")
        desc_prereq = prereqs.get('from_description', {})
        for cat, items in desc_prereq.items():
            lines.append(f"   • {cat}: {', '.join(items[:2])}")
        if prereqs.get('summary'):
            lines.append(f"   Summary: {prereqs['summary']}")
        
        # Potential Outputs
        lines.append("\n⚠️  Potential Outputs/Impacts:")
        outputs = extraction.get('potential_outputs', {})
        cvss_impact = outputs.get('from_cvss', {})
        if cvss_impact.get('confidentiality_impact'):
            lines.append(f"   • Confidentiality: {cvss_impact['confidentiality_impact']}")
        if cvss_impact.get('integrity_impact'):
            lines.append(f"   • Integrity: {cvss_impact['integrity_impact']}")
        if cvss_impact.get('availability_impact'):
            lines.append(f"   • Availability: {cvss_impact['availability_impact']}")
        desc_impact = outputs.get('from_description', {})
        for cat in desc_impact.keys():
            lines.append(f"   • {cat}")
        if outputs.get('summary'):
            lines.append(f"   Summary: {outputs['summary']}")
        
        # Vulnerability Types
        lines.append("\n🐛 Vulnerability Types:")
        vuln_types = extraction.get('vulnerability_types', {})
        cwes = vuln_types.get('from_cwe', [])
        if cwes:
            lines.append(f"   • CWE: {', '.join(cwes)}")
        desc_vuln = vuln_types.get('from_description', {})
        for cat in desc_vuln.keys():
            lines.append(f"   • {cat}")
        
        # Affected Products
        lines.append("\n📦 Affected Products:")
        products = extraction.get('affected_products', [])[:5]
        for prod in products:
            version_info = prod.get('version', 'All versions')
            lines.append(f"   • {prod.get('vendor', 'Unknown')} {prod.get('product', 'Unknown')} ({version_info})")
        if len(extraction.get('affected_products', [])) > 5:
            lines.append(f"   ... and {len(extraction['affected_products']) - 5} more")
        
        lines.append("\n" + "=" * 70)
        
        return "\n".join(lines)


def main():
    """Main demonstration function"""
    print("\n" + "="*70)
    print("NIST NVD Information Extraction System")
    print("="*70 + "\n")
    
    # Initialize extractor
    extractor = NISTInformationExtractor()
    
    # Example 1: Extract specific CVE (Log4Shell)
    print("\n" + "-"*50)
    print("Example 1: Extracting CVE-2021-44228 (Log4Shell)")
    print("-"*50)
    
    result = extractor.extract_by_cve_id("CVE-2021-44228")
    if result:
        print(extractor.format_extraction_display(result))
        extractor.save_results(result, "cve_2021_44228_extraction")
    
    # Example 2: Extract by keyword
    print("\n" + "-"*50)
    print("Example 2: Searching for 'SQL injection' vulnerabilities")
    print("-"*50)
    
    keyword_results = extractor.extract_by_keyword("SQL injection", max_results=3)
    if keyword_results:
        for res in keyword_results:
            print(extractor.format_extraction_display(res))
        
        # Generate and save summary
        summary = extractor.generate_summary_report(keyword_results)
        extractor.save_results(summary, "sql_injection_summary")
        
        print("\n📊 Summary Report:")
        print(f"   Total CVEs analyzed: {summary['total_cves']}")
        print(f"   Severity Distribution: {summary['severity_distribution']}")
        print(f"   Attack Vectors: {summary['attack_vectors']}")
    
    print("\n✓ Extraction complete!")
    print(f"   Results saved in '{config.OUTPUT_DIR}' directory")


if __name__ == "__main__":
    main()

