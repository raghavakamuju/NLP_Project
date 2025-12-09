"""
NLP Model Module for NIST NVD Information Extraction
Uses spaCy and custom patterns for security-focused entity extraction
"""
import re
from typing import List, Dict, Any, Tuple, Optional
from collections import defaultdict

try:
    import spacy
    from spacy.matcher import Matcher, PhraseMatcher
    from spacy.tokens import Doc, Span
    SPACY_AVAILABLE = True
except ImportError:
    SPACY_AVAILABLE = False
    print("⚠ spaCy not installed. Some features will be limited.")

import config


class SecurityEntityRecognizer:
    """
    Custom NLP model for recognizing security-related entities in CVE descriptions
    
    Extracts:
    - Operating Systems / Environments
    - Attack Vectors
    - Prerequisites
    - Potential Outputs/Impacts
    - Vulnerability Types
    - Software Products
    """
    
    def __init__(self, model_name: str = "en_core_web_sm"):
        """
        Initialize the security entity recognizer
        
        Args:
            model_name: spaCy model to load
        """
        self.model_name = model_name
        self.nlp = None
        self.matcher = None
        self.phrase_matcher = None
        
        if SPACY_AVAILABLE:
            try:
                self.nlp = spacy.load(model_name)
                self._setup_matchers()
                print(f"✓ Loaded spaCy model: {model_name}")
            except OSError:
                print(f"⚠ spaCy model '{model_name}' not found.")
                print(f"  Run: python -m spacy download {model_name}")
                self.nlp = None
        
        # Define security-specific patterns
        self._setup_patterns()
    
    def _setup_patterns(self):
        """Setup regex patterns for security entity extraction"""
        
        # Operating Systems and Environments
        self.os_patterns = {
            'Windows': [
                r'\bwindows\s*(?:server\s*)?\d*(?:\s*r2)?(?:\s*sp\d+)?',
                r'\bwin(?:dows)?\s*(?:xp|vista|7|8|8\.1|10|11)\b',
                r'\bwindows\s*(?:ce|mobile|phone|iot)\b'
            ],
            'Linux': [
                r'\blinux\b', r'\bubuntu\b', r'\bdebian\b', r'\bcentos\b',
                r'\bred\s*hat\b', r'\brhel\b', r'\bfedora\b', r'\bsuse\b',
                r'\barch\s*linux\b', r'\bgentoo\b', r'\balpine\b'
            ],
            'macOS': [
                r'\bmac\s*os(?:\s*x)?\b', r'\bmacos\b', r'\bosx\b',
                r'\bdarwin\b', r'\bapple\s*os\b'
            ],
            'Unix': [
                r'\bunix\b', r'\bfreebsd\b', r'\bopenbsd\b', r'\bnetbsd\b',
                r'\bsolaris\b', r'\baix\b', r'\bhp-ux\b'
            ],
            'Mobile': [
                r'\bandroid\b', r'\bios\b', r'\biphone\s*os\b',
                r'\bipados\b', r'\bwatchos\b', r'\btvos\b'
            ],
            'Cloud/Container': [
                r'\bkubernetes\b', r'\bk8s\b', r'\bdocker\b',
                r'\bcontainer\b', r'\baws\b', r'\bazure\b', r'\bgcp\b',
                r'\bcloud\b', r'\bvmware\b', r'\bhyper-v\b'
            ],
            'Embedded/IoT': [
                r'\bembedded\b', r'\biot\b', r'\bfirmware\b',
                r'\brtos\b', r'\bscada\b', r'\bplc\b'
            ],
            'Web Server': [
                r'\bapache\b', r'\bnginx\b', r'\biis\b',
                r'\btomcat\b', r'\bjetty\b', r'\bcaddy\b'
            ],
            'Database': [
                r'\bmysql\b', r'\bpostgresql\b', r'\bmongodb\b',
                r'\boracle\s*db\b', r'\bsql\s*server\b', r'\bredis\b',
                r'\belasticsearch\b', r'\bcassandra\b'
            ]
        }
        
        # Attack Vectors
        self.attack_vector_patterns = {
            'Network': [
                r'\bnetwork\s*(?:attack|vector|access)\b',
                r'\bremote(?:ly)?\s*(?:exploit|attack|access)\b',
                r'\bover\s*the\s*network\b',
                r'\binternet\s*facing\b',
                r'\bweb\s*based\b',
                r'\bhttp[s]?\s*request\b'
            ],
            'Local': [
                r'\blocal\s*(?:attack|vector|access|user)\b',
                r'\blocally\s*(?:exploit|execute)\b',
                r'\bphysical\s*access\b',
                r'\bon\s*the\s*(?:same\s*)?(?:host|machine|system)\b'
            ],
            'Adjacent Network': [
                r'\badjacent\s*network\b',
                r'\bsame\s*(?:network|subnet|lan)\b',
                r'\blan\s*based\b'
            ],
            'Physical': [
                r'\bphysical\s*access\b',
                r'\bphysical\s*(?:attack|vector)\b',
                r'\bdirect\s*hardware\s*access\b',
                r'\busb\s*(?:device|attack)\b'
            ]
        }
        
        # Prerequisites / Conditions
        self.prerequisite_patterns = {
            'Authentication Required': [
                r'\bauthenticat(?:ed|ion)\s*(?:required|needed|necessary)\b',
                r'\brequires?\s*(?:valid\s*)?(?:authentication|credentials|login)\b',
                r'\bmust\s*(?:be\s*)?(?:authenticated|logged\s*in)\b',
                r'\bvalid\s*(?:user|account|session)\b'
            ],
            'No Authentication': [
                r'\bunauthenticated\b',
                r'\bwithout\s*authentication\b',
                r'\bno\s*authentication\s*(?:required|needed)\b',
                r'\banonymous(?:ly)?\b'
            ],
            'User Interaction': [
                r'\buser\s*interaction\s*(?:required|needed)\b',
                r'\brequires?\s*user\s*(?:to\s*)?(?:click|open|visit|download)\b',
                r'\bvictim\s*(?:must|needs\s*to)\b',
                r'\bsocial\s*engineering\b',
                r'\bphishing\b'
            ],
            'Specific Privileges': [
                r'\b(?:admin|root|elevated|high)\s*(?:privileges?|access|rights)\b',
                r'\bprivileged\s*(?:user|account|access)\b',
                r'\bsudo\s*access\b',
                r'\badministrator\s*(?:rights|privileges|access)\b'
            ],
            'Specific Configuration': [
                r'\bspecific\s*configuration\b',
                r'\bnon-default\s*(?:configuration|settings)\b',
                r'\bwhen\s*(?:configured|enabled|disabled)\b',
                r'\brequires?\s*(?:specific|certain)\s*(?:configuration|setup)\b'
            ],
            'Network Access': [
                r'\bnetwork\s*access\s*(?:required|needed|to)\b',
                r'\baccess\s*to\s*(?:the\s*)?network\b',
                r'\bnetwork\s*connectivity\b'
            ]
        }
        
        # Potential Outputs / Impacts
        self.impact_patterns = {
            'Remote Code Execution': [
                r'\bremote\s*code\s*execution\b', r'\brce\b',
                r'\barbitrary\s*code\s*execution\b',
                r'\bexecute\s*(?:arbitrary\s*)?(?:code|commands)\b',
                r'\bcode\s*execution\b'
            ],
            'Denial of Service': [
                r'\bdenial\s*of\s*service\b', r'\bdos\b', r'\bddos\b',
                r'\bservice\s*(?:crash|unavailable|disruption)\b',
                r'\bcrash\s*(?:the\s*)?(?:service|application|system)\b',
                r'\bresource\s*exhaustion\b'
            ],
            'Information Disclosure': [
                r'\binformation\s*disclosure\b',
                r'\bdata\s*(?:leak|exposure|breach)\b',
                r'\bsensitive\s*(?:data|information)\s*(?:leak|exposure)\b',
                r'\bread\s*(?:arbitrary\s*)?(?:files?|data|memory)\b',
                r'\bmemory\s*(?:disclosure|leak)\b'
            ],
            'Privilege Escalation': [
                r'\bprivilege\s*escalation\b',
                r'\belevat(?:e|ion)\s*(?:of\s*)?privileges?\b',
                r'\bgain\s*(?:admin|root|elevated)\s*(?:access|privileges)\b',
                r'\bescalate\s*to\s*(?:admin|root|system)\b'
            ],
            'Authentication Bypass': [
                r'\bauthentication\s*bypass\b',
                r'\bbypass\s*authentication\b',
                r'\baccess\s*without\s*(?:authentication|credentials)\b',
                r'\bauthorization\s*bypass\b'
            ],
            'Data Modification': [
                r'\bdata\s*(?:modification|tampering|corruption)\b',
                r'\bmodify\s*(?:arbitrary\s*)?(?:data|files)\b',
                r'\bwrite\s*(?:arbitrary\s*)?(?:data|files)\b',
                r'\bintegrity\s*(?:violation|impact)\b'
            ],
            'Security Bypass': [
                r'\bsecurity\s*(?:bypass|circumvent)\b',
                r'\bbypass\s*(?:security|restrictions|controls)\b',
                r'\bdisable\s*(?:security\s*)?(?:features|controls)\b'
            ]
        }
        
        # Vulnerability Types
        self.vulnerability_patterns = {
            'Buffer Overflow': [
                r'\bbuffer\s*overflow\b', r'\bstack\s*overflow\b',
                r'\bheap\s*overflow\b', r'\binteger\s*overflow\b',
                r'\bout[- ]of[- ]bounds?\s*(?:read|write)\b'
            ],
            'Injection': [
                r'\bsql\s*injection\b', r'\bcommand\s*injection\b',
                r'\bcode\s*injection\b', r'\bldap\s*injection\b',
                r'\bxpath\s*injection\b', r'\bos\s*command\s*injection\b'
            ],
            'Cross-Site Scripting': [
                r'\bcross[- ]site\s*scripting\b', r'\bxss\b',
                r'\bstored\s*xss\b', r'\breflected\s*xss\b',
                r'\bdom[- ]based\s*xss\b'
            ],
            'Cross-Site Request Forgery': [
                r'\bcross[- ]site\s*request\s*forgery\b', r'\bcsrf\b',
                r'\bxsrf\b'
            ],
            'Path Traversal': [
                r'\bpath\s*traversal\b', r'\bdirectory\s*traversal\b',
                r'\b\.\.\/\s*attack\b', r'\bfile\s*inclusion\b',
                r'\blfi\b', r'\brfi\b'
            ],
            'Memory Corruption': [
                r'\bmemory\s*corruption\b', r'\buse[- ]after[- ]free\b',
                r'\bdouble[- ]free\b', r'\bnull\s*pointer\b',
                r'\bdangling\s*pointer\b', r'\bheap\s*corruption\b'
            ],
            'Deserialization': [
                r'\bdeserialization\b', r'\bunsafe\s*deserialization\b',
                r'\binsecure\s*deserialization\b', r'\bobject\s*injection\b'
            ],
            'XML External Entity': [
                r'\bxml\s*external\s*entity\b', r'\bxxe\b',
                r'\bxml\s*injection\b'
            ],
            'Server-Side Request Forgery': [
                r'\bserver[- ]side\s*request\s*forgery\b', r'\bssrf\b'
            ],
            'Race Condition': [
                r'\brace\s*condition\b', r'\btoctou\b',
                r'\btime[- ]of[- ]check\b'
            ]
        }
    
    def _setup_matchers(self):
        """Setup spaCy pattern matchers"""
        if not self.nlp:
            return
        
        self.matcher = Matcher(self.nlp.vocab)
        self.phrase_matcher = PhraseMatcher(self.nlp.vocab, attr="LOWER")
        
        # Add phrase patterns for common security terms
        security_phrases = [
            "remote code execution", "denial of service", "privilege escalation",
            "information disclosure", "authentication bypass", "buffer overflow",
            "sql injection", "cross site scripting", "command injection",
            "arbitrary code", "memory corruption", "path traversal"
        ]
        
        patterns = [self.nlp.make_doc(phrase) for phrase in security_phrases]
        self.phrase_matcher.add("SECURITY_TERMS", patterns)
    
    def _match_patterns(self, text: str, patterns: Dict[str, List[str]]) -> Dict[str, List[Tuple[str, int, int]]]:
        """
        Match patterns against text and return matches with positions
        
        Args:
            text: Input text
            patterns: Dictionary of category -> pattern list
            
        Returns:
            Dictionary of category -> list of (matched_text, start, end) tuples
        """
        matches = defaultdict(list)
        text_lower = text.lower()
        
        for category, pattern_list in patterns.items():
            for pattern in pattern_list:
                for match in re.finditer(pattern, text_lower):
                    # Get the original case text
                    original_text = text[match.start():match.end()]
                    matches[category].append((original_text, match.start(), match.end()))
        
        return dict(matches)
    
    def extract_operating_systems(self, text: str) -> Dict[str, List[str]]:
        """
        Extract operating systems and environments from text
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of OS category -> list of matched OS names
        """
        matches = self._match_patterns(text, self.os_patterns)
        
        # Deduplicate and clean matches
        result = {}
        for category, match_list in matches.items():
            unique_matches = list(set(m[0].strip() for m in match_list))
            if unique_matches:
                result[category] = unique_matches
        
        return result
    
    def extract_attack_vectors(self, text: str) -> Dict[str, List[str]]:
        """
        Extract attack vectors from text
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of attack vector type -> list of matched phrases
        """
        matches = self._match_patterns(text, self.attack_vector_patterns)
        
        result = {}
        for category, match_list in matches.items():
            unique_matches = list(set(m[0].strip() for m in match_list))
            if unique_matches:
                result[category] = unique_matches
        
        return result
    
    def extract_prerequisites(self, text: str) -> Dict[str, List[str]]:
        """
        Extract prerequisites and conditions from text
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of prerequisite type -> list of matched phrases
        """
        matches = self._match_patterns(text, self.prerequisite_patterns)
        
        result = {}
        for category, match_list in matches.items():
            unique_matches = list(set(m[0].strip() for m in match_list))
            if unique_matches:
                result[category] = unique_matches
        
        return result
    
    def extract_impacts(self, text: str) -> Dict[str, List[str]]:
        """
        Extract potential impacts/outputs from text
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of impact type -> list of matched phrases
        """
        matches = self._match_patterns(text, self.impact_patterns)
        
        result = {}
        for category, match_list in matches.items():
            unique_matches = list(set(m[0].strip() for m in match_list))
            if unique_matches:
                result[category] = unique_matches
        
        return result
    
    def extract_vulnerability_types(self, text: str) -> Dict[str, List[str]]:
        """
        Extract vulnerability types from text
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of vulnerability type -> list of matched phrases
        """
        matches = self._match_patterns(text, self.vulnerability_patterns)
        
        result = {}
        for category, match_list in matches.items():
            unique_matches = list(set(m[0].strip() for m in match_list))
            if unique_matches:
                result[category] = unique_matches
        
        return result
    
    def extract_entities_spacy(self, text: str) -> Dict[str, List[str]]:
        """
        Extract named entities using spaCy
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of entity type -> list of entities
        """
        if not self.nlp:
            return {}
        
        doc = self.nlp(text)
        entities = defaultdict(list)
        
        for ent in doc.ents:
            entities[ent.label_].append(ent.text)
        
        # Add phrase matcher results
        matches = self.phrase_matcher(doc)
        for match_id, start, end in matches:
            span = doc[start:end]
            entities["SECURITY_TERM"].append(span.text)
        
        return {k: list(set(v)) for k, v in entities.items()}
    
    def analyze_text(self, text: str) -> Dict[str, Any]:
        """
        Perform comprehensive entity extraction on text
        
        Args:
            text: Input text to analyze
            
        Returns:
            Dictionary with all extracted entities and information
        """
        return {
            'operating_systems': self.extract_operating_systems(text),
            'attack_vectors': self.extract_attack_vectors(text),
            'prerequisites': self.extract_prerequisites(text),
            'potential_impacts': self.extract_impacts(text),
            'vulnerability_types': self.extract_vulnerability_types(text),
            'spacy_entities': self.extract_entities_spacy(text)
        }


class CVSSAnalyzer:
    """
    Analyze and interpret CVSS (Common Vulnerability Scoring System) metrics
    """
    
    def __init__(self):
        # CVSS v3.x metric descriptions
        self.metrics_info = {
            'attackVector': {
                'NETWORK': 'The vulnerable component is bound to the network stack. The attacker can exploit from anywhere on the internet.',
                'ADJACENT_NETWORK': 'The vulnerable component is bound to the network stack, but attack is limited to the same shared physical or logical network.',
                'LOCAL': 'The vulnerable component is not bound to the network stack. The attacker must have local system access.',
                'PHYSICAL': 'The attacker must physically touch or manipulate the vulnerable component.'
            },
            'attackComplexity': {
                'LOW': 'Specialized access conditions or extenuating circumstances do not exist. An attacker can expect repeatable success.',
                'HIGH': 'A successful attack depends on conditions beyond the attacker\'s control. Requires additional effort to prepare or execute.'
            },
            'privilegesRequired': {
                'NONE': 'The attacker is unauthorized prior to attack, and requires no access to settings or files of the vulnerable system.',
                'LOW': 'The attacker requires privileges that provide basic user capabilities.',
                'HIGH': 'The attacker requires privileges that provide significant control over the vulnerable component.'
            },
            'userInteraction': {
                'NONE': 'The vulnerable system can be exploited without interaction from any user.',
                'REQUIRED': 'Successful exploitation requires a user to take some action before the vulnerability can be exploited.'
            },
            'scope': {
                'UNCHANGED': 'An exploited vulnerability can only affect resources managed by the same security authority.',
                'CHANGED': 'An exploited vulnerability can affect resources beyond the security scope managed by the security authority.'
            },
            'confidentialityImpact': {
                'NONE': 'There is no loss of confidentiality within the impacted component.',
                'LOW': 'There is some loss of confidentiality. Access to some restricted information is obtained.',
                'HIGH': 'There is total loss of confidentiality, resulting in all resources within the impacted component being divulged.'
            },
            'integrityImpact': {
                'NONE': 'There is no loss of integrity within the impacted component.',
                'LOW': 'Modification of data is possible, but the attacker does not have control over the consequence.',
                'HIGH': 'There is a total loss of integrity, or a complete loss of protection.'
            },
            'availabilityImpact': {
                'NONE': 'There is no impact to availability within the impacted component.',
                'LOW': 'Performance is reduced or there are interruptions in resource availability.',
                'HIGH': 'There is a total loss of availability, resulting in the attacker being able to fully deny access.'
            }
        }
        
        # Severity thresholds
        self.severity_levels = {
            'CRITICAL': (9.0, 10.0),
            'HIGH': (7.0, 8.9),
            'MEDIUM': (4.0, 6.9),
            'LOW': (0.1, 3.9),
            'NONE': (0.0, 0.0)
        }
    
    def analyze_cvss(self, cvss_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze CVSS metrics and provide human-readable interpretation
        
        Args:
            cvss_data: CVSS metrics dictionary
            
        Returns:
            Dictionary with analysis results
        """
        if not cvss_data:
            return {'error': 'No CVSS data available'}
        
        analysis = {
            'score': cvss_data.get('base_score'),
            'severity': cvss_data.get('base_severity'),
            'vector_string': cvss_data.get('vector_string'),
            'metrics_analysis': {},
            'risk_summary': '',
            'attack_summary': '',
            'prerequisites_summary': '',
            'impact_summary': ''
        }
        
        # Analyze each metric
        metrics_to_analyze = [
            ('attack_vector', 'attackVector'),
            ('attack_complexity', 'attackComplexity'),
            ('privileges_required', 'privilegesRequired'),
            ('user_interaction', 'userInteraction'),
            ('scope', 'scope'),
            ('confidentiality_impact', 'confidentialityImpact'),
            ('integrity_impact', 'integrityImpact'),
            ('availability_impact', 'availabilityImpact')
        ]
        
        for cvss_key, info_key in metrics_to_analyze:
            value = cvss_data.get(cvss_key)
            if value and info_key in self.metrics_info:
                analysis['metrics_analysis'][cvss_key] = {
                    'value': value,
                    'description': self.metrics_info[info_key].get(value, 'Unknown')
                }
        
        # Generate summaries
        analysis['attack_summary'] = self._generate_attack_summary(cvss_data)
        analysis['prerequisites_summary'] = self._generate_prerequisites_summary(cvss_data)
        analysis['impact_summary'] = self._generate_impact_summary(cvss_data)
        analysis['risk_summary'] = self._generate_risk_summary(cvss_data)
        
        return analysis
    
    def _generate_attack_summary(self, cvss_data: Dict) -> str:
        """Generate human-readable attack vector summary"""
        vector = cvss_data.get('attack_vector', 'Unknown')
        complexity = cvss_data.get('attack_complexity', 'Unknown')
        
        summaries = {
            'NETWORK': 'remotely over the network',
            'ADJACENT_NETWORK': 'from an adjacent network',
            'LOCAL': 'with local access to the system',
            'PHYSICAL': 'with physical access to the device'
        }
        
        complexity_desc = {
            'LOW': 'with low complexity',
            'HIGH': 'under specific conditions (high complexity)'
        }
        
        attack_how = summaries.get(vector, 'through an unknown vector')
        attack_difficulty = complexity_desc.get(complexity, '')
        
        return f"This vulnerability can be exploited {attack_how} {attack_difficulty}."
    
    def _generate_prerequisites_summary(self, cvss_data: Dict) -> str:
        """Generate human-readable prerequisites summary"""
        privs = cvss_data.get('privileges_required', 'Unknown')
        interaction = cvss_data.get('user_interaction', 'Unknown')
        
        parts = []
        
        if privs == 'NONE':
            parts.append("No authentication required")
        elif privs == 'LOW':
            parts.append("Low-level user privileges required")
        elif privs == 'HIGH':
            parts.append("High-level (admin) privileges required")
        
        if interaction == 'REQUIRED':
            parts.append("user interaction needed")
        elif interaction == 'NONE':
            parts.append("no user interaction needed")
        
        return ". ".join(parts) + "." if parts else "Prerequisites unknown."
    
    def _generate_impact_summary(self, cvss_data: Dict) -> str:
        """Generate human-readable impact summary"""
        conf = cvss_data.get('confidentiality_impact', 'Unknown')
        integ = cvss_data.get('integrity_impact', 'Unknown')
        avail = cvss_data.get('availability_impact', 'Unknown')
        
        impacts = []
        
        if conf == 'HIGH':
            impacts.append("complete loss of confidentiality")
        elif conf == 'LOW':
            impacts.append("partial loss of confidentiality")
        
        if integ == 'HIGH':
            impacts.append("complete loss of integrity")
        elif integ == 'LOW':
            impacts.append("partial loss of integrity")
        
        if avail == 'HIGH':
            impacts.append("complete denial of service")
        elif avail == 'LOW':
            impacts.append("reduced availability")
        
        if impacts:
            return "Successful exploitation may result in: " + ", ".join(impacts) + "."
        return "Impact assessment unavailable."
    
    def _generate_risk_summary(self, cvss_data: Dict) -> str:
        """Generate overall risk summary"""
        score = cvss_data.get('base_score', 0)
        severity = cvss_data.get('base_severity', 'Unknown')
        
        if score >= 9.0:
            return f"CRITICAL RISK ({score}/10): This vulnerability poses an immediate and severe threat. Immediate patching is strongly recommended."
        elif score >= 7.0:
            return f"HIGH RISK ({score}/10): This vulnerability is serious and should be addressed promptly."
        elif score >= 4.0:
            return f"MEDIUM RISK ({score}/10): This vulnerability should be addressed in your regular patching cycle."
        elif score > 0:
            return f"LOW RISK ({score}/10): This vulnerability poses minimal risk but should still be tracked."
        return "Risk assessment unavailable."


if __name__ == "__main__":
    # Example usage
    recognizer = SecurityEntityRecognizer()
    
    sample_text = """
    A remote code execution vulnerability exists in Apache Log4j 2.x before 2.17.0. 
    An attacker who can control log messages or log message parameters can execute 
    arbitrary code loaded from LDAP servers when message lookup substitution is enabled. 
    This affects Windows, Linux, and macOS systems running Java applications. 
    The vulnerability requires no authentication and can be exploited over the network.
    Successful exploitation leads to complete system compromise with high confidentiality,
    integrity, and availability impact.
    """
    
    print("="*60)
    print("Security Entity Recognition Example")
    print("="*60)
    
    results = recognizer.analyze_text(sample_text)
    
    print("\nOperating Systems Found:")
    for category, matches in results['operating_systems'].items():
        print(f"  {category}: {matches}")
    
    print("\nAttack Vectors:")
    for category, matches in results['attack_vectors'].items():
        print(f"  {category}: {matches}")
    
    print("\nPrerequisites:")
    for category, matches in results['prerequisites'].items():
        print(f"  {category}: {matches}")
    
    print("\nPotential Impacts:")
    for category, matches in results['potential_impacts'].items():
        print(f"  {category}: {matches}")
    
    print("\nVulnerability Types:")
    for category, matches in results['vulnerability_types'].items():
        print(f"  {category}: {matches}")
    
    # Test CVSS analyzer
    print("\n" + "="*60)
    print("CVSS Analysis Example")
    print("="*60)
    
    cvss_analyzer = CVSSAnalyzer()
    sample_cvss = {
        'base_score': 10.0,
        'base_severity': 'CRITICAL',
        'attack_vector': 'NETWORK',
        'attack_complexity': 'LOW',
        'privileges_required': 'NONE',
        'user_interaction': 'NONE',
        'scope': 'CHANGED',
        'confidentiality_impact': 'HIGH',
        'integrity_impact': 'HIGH',
        'availability_impact': 'HIGH'
    }
    
    cvss_analysis = cvss_analyzer.analyze_cvss(sample_cvss)
    print(f"\nRisk Summary: {cvss_analysis['risk_summary']}")
    print(f"Attack Summary: {cvss_analysis['attack_summary']}")
    print(f"Prerequisites: {cvss_analysis['prerequisites_summary']}")
    print(f"Impact: {cvss_analysis['impact_summary']}")

