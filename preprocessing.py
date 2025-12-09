"""
Text Preprocessing Module for NIST NVD Information Extraction
Handles text cleaning, tokenization, and normalization
"""
import re
import string
from typing import List, Dict, Any, Tuple
import nltk
from nltk.tokenize import word_tokenize, sent_tokenize
from nltk.corpus import stopwords
from nltk.stem import WordNetLemmatizer, PorterStemmer
from nltk.tag import pos_tag
from nltk.chunk import ne_chunk

# Download required NLTK data
def download_nltk_data():
    """Download required NLTK resources"""
    resources = [
        'punkt',
        'punkt_tab',
        'stopwords',
        'wordnet',
        'averaged_perceptron_tagger',
        'averaged_perceptron_tagger_eng',
        'maxent_ne_chunker',
        'maxent_ne_chunker_tab',
        'words'
    ]
    for resource in resources:
        try:
            nltk.download(resource, quiet=True)
        except Exception:
            pass

download_nltk_data()


class TextPreprocessor:
    """
    Preprocessor for CVE description text
    
    Handles:
    - Text cleaning and normalization
    - Tokenization (word and sentence level)
    - Stop word removal
    - Lemmatization/Stemming
    - Named Entity Recognition preparation
    """
    
    def __init__(self, 
                 remove_stopwords: bool = True,
                 lemmatize: bool = True,
                 lowercase: bool = True,
                 remove_punctuation: bool = False,
                 preserve_technical_terms: bool = True):
        """
        Initialize the preprocessor
        
        Args:
            remove_stopwords: Whether to remove common stop words
            lemmatize: Whether to lemmatize words
            lowercase: Whether to convert to lowercase
            remove_punctuation: Whether to remove punctuation
            preserve_technical_terms: Whether to preserve technical/security terms
        """
        self.remove_stopwords = remove_stopwords
        self.lemmatize = lemmatize
        self.lowercase = lowercase
        self.remove_punctuation = remove_punctuation
        self.preserve_technical_terms = preserve_technical_terms
        
        # Initialize NLTK components
        self.lemmatizer = WordNetLemmatizer()
        self.stemmer = PorterStemmer()
        self.stop_words = set(stopwords.words('english'))
        
        # Technical terms to preserve (don't remove as stop words)
        self.technical_terms = {
            # Attack types
            'dos', 'ddos', 'rce', 'xss', 'csrf', 'sqli', 'lfi', 'rfi',
            'ssrf', 'xxe', 'idor', 'ssti', 'deserialization',
            
            # Security concepts
            'buffer', 'overflow', 'underflow', 'injection', 'bypass',
            'escalation', 'privilege', 'authentication', 'authorization',
            'disclosure', 'leak', 'exposure', 'corruption', 'heap', 'stack',
            
            # Network terms
            'tcp', 'udp', 'http', 'https', 'ftp', 'ssh', 'ssl', 'tls',
            'dns', 'smtp', 'ldap', 'smb', 'rpc', 'api', 'rest', 'soap',
            
            # OS terms
            'windows', 'linux', 'unix', 'macos', 'android', 'ios',
            'kernel', 'root', 'admin', 'sudo', 'system',
            
            # Common vulnerability terms
            'remote', 'local', 'network', 'adjacent', 'physical',
            'unauthenticated', 'authenticated', 'arbitrary', 'malicious',
            'crafted', 'specially', 'execute', 'execution', 'code',
            
            # Impact terms
            'confidentiality', 'integrity', 'availability', 'impact',
            'high', 'medium', 'low', 'critical', 'none'
        }
        
        # Patterns for technical identifiers
        self.cve_pattern = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
        self.cwe_pattern = re.compile(r'CWE-\d+', re.IGNORECASE)
        self.version_pattern = re.compile(r'\d+\.\d+(?:\.\d+)*(?:-[a-zA-Z0-9]+)?')
        self.ip_pattern = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
        self.url_pattern = re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+')
    
    def clean_text(self, text: str) -> str:
        """
        Clean and normalize text while preserving important information
        
        Args:
            text: Raw input text
            
        Returns:
            Cleaned text
        """
        if not text:
            return ""
        
        # Store technical identifiers before cleaning
        cves = self.cve_pattern.findall(text)
        cwes = self.cwe_pattern.findall(text)
        versions = self.version_pattern.findall(text)
        
        # Remove URLs (keep reference separately)
        text = self.url_pattern.sub(' [URL] ', text)
        
        # Normalize whitespace
        text = re.sub(r'\s+', ' ', text)
        
        # Remove excessive punctuation but keep sentence structure
        text = re.sub(r'[^\w\s\.\,\;\:\-\/\(\)]', ' ', text)
        
        # Normalize dashes and slashes
        text = re.sub(r'[-–—]+', '-', text)
        text = re.sub(r'/+', '/', text)
        
        # Clean up multiple spaces
        text = re.sub(r'\s+', ' ', text).strip()
        
        return text
    
    def tokenize_sentences(self, text: str) -> List[str]:
        """
        Split text into sentences
        
        Args:
            text: Input text
            
        Returns:
            List of sentences
        """
        return sent_tokenize(text)
    
    def tokenize_words(self, text: str) -> List[str]:
        """
        Tokenize text into words
        
        Args:
            text: Input text
            
        Returns:
            List of word tokens
        """
        return word_tokenize(text)
    
    def remove_stop_words(self, tokens: List[str]) -> List[str]:
        """
        Remove stop words while preserving technical terms
        
        Args:
            tokens: List of word tokens
            
        Returns:
            Filtered list of tokens
        """
        result = []
        for token in tokens:
            token_lower = token.lower()
            
            # Preserve technical terms
            if self.preserve_technical_terms and token_lower in self.technical_terms:
                result.append(token)
            # Remove stop words
            elif token_lower not in self.stop_words:
                result.append(token)
        
        return result
    
    def lemmatize_tokens(self, tokens: List[str]) -> List[str]:
        """
        Lemmatize tokens to their base form
        
        Args:
            tokens: List of word tokens
            
        Returns:
            List of lemmatized tokens
        """
        return [self.lemmatizer.lemmatize(token) for token in tokens]
    
    def get_pos_tags(self, tokens: List[str]) -> List[Tuple[str, str]]:
        """
        Get part-of-speech tags for tokens
        
        Args:
            tokens: List of word tokens
            
        Returns:
            List of (token, POS tag) tuples
        """
        return pos_tag(tokens)
    
    def extract_noun_phrases(self, text: str) -> List[str]:
        """
        Extract noun phrases from text
        
        Args:
            text: Input text
            
        Returns:
            List of noun phrases
        """
        tokens = self.tokenize_words(text)
        pos_tags = self.get_pos_tags(tokens)
        
        # Simple noun phrase pattern: (Adjective)* Noun+
        noun_phrases = []
        current_phrase = []
        
        for word, tag in pos_tags:
            if tag.startswith('NN') or tag.startswith('JJ'):
                current_phrase.append(word)
            else:
                if current_phrase:
                    if len(current_phrase) > 1 or any(tag.startswith('NN') for _, tag in self.get_pos_tags(current_phrase)):
                        noun_phrases.append(' '.join(current_phrase))
                    current_phrase = []
        
        if current_phrase:
            noun_phrases.append(' '.join(current_phrase))
        
        return noun_phrases
    
    def extract_named_entities(self, text: str) -> Dict[str, List[str]]:
        """
        Extract named entities from text using NLTK
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of entity types to entity values
        """
        tokens = self.tokenize_words(text)
        pos_tags = self.get_pos_tags(tokens)
        tree = ne_chunk(pos_tags)
        
        entities = {
            'PERSON': [],
            'ORGANIZATION': [],
            'GPE': [],  # Geopolitical Entity
            'FACILITY': [],
            'PRODUCT': [],
            'OTHER': []
        }
        
        for subtree in tree:
            if hasattr(subtree, 'label'):
                entity_type = subtree.label()
                entity_text = ' '.join(word for word, tag in subtree)
                
                if entity_type in entities:
                    entities[entity_type].append(entity_text)
                else:
                    entities['OTHER'].append(entity_text)
        
        return {k: v for k, v in entities.items() if v}
    
    def preprocess(self, text: str) -> Dict[str, Any]:
        """
        Full preprocessing pipeline
        
        Args:
            text: Raw input text
            
        Returns:
            Dictionary with preprocessed data
        """
        # Clean text
        cleaned = self.clean_text(text)
        
        # Sentence tokenization
        sentences = self.tokenize_sentences(cleaned)
        
        # Word tokenization
        tokens = self.tokenize_words(cleaned)
        
        # Apply preprocessing options
        processed_tokens = tokens.copy()
        
        if self.lowercase:
            processed_tokens = [t.lower() for t in processed_tokens]
        
        if self.remove_punctuation:
            processed_tokens = [t for t in processed_tokens if t not in string.punctuation]
        
        if self.remove_stopwords:
            processed_tokens = self.remove_stop_words(processed_tokens)
        
        if self.lemmatize:
            processed_tokens = self.lemmatize_tokens(processed_tokens)
        
        # Extract additional features
        pos_tags = self.get_pos_tags(tokens)
        noun_phrases = self.extract_noun_phrases(cleaned)
        named_entities = self.extract_named_entities(cleaned)
        
        # Extract technical identifiers from original text
        cve_ids = self.cve_pattern.findall(text)
        cwe_ids = self.cwe_pattern.findall(text)
        versions = self.version_pattern.findall(text)
        
        return {
            'original_text': text,
            'cleaned_text': cleaned,
            'sentences': sentences,
            'tokens': tokens,
            'processed_tokens': processed_tokens,
            'pos_tags': pos_tags,
            'noun_phrases': noun_phrases,
            'named_entities': named_entities,
            'cve_ids': cve_ids,
            'cwe_ids': cwe_ids,
            'versions': versions,
            'token_count': len(tokens),
            'sentence_count': len(sentences)
        }
    
    def preprocess_batch(self, texts: List[str]) -> List[Dict[str, Any]]:
        """
        Preprocess multiple texts
        
        Args:
            texts: List of input texts
            
        Returns:
            List of preprocessed data dictionaries
        """
        return [self.preprocess(text) for text in texts]


class CVETextExtractor:
    """
    Extract structured text components from CVE data
    """
    
    def __init__(self):
        self.preprocessor = TextPreprocessor(
            remove_stopwords=False,  # Keep all words for context
            lemmatize=False,
            preserve_technical_terms=True
        )
    
    def extract_attack_description(self, description: str) -> Dict[str, str]:
        """
        Extract attack-related information from description
        
        Args:
            description: CVE description text
            
        Returns:
            Dictionary with attack description components
        """
        sentences = self.preprocessor.tokenize_sentences(description)
        
        attack_info = {
            'vulnerability_type': '',
            'attack_method': '',
            'impact': '',
            'conditions': ''
        }
        
        # Pattern-based extraction
        vuln_patterns = [
            r'(buffer overflow|stack overflow|heap overflow)',
            r'(SQL injection|command injection|code injection|XSS|cross-site scripting)',
            r'(remote code execution|arbitrary code execution)',
            r'(denial of service|DoS)',
            r'(privilege escalation|elevation of privilege)',
            r'(information disclosure|data leak)',
            r'(authentication bypass|authorization bypass)',
            r'(path traversal|directory traversal)',
            r'(use.after.free|double.free|memory corruption)'
        ]
        
        for pattern in vuln_patterns:
            match = re.search(pattern, description, re.IGNORECASE)
            if match:
                attack_info['vulnerability_type'] = match.group(0)
                break
        
        # Extract impact statements
        impact_patterns = [
            r'allows? (?:an? )?(?:remote |local )?(?:attacker|user|adversary)?\s*to\s+([^\.]+)',
            r'could (?:allow|enable|result in)\s+([^\.]+)',
            r'leads? to\s+([^\.]+)',
            r'results? in\s+([^\.]+)'
        ]
        
        for pattern in impact_patterns:
            match = re.search(pattern, description, re.IGNORECASE)
            if match:
                attack_info['impact'] = match.group(1).strip()
                break
        
        # Extract conditions/prerequisites
        condition_patterns = [
            r'(?:requires?|needs?|must have)\s+([^\.]+)',
            r'(?:when|if)\s+([^\.]+)',
            r'(?:via|through|using)\s+([^\.]+)'
        ]
        
        for pattern in condition_patterns:
            match = re.search(pattern, description, re.IGNORECASE)
            if match:
                attack_info['conditions'] = match.group(1).strip()
                break
        
        return attack_info
    
    def extract_product_info(self, cpe_list: List[Dict]) -> List[Dict[str, str]]:
        """
        Parse CPE strings to extract product information
        
        Args:
            cpe_list: List of CPE dictionaries
            
        Returns:
            List of product information dictionaries
        """
        products = []
        
        for cpe_data in cpe_list:
            cpe_string = cpe_data.get('cpe', '')
            
            # Parse CPE 2.3 format: cpe:2.3:part:vendor:product:version:...
            parts = cpe_string.split(':')
            
            if len(parts) >= 5:
                product_info = {
                    'cpe': cpe_string,
                    'part': self._cpe_part_to_name(parts[2]) if len(parts) > 2 else '',
                    'vendor': parts[3].replace('_', ' ') if len(parts) > 3 else '',
                    'product': parts[4].replace('_', ' ') if len(parts) > 4 else '',
                    'version': parts[5] if len(parts) > 5 and parts[5] != '*' else 'All versions',
                    'version_start': cpe_data.get('version_start', ''),
                    'version_end': cpe_data.get('version_end', '')
                }
                products.append(product_info)
        
        return products
    
    def _cpe_part_to_name(self, part: str) -> str:
        """Convert CPE part code to human-readable name"""
        parts_map = {
            'a': 'Application',
            'o': 'Operating System',
            'h': 'Hardware'
        }
        return parts_map.get(part, part)


if __name__ == "__main__":
    # Example usage
    preprocessor = TextPreprocessor()
    
    sample_text = """
    Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, 
    and 2.3.1) JNDI features used in configuration, log messages, and parameters do not 
    protect against attacker controlled LDAP and other JNDI related endpoints. An attacker 
    who can control log messages or log message parameters can execute arbitrary code loaded 
    from LDAP servers when message lookup substitution is enabled.
    """
    
    print("="*60)
    print("Text Preprocessing Example")
    print("="*60)
    
    result = preprocessor.preprocess(sample_text)
    
    print(f"\nOriginal text length: {len(sample_text)}")
    print(f"Cleaned text length: {len(result['cleaned_text'])}")
    print(f"Number of sentences: {result['sentence_count']}")
    print(f"Number of tokens: {result['token_count']}")
    print(f"\nProcessed tokens (first 20): {result['processed_tokens'][:20]}")
    print(f"\nNoun phrases: {result['noun_phrases'][:10]}")
    print(f"\nVersions found: {result['versions']}")
    
    # Test attack extraction
    extractor = CVETextExtractor()
    attack_info = extractor.extract_attack_description(sample_text)
    print(f"\nAttack Info:")
    print(f"  Vulnerability Type: {attack_info['vulnerability_type']}")
    print(f"  Impact: {attack_info['impact']}")
    print(f"  Conditions: {attack_info['conditions']}")

