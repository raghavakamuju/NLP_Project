"""
NIST NVD Information Extraction System - Streamlit UI
A modern, interactive interface for exploring CVE data using NLP
"""
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import json
import os
import sys

# Add current directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from information_extractor import NISTInformationExtractor
import config

# Page configuration
st.set_page_config(
    page_title="NIST NVD Extractor",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for light theme
st.markdown("""
<style>
    /* Import fonts */
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Poppins:wght@400;500;600;700&family=Inter:wght@400;500;600;700&display=swap');
    
    /* Main theme - White */
    .stApp {
        background: #ffffff;
    }
    
    /* Headers */
    h1, h2, h3 {
        font-family: 'Poppins', sans-serif !important;
        color: #0f172a !important;
    }
    
    .main-title {
        font-family: 'Poppins', sans-serif;
        font-size: 2.5rem;
        font-weight: 700;
        background: linear-gradient(135deg, #0ea5e9, #8b5cf6);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        text-align: center;
        margin-bottom: 0.5rem;
    }
    
    .subtitle {
        font-family: 'Inter', sans-serif;
        color: #64748b;
        text-align: center;
        font-size: 1.1rem;
        margin-bottom: 2rem;
    }
    
    /* Cards */
    .cve-card {
        background: linear-gradient(145deg, #ffffff 0%, #f8fafc 100%);
        border: 1px solid #e2e8f0;
        border-radius: 16px;
        padding: 1.5rem;
        margin-bottom: 1rem;
        box-shadow: 0 4px 20px -5px rgba(0, 0, 0, 0.1);
    }
    
    .cve-card:hover {
        border-color: #0ea5e9;
        box-shadow: 0 8px 30px -5px rgba(14, 165, 233, 0.2);
    }
    
    .cve-id {
        font-family: 'JetBrains Mono', monospace;
        font-size: 1.4rem;
        color: #0ea5e9;
        font-weight: 600;
    }
    
    /* Severity badges */
    .severity-critical {
        background: rgba(239, 68, 68, 0.1);
        color: #dc2626;
        border: 1px solid #dc2626;
        padding: 0.4rem 1rem;
        border-radius: 8px;
        font-weight: 600;
    }
    
    .severity-high {
        background: rgba(245, 158, 11, 0.1);
        color: #d97706;
        border: 1px solid #d97706;
        padding: 0.4rem 1rem;
        border-radius: 8px;
        font-weight: 600;
    }
    
    .severity-medium {
        background: rgba(59, 130, 246, 0.1);
        color: #2563eb;
        border: 1px solid #2563eb;
        padding: 0.4rem 1rem;
        border-radius: 8px;
        font-weight: 600;
    }
    
    .severity-low {
        background: rgba(34, 197, 94, 0.1);
        color: #16a34a;
        border: 1px solid #16a34a;
        padding: 0.4rem 1rem;
        border-radius: 8px;
        font-weight: 600;
    }
    
    /* Info blocks */
    .info-block {
        background: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 12px;
        padding: 1rem;
        margin: 0.5rem 0;
    }
    
    .info-block h4 {
        color: #0ea5e9;
        font-family: 'Inter', sans-serif;
        font-size: 1rem;
        margin-bottom: 0.5rem;
    }
    
    /* Tags */
    .tag {
        display: inline-block;
        background: #e0f2fe;
        color: #0369a1;
        padding: 0.25rem 0.75rem;
        border-radius: 6px;
        font-size: 0.85rem;
        margin: 0.2rem;
    }
    
    /* Metrics */
    .metric-card {
        background: linear-gradient(145deg, #ffffff 0%, #f8fafc 100%);
        border: 1px solid #e2e8f0;
        border-radius: 12px;
        padding: 1.5rem;
        text-align: center;
        box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
    }
    
    .metric-value {
        font-family: 'Poppins', sans-serif;
        font-size: 2rem;
        font-weight: 700;
        background: linear-gradient(135deg, #0ea5e9, #8b5cf6);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    
    .metric-label {
        color: #64748b;
        font-size: 0.9rem;
        margin-top: 0.5rem;
    }
    
    /* Sidebar */
    [data-testid="stSidebar"] {
        background: #f8fafc;
    }
    
    [data-testid="stSidebar"] .stRadio label {
        color: #334155;
    }
    
    /* Buttons */
    .stButton > button {
        background: linear-gradient(135deg, #0ea5e9, #8b5cf6);
        color: #ffffff;
        border: none;
        border-radius: 12px;
        padding: 0.75rem 2rem;
        font-weight: 600;
        font-family: 'Inter', sans-serif;
        transition: all 0.3s ease;
    }
    
    .stButton > button:hover {
        box-shadow: 0 8px 24px rgba(14, 165, 233, 0.3);
        transform: translateY(-2px);
    }
    
    /* Input fields */
    .stTextInput > div > div > input {
        background: #ffffff;
        border: 2px solid #e2e8f0;
        border-radius: 12px;
        color: #0f172a;
        font-family: 'JetBrains Mono', monospace;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #0ea5e9;
        box-shadow: 0 0 0 4px rgba(14, 165, 233, 0.1);
    }
    
    /* Select boxes */
    .stSelectbox > div > div {
        background: #ffffff;
        border: 2px solid #e2e8f0;
        border-radius: 12px;
    }
    
    /* Number input */
    .stNumberInput > div > div > input {
        background: #ffffff;
        border: 2px solid #e2e8f0;
        border-radius: 12px;
        color: #0f172a;
    }
    
    /* Expanders */
    .streamlit-expanderHeader {
        background: #f8fafc;
        border-radius: 12px;
        color: #0ea5e9;
    }
    
    /* Dataframe */
    .stDataFrame {
        border-radius: 12px;
        overflow: hidden;
    }
    
    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    
    .stTabs [data-baseweb="tab"] {
        background: #f1f5f9;
        border-radius: 12px;
        color: #64748b;
        padding: 0.75rem 1.5rem;
    }
    
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, #0ea5e9, #8b5cf6);
        color: #ffffff;
    }
    
    /* Divider */
    hr {
        border-color: #e2e8f0;
    }
    
    /* JSON display */
    .stJson {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 12px;
    }
    
    /* Text colors for light theme */
    p, span, li {
        color: #334155;
    }
    
    /* Make sure markdown text is visible */
    .stMarkdown {
        color: #334155;
    }
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def get_extractor():
    """Initialize and cache the extractor"""
    return NISTInformationExtractor()


def get_severity_color(severity):
    """Get color for severity level"""
    colors = {
        'CRITICAL': '#dc2626',
        'HIGH': '#d97706',
        'MEDIUM': '#2563eb',
        'LOW': '#16a34a',
        'UNKNOWN': '#64748b'
    }
    return colors.get(severity, colors['UNKNOWN'])


def get_severity_badge(severity):
    """Generate HTML for severity badge"""
    severity = severity or 'UNKNOWN'
    return f'<span class="severity-{severity.lower()}">{severity}</span>'


def render_cve_card(extraction):
    """Render a CVE extraction as a card"""
    metadata = extraction.get('metadata', {})
    cvss = extraction.get('cvss_analysis', {})
    desc = extraction.get('description', {}).get('original', 'No description available')
    
    cve_id = metadata.get('cve_id', 'Unknown')
    severity = cvss.get('severity', 'UNKNOWN')
    score = cvss.get('score', 'N/A')
    
    # Card header
    col1, col2, col3 = st.columns([3, 1, 1])
    with col1:
        st.markdown(f'<span class="cve-id">{cve_id}</span>', unsafe_allow_html=True)
    with col2:
        st.markdown(get_severity_badge(severity), unsafe_allow_html=True)
    with col3:
        st.metric("CVSS", score)
    
    # Description
    st.markdown(f"**Description:** {desc[:500]}{'...' if len(desc) > 500 else ''}")
    
    # Details in columns
    col1, col2 = st.columns(2)
    
    with col1:
        # Environments/OS
        st.markdown("#### 🖥️ Environments / OS")
        envs = extraction.get('environments_and_os', {}).get('detected', {})
        if envs:
            tags = []
            for cat, items in envs.items():
                for item in items:
                    tags.append(f'<span class="tag">{item}</span>')
            st.markdown(' '.join(tags), unsafe_allow_html=True)
        else:
            st.markdown("*No specific OS detected*")
        
        # Attack Vectors
        st.markdown("#### 🎯 Attack Vectors")
        attack = extraction.get('attack_vectors', {})
        cvss_attack = attack.get('from_cvss', {})
        if cvss_attack.get('vector'):
            st.markdown(f"**Vector:** {cvss_attack['vector']}")
        if cvss_attack.get('complexity'):
            st.markdown(f"**Complexity:** {cvss_attack['complexity']}")
        if attack.get('summary'):
            st.info(attack['summary'])
    
    with col2:
        # Prerequisites
        st.markdown("#### 🔐 Prerequisites")
        prereqs = extraction.get('prerequisites', {})
        cvss_prereq = prereqs.get('from_cvss', {})
        if cvss_prereq.get('privileges_required'):
            st.markdown(f"**Privileges Required:** {cvss_prereq['privileges_required']}")
        if cvss_prereq.get('user_interaction'):
            st.markdown(f"**User Interaction:** {cvss_prereq['user_interaction']}")
        if prereqs.get('summary'):
            st.info(prereqs['summary'])
        
        # Potential Outputs
        st.markdown("#### ⚠️ Potential Impacts")
        outputs = extraction.get('potential_outputs', {})
        cvss_impact = outputs.get('from_cvss', {})
        cols = st.columns(3)
        with cols[0]:
            if cvss_impact.get('confidentiality_impact'):
                st.markdown(f"**C:** {cvss_impact['confidentiality_impact']}")
        with cols[1]:
            if cvss_impact.get('integrity_impact'):
                st.markdown(f"**I:** {cvss_impact['integrity_impact']}")
        with cols[2]:
            if cvss_impact.get('availability_impact'):
                st.markdown(f"**A:** {cvss_impact['availability_impact']}")
    
    # Expandable details
    with st.expander("📋 View Full Details"):
        tab1, tab2, tab3, tab4 = st.tabs(["Vulnerability Types", "Affected Products", "Risk Analysis", "Raw JSON"])
        
        with tab1:
            vuln_types = extraction.get('vulnerability_types', {})
            cwes = vuln_types.get('from_cwe', [])
            if cwes:
                st.markdown("**CWE IDs:**")
                for cwe in cwes:
                    st.markdown(f"- {cwe}")
            
            desc_vuln = vuln_types.get('from_description', {})
            if desc_vuln:
                st.markdown("**Detected Types:**")
                for cat in desc_vuln.keys():
                    st.markdown(f"- {cat}")
        
        with tab2:
            products = extraction.get('affected_products', [])
            if products:
                df = pd.DataFrame(products)
                st.dataframe(df, use_container_width=True)
            else:
                st.markdown("*No product information available*")
        
        with tab3:
            if cvss.get('risk_summary'):
                st.warning(cvss['risk_summary'])
            
            st.markdown("**CVSS Metrics:**")
            metrics = cvss.get('metrics_analysis', {})
            for metric, data in metrics.items():
                if isinstance(data, dict):
                    st.markdown(f"- **{metric}:** {data.get('value', 'N/A')} - {data.get('description', '')[:100]}")
        
        with tab4:
            st.json(extraction)
    
    st.markdown("---")


def render_summary_metrics(summary):
    """Render summary metrics"""
    cols = st.columns(5)
    
    with cols[0]:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-value">{summary.get('total_cves', 0)}</div>
            <div class="metric-label">Total CVEs</div>
        </div>
        """, unsafe_allow_html=True)
    
    sev = summary.get('severity_distribution', {})
    
    with cols[1]:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-value" style="-webkit-text-fill-color: #dc2626;">{sev.get('CRITICAL', 0)}</div>
            <div class="metric-label">Critical</div>
        </div>
        """, unsafe_allow_html=True)
    
    with cols[2]:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-value" style="-webkit-text-fill-color: #d97706;">{sev.get('HIGH', 0)}</div>
            <div class="metric-label">High</div>
        </div>
        """, unsafe_allow_html=True)
    
    with cols[3]:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-value" style="-webkit-text-fill-color: #2563eb;">{sev.get('MEDIUM', 0)}</div>
            <div class="metric-label">Medium</div>
        </div>
        """, unsafe_allow_html=True)
    
    with cols[4]:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-value" style="-webkit-text-fill-color: #16a34a;">{sev.get('LOW', 0)}</div>
            <div class="metric-label">Low</div>
        </div>
        """, unsafe_allow_html=True)


def render_charts(summary, extractions):
    """Render visualization charts"""
    col1, col2 = st.columns(2)
    
    with col1:
        # Severity distribution pie chart
        sev = summary.get('severity_distribution', {})
        if sev:
            fig = go.Figure(data=[go.Pie(
                labels=list(sev.keys()),
                values=list(sev.values()),
                hole=0.4,
                marker=dict(colors=['#dc2626', '#d97706', '#2563eb', '#16a34a']),
                textinfo='label+percent',
                textfont=dict(color='#334155')
            )])
            fig.update_layout(
                title="Severity Distribution",
                paper_bgcolor='rgba(255,255,255,0)',
                plot_bgcolor='rgba(255,255,255,0)',
                font=dict(color='#334155'),
                showlegend=False
            )
            st.plotly_chart(fig, use_container_width=True)
    
    with col2:
        # Attack vectors bar chart
        attack_vectors = summary.get('attack_vectors', {})
        if attack_vectors:
            fig = go.Figure(data=[go.Bar(
                x=list(attack_vectors.keys()),
                y=list(attack_vectors.values()),
                marker=dict(
                    color=['#0ea5e9', '#8b5cf6', '#f59e0b', '#10b981'],
                    line=dict(width=0)
                )
            )])
            fig.update_layout(
                title="Attack Vectors",
                paper_bgcolor='rgba(255,255,255,0)',
                plot_bgcolor='rgba(255,255,255,0)',
                font=dict(color='#334155'),
                xaxis=dict(gridcolor='#e2e8f0'),
                yaxis=dict(gridcolor='#e2e8f0')
            )
            st.plotly_chart(fig, use_container_width=True)
    
    # Vulnerability types horizontal bar
    vuln_types = summary.get('vulnerability_types', {})
    if vuln_types and len(vuln_types) > 0:
        st.markdown("### Vulnerability Types Distribution")
        df = pd.DataFrame({
            'Type': list(vuln_types.keys())[:10],
            'Count': list(vuln_types.values())[:10]
        })
        fig = px.bar(df, y='Type', x='Count', orientation='h',
                     color='Count', color_continuous_scale=['#0ea5e9', '#8b5cf6'])
        fig.update_layout(
            paper_bgcolor='rgba(255,255,255,0)',
            plot_bgcolor='rgba(255,255,255,0)',
            font=dict(color='#334155'),
            xaxis=dict(gridcolor='#e2e8f0'),
            yaxis=dict(gridcolor='#e2e8f0'),
            coloraxis_showscale=False
        )
        st.plotly_chart(fig, use_container_width=True)


def main():
    """Main application"""
    # Header
    st.markdown('<h1 class="main-title">🔒 NIST NVD Information Extractor</h1>', unsafe_allow_html=True)
    st.markdown('<p class="subtitle">Extract structured security information from the National Vulnerability Database using NLP</p>', unsafe_allow_html=True)
    
    # Initialize extractor
    try:
        extractor = get_extractor()
    except Exception as e:
        st.error(f"Failed to initialize extractor: {e}")
        return
    
    # Sidebar
    with st.sidebar:
        st.markdown("## 🔍 Search Options")
        
        search_type = st.radio(
            "Search Type",
            ["🎯 Single CVE", "🔎 Keyword Search", "📅 Recent CVEs", "⚡ By Severity"],
            label_visibility="collapsed"
        )
        
        st.markdown("---")
        
        if "Single CVE" in search_type:
            st.markdown("### CVE Lookup")
            cve_id = st.text_input(
                "CVE ID",
                placeholder="CVE-2021-44228",
                help="Enter a CVE identifier (e.g., CVE-2021-44228)"
            )
            search_btn = st.button("🔍 Extract Information", use_container_width=True)
            
        elif "Keyword" in search_type:
            st.markdown("### Keyword Search")
            keyword = st.text_input(
                "Search Keyword",
                placeholder="SQL injection, buffer overflow...",
                help="Search for vulnerabilities by keyword"
            )
            max_results = st.slider("Max Results", 1, 20, 5)
            search_btn = st.button("🔍 Search CVEs", use_container_width=True)
            
        elif "Recent" in search_type:
            st.markdown("### Recent Vulnerabilities")
            days = st.slider("Days to look back", 1, 30, 7)
            max_results = st.slider("Max Results", 1, 50, 10)
            search_btn = st.button("📅 Fetch Recent", use_container_width=True)
            
        else:  # By Severity
            st.markdown("### Filter by Severity")
            severity = st.selectbox(
                "Severity Level",
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            )
            max_results = st.slider("Max Results", 1, 50, 10)
            search_btn = st.button("⚡ Search", use_container_width=True)
        
        st.markdown("---")
        st.markdown("### ℹ️ About")
        st.markdown("""
        This tool uses **NLP techniques** to extract:
        - 🖥️ Operating Systems/Environments
        - 🎯 Attack Vectors
        - 🔐 Prerequisites
        - ⚠️ Potential Impacts
        - 🐛 Vulnerability Types
        
        Data source: [NIST NVD](https://nvd.nist.gov/)
        """)
    
    # Main content area
    if 'search_btn' in dir() and search_btn:
        with st.spinner("🔄 Fetching and analyzing data..."):
            try:
                results = None
                summary = None
                
                if "Single CVE" in search_type and cve_id:
                    # Normalize CVE ID
                    cve_id = cve_id.upper().strip()
                    if not cve_id.startswith("CVE-"):
                        cve_id = f"CVE-{cve_id}"
                    
                    results = extractor.extract_by_cve_id(cve_id)
                    if results:
                        results = [results]  # Make it a list for consistent handling
                    
                elif "Keyword" in search_type and keyword:
                    results = extractor.extract_by_keyword(keyword, max_results)
                    if results:
                        summary = extractor.generate_summary_report(results)
                    
                elif "Recent" in search_type:
                    results = extractor.extract_recent(days, max_results)
                    if results:
                        summary = extractor.generate_summary_report(results)
                    
                elif "Severity" in search_type:
                    results = extractor.extract_by_severity(severity, max_results)
                    if results:
                        summary = extractor.generate_summary_report(results)
                
                # Display results
                if results:
                    st.success(f"✅ Found {len(results)} result(s)")
                    
                    # Show summary if available
                    if summary and len(results) > 1:
                        st.markdown("## 📊 Summary")
                        render_summary_metrics(summary)
                        
                        st.markdown("### 📈 Visualizations")
                        render_charts(summary, results)
                    
                    # Show individual CVE cards
                    st.markdown("## 🔐 CVE Details")
                    for extraction in results:
                        render_cve_card(extraction)
                    
                    # Download button
                    st.markdown("### 💾 Export Results")
                    col1, col2 = st.columns(2)
                    with col1:
                        st.download_button(
                            "📥 Download as JSON",
                            data=json.dumps(results, indent=2),
                            file_name="nist_extraction_results.json",
                            mime="application/json",
                            use_container_width=True
                        )
                    with col2:
                        if summary:
                            st.download_button(
                                "📊 Download Summary",
                                data=json.dumps(summary, indent=2),
                                file_name="nist_extraction_summary.json",
                                mime="application/json",
                                use_container_width=True
                            )
                else:
                    st.warning("⚠️ No results found. Try a different search.")
                    
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
                st.exception(e)
    
    else:
        # Welcome screen
        st.markdown("""
        ## 👋 Welcome!
        
        Use the **sidebar** to search for vulnerabilities:
        
        - **🎯 Single CVE**: Look up a specific CVE by ID (e.g., CVE-2021-44228)
        - **🔎 Keyword Search**: Search for CVEs by keyword (e.g., "SQL injection")
        - **📅 Recent CVEs**: Get recently published vulnerabilities
        - **⚡ By Severity**: Filter by CVSS severity level
        
        ---
        
        ### 🚀 Quick Examples
        
        Try searching for these famous vulnerabilities:
        - `CVE-2021-44228` - Log4Shell
        - `CVE-2017-5638` - Apache Struts
        - `CVE-2014-0160` - Heartbleed
        - `CVE-2017-0144` - EternalBlue
        """)
        
        # Sample visualization
        st.markdown("### 📊 Sample Severity Distribution")
        sample_data = {'CRITICAL': 15, 'HIGH': 35, 'MEDIUM': 40, 'LOW': 10}
        fig = go.Figure(data=[go.Pie(
            labels=list(sample_data.keys()),
            values=list(sample_data.values()),
            hole=0.4,
            marker=dict(colors=['#dc2626', '#d97706', '#2563eb', '#16a34a']),
            textinfo='label+percent',
            textfont=dict(color='#334155')
        )])
        fig.update_layout(
            paper_bgcolor='rgba(255,255,255,0)',
            plot_bgcolor='rgba(255,255,255,0)',
            font=dict(color='#334155'),
            showlegend=True,
            legend=dict(font=dict(color='#334155'))
        )
        st.plotly_chart(fig, use_container_width=True)


if __name__ == "__main__":
    main()

