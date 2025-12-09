#!/usr/bin/env python3
"""
NIST NVD Information Extraction System - Main Entry Point

This system extracts structured security information from the NIST National
Vulnerability Database using NLP techniques.

Usage:
    python main.py                          # Interactive mode
    python main.py --cve CVE-2021-44228     # Extract specific CVE
    python main.py --keyword "buffer overflow" --max 10  # Search by keyword
    python main.py --recent 7 --max 20      # Recent CVEs (last 7 days)
    python main.py --severity CRITICAL      # Filter by severity
    python main.py --web                    # Start Streamlit web interface
    
    # Or run Streamlit directly:
    streamlit run streamlit_app.py
"""
import argparse
import sys
import json
from typing import Optional

from information_extractor import NISTInformationExtractor


def interactive_mode(extractor: NISTInformationExtractor):
    """Run the extractor in interactive mode"""
    print("\n" + "="*60)
    print("🔒 NIST NVD Information Extraction System")
    print("="*60)
    print("\nWelcome! This system extracts security information from the")
    print("NIST National Vulnerability Database using NLP techniques.")
    print("\nCommands:")
    print("  1. Extract specific CVE by ID")
    print("  2. Search CVEs by keyword")
    print("  3. Get recent CVEs")
    print("  4. Filter by severity level")
    print("  5. Start web interface")
    print("  6. Exit")
    print("-"*60)
    
    while True:
        try:
            choice = input("\nSelect option (1-6): ").strip()
            
            if choice == '1':
                cve_id = input("Enter CVE ID (e.g., CVE-2021-44228): ").strip().upper()
                if not cve_id.startswith("CVE-"):
                    cve_id = f"CVE-{cve_id}"
                
                result = extractor.extract_by_cve_id(cve_id)
                if result:
                    print(extractor.format_extraction_display(result))
                    
                    save = input("\nSave results? (y/n): ").strip().lower()
                    if save == 'y':
                        filename = f"{cve_id.replace('-', '_').lower()}_extraction"
                        extractor.save_results(result, filename)
            
            elif choice == '2':
                keyword = input("Enter search keyword: ").strip()
                max_results = input("Maximum results (default 5): ").strip()
                max_results = int(max_results) if max_results else 5
                
                results = extractor.extract_by_keyword(keyword, max_results)
                for res in results:
                    print(extractor.format_extraction_display(res))
                
                if results:
                    summary = extractor.generate_summary_report(results)
                    print("\n📊 Summary:")
                    print(f"   Total: {summary['total_cves']} CVEs")
                    print(f"   Severities: {summary['severity_distribution']}")
                    
                    save = input("\nSave results? (y/n): ").strip().lower()
                    if save == 'y':
                        filename = f"{keyword.replace(' ', '_').lower()}_search"
                        extractor.save_results(results, filename)
                        extractor.save_results(summary, f"{filename}_summary")
            
            elif choice == '3':
                days = input("Days to look back (default 7): ").strip()
                days = int(days) if days else 7
                max_results = input("Maximum results (default 10): ").strip()
                max_results = int(max_results) if max_results else 10
                
                results = extractor.extract_recent(days, max_results)
                for res in results:
                    print(extractor.format_extraction_display(res))
                
                if results:
                    summary = extractor.generate_summary_report(results)
                    print(f"\n📊 Summary: {summary['total_cves']} CVEs from last {days} days")
                    print(f"   Severities: {summary['severity_distribution']}")
            
            elif choice == '4':
                print("Severity levels: LOW, MEDIUM, HIGH, CRITICAL")
                severity = input("Enter severity level: ").strip().upper()
                max_results = input("Maximum results (default 5): ").strip()
                max_results = int(max_results) if max_results else 5
                
                results = extractor.extract_by_severity(severity, max_results)
                for res in results:
                    print(extractor.format_extraction_display(res))
            
            elif choice == '5':
                print("\nStarting web interface...")
                start_web_server()
                break
            
            elif choice == '6':
                print("\nGoodbye! 👋")
                break
            
            else:
                print("Invalid option. Please enter 1-6.")
        
        except KeyboardInterrupt:
            print("\n\nInterrupted. Goodbye! 👋")
            break
        except Exception as e:
            print(f"\nError: {e}")
            print("Please try again.")


def start_web_server():
    """Start the Streamlit web server"""
    import subprocess
    import sys
    
    print("\n🌐 Starting Streamlit web interface...")
    print("   The browser should open automatically.")
    print("   If not, navigate to http://localhost:8501")
    print("   Press Ctrl+C to stop\n")
    
    try:
        subprocess.run([
            sys.executable, "-m", "streamlit", "run", 
            "streamlit_app.py",
            "--server.headless", "true",
            "--browser.gatherUsageStats", "false"
        ])
    except KeyboardInterrupt:
        print("\n✓ Server stopped.")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="NIST NVD Information Extraction System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                            Interactive mode
  python main.py --cve CVE-2021-44228       Extract specific CVE
  python main.py --keyword "SQL injection"  Search by keyword
  python main.py --recent 7 --max 10        Recent CVEs (last 7 days)
  python main.py --severity CRITICAL        Filter by severity
  python main.py --web                      Start web interface
        """
    )
    
    parser.add_argument('--cve', type=str, help='Specific CVE ID to extract')
    parser.add_argument('--keyword', type=str, help='Keyword to search for')
    parser.add_argument('--recent', type=int, help='Get CVEs from last N days')
    parser.add_argument('--severity', type=str, choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                        help='Filter by CVSS severity')
    parser.add_argument('--max', type=int, default=10, help='Maximum results (default: 10)')
    parser.add_argument('--output', type=str, help='Output filename (without extension)')
    parser.add_argument('--format', type=str, choices=['json', 'txt'], default='json',
                        help='Output format (default: json)')
    parser.add_argument('--web', action='store_true', help='Start web interface')
    parser.add_argument('--api-key', type=str, help='NIST API key for increased rate limits')
    
    args = parser.parse_args()
    
    # Start web interface if requested
    if args.web:
        start_web_server()
        return
    
    # Initialize extractor
    extractor = NISTInformationExtractor(api_key=args.api_key)
    
    # If no specific action, run interactive mode
    if not any([args.cve, args.keyword, args.recent, args.severity]):
        interactive_mode(extractor)
        return
    
    results = None
    output_name = args.output
    
    # Process based on arguments
    if args.cve:
        cve_id = args.cve.upper()
        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"
        
        results = extractor.extract_by_cve_id(cve_id)
        if results:
            print(extractor.format_extraction_display(results))
            output_name = output_name or f"{cve_id.replace('-', '_').lower()}_extraction"
    
    elif args.keyword:
        results = extractor.extract_by_keyword(args.keyword, args.max)
        if results:
            for res in results:
                print(extractor.format_extraction_display(res))
            
            summary = extractor.generate_summary_report(results)
            print("\n📊 Summary Report:")
            print(f"   Total CVEs: {summary['total_cves']}")
            print(f"   Severities: {summary['severity_distribution']}")
            
            output_name = output_name or f"{args.keyword.replace(' ', '_').lower()}_search"
    
    elif args.recent:
        results = extractor.extract_recent(args.recent, args.max)
        if results:
            for res in results:
                print(extractor.format_extraction_display(res))
            
            summary = extractor.generate_summary_report(results)
            print(f"\n📊 {summary['total_cves']} CVEs from last {args.recent} days")
            
            output_name = output_name or f"recent_{args.recent}d_cves"
    
    elif args.severity:
        results = extractor.extract_by_severity(args.severity, args.max)
        if results:
            for res in results:
                print(extractor.format_extraction_display(res))
            
            output_name = output_name or f"{args.severity.lower()}_severity_cves"
    
    # Save results if specified
    if results and output_name:
        extractor.save_results(results, output_name, args.format)


if __name__ == "__main__":
    main()

