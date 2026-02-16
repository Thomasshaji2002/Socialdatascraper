import requests
from bs4 import BeautifulSoup
import re
import argparse
import spacy
import sys
import json
from datetime import datetime

# Load Spacy model
try:
    nlp = spacy.load("en_core_web_sm")
except OSError:
    print("Spacy model 'en_core_web_sm' not found. Please run: python -m spacy download en_core_web_sm")
    sys.exit(1)

# List of sensitive keywords to look for (case-insensitive)
SENSITIVE_KEYWORDS = [
    "confidential",
    "proprietary",
    "internal use only",
    "password",
    "credential",
    "private key",
    "ssn",
    "credit card"
]

# PII Regex Patterns
PII_PATTERNS = {
    "Email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "Phone (US format)": r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b",
    # Basic Credit Card (13-16 digits, simple check)
    "Possible Credit Card": r"\b(?:\d[ -]*?){13,16}\b" 
}

def get_text_from_url(url):
    """
    Fetches the content from the URL and extracts text using BeautifulSoup.
    Handles local file paths if they start with 'file://' or just a path.
    """
    try:
        if url.startswith("http"):
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            html_content = response.text
        else:
            # Handle local files
            path = url.replace("file://", "") if url.startswith("file://") else url
            with open(path, "r", encoding="utf-8") as f:
                html_content = f.read()
                
        soup = BeautifulSoup(html_content, "html.parser")
        
        # Remove script and style elements
        for script in soup(["script", "style"]):
            script.extract()
            
        text = soup.get_text(separator=" ")
        
        # Clean up whitespace
        lines = (line.strip() for line in text.splitlines())
        chunks = (phrase.strip() for line in lines for phrase in line.split("  "))
        text = '\n'.join(chunk for chunk in chunks if chunk)
        
        return text
        
    except Exception as e:
        print(f"Error fetching/parsing URL: {e}")
        return None

def find_sensitive_data(text):
    """
    Searches for sensitive keywords, PII patterns, and Named Entities.
    """
    results = {
        "Keywords": [],
        "PII": {},
        "Entities": {}
    }

    # 1. Keywords
    lower_text = text.lower()
    for keyword in SENSITIVE_KEYWORDS:
        if keyword.lower() in lower_text:
            results["Keywords"].append(keyword)

    # 2. PII Regex
    for name, pattern in PII_PATTERNS.items():
        matches = re.findall(pattern, text)
        if matches:
            # Filter out some false positives for CCs if needed, or just list unique
            results["PII"][name] = list(set(matches))

    # 3. Named Entities (Spacy)
    doc = nlp(text)
    relevant_labels = ["ORG", "PERSON", "GPE"]
    for ent in doc.ents:
        if ent.label_ in relevant_labels:
            if ent.label_ not in results["Entities"]:
                results["Entities"][ent.label_] = []
            results["Entities"][ent.label_].append(ent.text)
    
    # Deduplicate entities
    for label in results["Entities"]:
        results["Entities"][label] = list(set(results["Entities"][label]))

    return results

def calculate_risk_level(data):
    """
    Calculates a Risk Level (LOW, MEDIUM, HIGH, CRITICAL) based on findings.
    """
    # Critical keywords/patterns
    critical_keywords = ["password", "private key", "ssn", "credit card", "credential"]
    
    # Check for Critical
    for kw in data["Keywords"]:
        if kw in critical_keywords:
            return "CRITICAL"
    if "Possible Credit Card" in data["PII"]:
        return "CRITICAL"

    # Check for High (PII + Confidential markers)
    has_pii = bool(data["PII"])
    has_confidential = "confidential" in data["Keywords"] or "proprietary" in data["Keywords"] or "internal use only" in data["Keywords"]
    
    if has_pii and has_confidential:
        return "HIGH"
    
    # Check for Medium (Any PII or Any Keyword)
    if has_pii or data["Keywords"]:
        return "MEDIUM"

    return "LOW"

def main():
    parser = argparse.ArgumentParser(description="Scrape a URL/file for sensitive keywords and PII.")
    parser.add_argument("url", help="URL or local file path to scrape")
    parser.add_argument("--output", help="Path to save JSON report")
    args = parser.parse_args()

    print(f"Scanning: {args.url} ...")
    text = get_text_from_url(args.url)
    
    if text:
        data = find_sensitive_data(text)
        risk_level = calculate_risk_level(data)
        
        # Console Output
        print(f"\n[+] RISK LEVEL: {risk_level}")
        
        found_something = False
        
        if data["Keywords"]:
            print("\n[!] SENSITIVE KEYWORDS FOUND:")
            for val in data["Keywords"]:
                print(f" - {val}")
            found_something = True

        if data["PII"]:
             print("\n[!] PII DETECTED:")
             for category, vals in data["PII"].items():
                 print(f" - {category}: {', '.join(vals)}")
             found_something = True
        
        if data["Entities"]:
            print("\n[i] RELEVANT ENTITIES (Spacy):")
            for label, vals in data["Entities"].items():
                print(f" - {label}: {', '.join(vals)}")
            found_something = True

        if not found_something:
            print("\n[+] No sensitive info found.")
            
        # JSON Export
        if args.output:
            report = {
                "url": args.url,
                "timestamp": datetime.now().isoformat(),
                "risk_level": risk_level,
                "findings": data
            }
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=4)
                print(f"\n[+] Report saved to: {args.output}")
            except Exception as e:
                print(f"\n[!] Error saving report: {e}")

    else:
        print("Failed to extract text.")

if __name__ == "__main__":
    main()
