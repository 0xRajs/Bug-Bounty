#!/bin/bash

NC='\033[0m'
RED='\033[1;38;5;196m'
GREEN='\033[1;38;5;040m'
ORANGE='\033[1;38;5;202m'
BLUE='\033[1;38;5;012m'
BLUE2='\033[1;38;5;032m'
PINK='\033[1;38;5;013m'
GRAY='\033[1;38;5;004m'
NEW='\033[1;38;5;154m'
YELLOW='\033[1;38;5;214m'
CG='\033[1;38;5;087m'
CP='\033[1;38;5;221m'
CPO='\033[1;38;5;205m'
CN='\033[1;38;5;247m'
CNC='\033[1;38;5;051m'


echo -e "${CNC}$(figlet "...R3cOn ScRipT...")${NC}"



# Recon script for bug bounty
# Usage: ./recon.sh <domain> [-v]
# Example: ./recon.sh example.com -v

# Check for required arguments
if [ -z "$1" ]; then
    echo "Usage: $0 <domain> [-v]"
    echo "Example: $0 example.com -v"
    exit 1
fi

# Variables
TARGET="$1"
VERBOSE=false
[ "$2" = "-v" ] && VERBOSE=true
OUTPUT_DIR="recon/$TARGET"
SECLISTS="/home/raj/Desktop/SecLists"
WORDLIST="$SECLISTS/Discovery/Web-Content/common.txt"  # Small wordlist for fuzzing
TIMESTAMP=$(date +%F_%H-%M-%S)

# Create output directory
mkdir -p "$OUTPUT_DIR/subdomains" "$OUTPUT_DIR/urls" "$OUTPUT_DIR/scans" "$OUTPUT_DIR/screenshots"

# Function to print verbose messages
log() {
    type=$1
    shift
    case $type in
        warn)    COLOR=$ORANGE ;;
        error)   COLOR=$RED ;;
        success) COLOR=$GREEN ;;
        *)       COLOR=$NC ;;   # default (normal color)
    esac

    echo -e "${COLOR}$*${NC}"
}
# Check if tools are installed
check_tool() {
    if ! command -v "$1" &> /dev/null; then
        echo -e ${ORANGE}"Error: $1 is not installed or not in PATH"
        exit 1
    fi
}

# Check required tools
for tool in subfinder assetfinder findomain gau waybackurls waymore httpx nmap whatweb ffuf; do
    check_tool "$tool"
done

# Subdomain Enumeration
log warn "Starting subdomain enumeration..."
subfinder -d "$TARGET" -silent -o "$OUTPUT_DIR/subdomains/subfinder.txt"
assetfinder --subs-only "$TARGET" > "$OUTPUT_DIR/subdomains/assetfinder.txt"
findomain -t "$TARGET" -u "$OUTPUT_DIR/subdomains/findomain.txt"
log success "Completed Subdomain Enumeration..."

# Combine and deduplicate subdomains
cat "$OUTPUT_DIR/subdomains/"*.txt | sort | uniq > "$OUTPUT_DIR/subdomains/all_subdomains.txt"
log success "Subdomains saved to $OUTPUT_DIR/subdomains/all_subdomains.txt"

# Filter live subdomains with httpx
log warn "Checking live subdomains..."
cat "$OUTPUT_DIR/subdomains/all_subdomains.txt" | httprobe | anew "$OUTPUT_DIR/subdomains/live_subdomains.txt"
log success "Live subdomains saved to $OUTPUT_DIR/subdomains/live_subdomains.txt"

# URL Discovery
log warn "Starting URL discovery..."
gau "$TARGET" --subs --threads 10 > "$OUTPUT_DIR/urls/gau.txt"
waybackurls "$TARGET" > "$OUTPUT_DIR/urls/waybackurls.txt"
waymore -i "$TARGET" -mode U -oU "$OUTPUT_DIR/urls/waymore.txt"
log success "URL Discovery Completed.."

# Combine and deduplicate URLs
cat "$OUTPUT_DIR/urls/"*.txt | sort | uniq > "$OUTPUT_DIR/urls/all_urls.txt"
log success "URLs saved to $OUTPUT_DIR/urls/all_urls.txt"

# Port Scanning (basic nmap scan on live subdomains)
log warn "Starting port scanning..."
while IFS= read -r host; do
    nmap -sS -T4 --open -oN "$OUTPUT_DIR/scans/nmap_$(echo "$host" | tr '/' '_').txt" "$host"
done < "$OUTPUT_DIR/subdomains/live_subdomains.txt"
log success "Port scans saved to $OUTPUT_DIR/scans/"

# Technology Fingerprinting
log warn "Running WhatWeb on live subdomains..."
while IFS= read -r host; do
    whatweb -a 3 "$host" >> "$OUTPUT_DIR/scans/whatweb.txt"
done < "$OUTPUT_DIR/subdomains/live_subdomains.txt"
log success "WhatWeb results saved to $OUTPUT_DIR/scans/whatweb.txt"

# Directory Fuzzing (using ffuf and feroxbuster)
log warn "Starting directory fuzzing on live subdomains..."
while IFS= read -r host; do
    ffuf -w "$WORDLIST" -u "$host/FUZZ" -mc 200,301,302 -o "$OUTPUT_DIR/scans/ffuf_$(echo "$host" | tr '/' '_').json" -of json
done < "$OUTPUT_DIR/subdomains/live_subdomains.txt"
log success "Fuzzing results saved to $OUTPUT_DIR/scans/"

log success "Taking screenshots of alive subdomains"
gowitness scan file -f $OUTPUT_DIR/subdomains/live_subdomains.txt -s $OUTPUT_DIR/screenshots/

# Optional Tools (commented; uncomment to enable)
# log "Running gowitness for screenshots..."
# gowitness file -f "$OUTPUT_DIR/subdomains/live_subdomains.txt" -P "$OUTPUT_DIR/screenshots/"

#log "Running bbot..."
#bbot -t "$TARGET" -f subdomain-enum -o "$OUTPUT_DIR/subdomains/bbot.txt"

#log "Running cero..."
#cero -d "$TARGET" > "$OUTPUT_DIR/subdomains/cero.txt"

#log "Running scilla..."
#scilla subdomain -t "$TARGET" -o "$OUTPUT_DIR/subdomains/scilla.txt"

#log "Running Arjun for parameter discovery..."
#cat "$OUTPUT_DIR/urls/all_urls.txt" | Arjun -o "$OUTPUT_DIR/urls/arjun.json"

#log "Running LinkFinder (needs Python script setup)..."
#python3 /path/to/LinkFinder.py -i "$OUTPUT_DIR/urls/all_urls.txt" -o "$OUTPUT_DIR/urls/linkfinder.html"

#log "Running linx (check tool docs for usage)..."
#linx -i "$OUTPUT_DIR/urls/all_urls.txt" -o "$OUTPUT_DIR/urls/linx.txt"

# Summary
echo "Recon completed for $TARGET at $TIMESTAMP"
echo "Results saved in $OUTPUT_DIR"
echo "Subdomains: $OUTPUT_DIR/subdomains/all_subdomains.txt"
echo "Live Subdomains: $OUTPUT_DIR/subdomains/live_subdomains.txt"
echo "URLs: $OUTPUT_DIR/urls/all_urls.txt"
echo "Scans: $OUTPUT_DIR/scans/"
# echo "Screenshots: $OUTPUT_DIR/screenshots/ (if gowitness enabled)"
