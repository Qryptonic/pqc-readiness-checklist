#!/bin/bash
#
# scan-tls.sh - Scan TLS certificates for PQC readiness
#
# Usage: ./scan-tls.sh <domain> [options]
#
# Options:
#   --file <file>     Read domains from file (one per line)
#   --format <fmt>    Output format: text (default), json, csv
#   --port <port>     Port to connect (default: 443)
#   --timeout <sec>   Connection timeout (default: 10)
#   --help            Show this help message
#

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Default values
FORMAT="text"
PORT=443
TIMEOUT=10
DOMAINS=()

# NIST recommended minimum key lengths
MIN_RSA_KEY=3072
MIN_ECC_KEY=256

usage() {
    head -20 "$0" | tail -17 | sed 's/^# //' | sed 's/^#//'
    exit 0
}

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[PASS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[FAIL]${NC} $1"
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --file)
            if [[ -f "$2" ]]; then
                while IFS= read -r line; do
                    [[ -n "$line" && ! "$line" =~ ^# ]] && DOMAINS+=("$line")
                done < "$2"
            else
                echo "Error: File not found: $2"
                exit 1
            fi
            shift 2
            ;;
        --format)
            FORMAT="$2"
            shift 2
            ;;
        --port)
            PORT="$2"
            shift 2
            ;;
        --timeout)
            TIMEOUT="$2"
            shift 2
            ;;
        --help|-h)
            usage
            ;;
        *)
            DOMAINS+=("$1")
            shift
            ;;
    esac
done

if [[ ${#DOMAINS[@]} -eq 0 ]]; then
    echo "Error: No domain specified"
    echo "Usage: $0 <domain> [options]"
    exit 1
fi

# Check for openssl
if ! command -v openssl &> /dev/null; then
    echo "Error: openssl is required but not installed"
    exit 1
fi

scan_domain() {
    local domain="$1"
    local port="${2:-443}"

    # Get certificate info
    local cert_info
    cert_info=$(echo | timeout "$TIMEOUT" openssl s_client -connect "${domain}:${port}" -servername "$domain" 2>/dev/null | openssl x509 -noout -text 2>/dev/null) || {
        if [[ "$FORMAT" == "text" ]]; then
            log_error "Failed to connect to ${domain}:${port}"
        fi
        return 1
    }

    # Extract key algorithm and length
    local pub_key_line
    pub_key_line=$(echo "$cert_info" | grep -A1 "Public Key Algorithm" | head -2)

    local algorithm=""
    local key_length=0
    local pqc_ready="false"
    local priority="medium"
    local recommendation=""

    if echo "$pub_key_line" | grep -q "rsaEncryption"; then
        algorithm="RSA"
        key_length=$(echo "$cert_info" | grep -oP "RSA Public-Key: \(\K[0-9]+" || echo "0")

        if [[ $key_length -lt 2048 ]]; then
            priority="critical"
            recommendation="Immediate migration required. RSA < 2048 is deprecated."
        elif [[ $key_length -lt $MIN_RSA_KEY ]]; then
            priority="high"
            recommendation="Migrate to RSA-3072+ or ML-KEM hybrid before 2030."
        else
            priority="medium"
            recommendation="Plan migration to ML-KEM hybrid."
        fi
    elif echo "$pub_key_line" | grep -q "id-ecPublicKey"; then
        algorithm="ECC"
        key_length=$(echo "$cert_info" | grep -oP "ASN1 OID: prime\K[0-9]+" || echo "$cert_info" | grep -oP "NIST CURVE: P-\K[0-9]+" || echo "256")

        if [[ $key_length -lt $MIN_ECC_KEY ]]; then
            priority="critical"
            recommendation="Immediate migration required. ECC < 256 is weak."
        else
            priority="medium"
            recommendation="Plan migration to ML-KEM hybrid."
        fi
    else
        algorithm="Unknown"
        priority="high"
        recommendation="Manual review required."
    fi

    # Extract expiry
    local expiry
    expiry=$(echo "$cert_info" | grep "Not After" | sed 's/.*Not After : //')

    # Extract subject
    local subject
    subject=$(echo "$cert_info" | grep "Subject:" | head -1 | sed 's/.*Subject: //')

    # Output based on format
    case "$FORMAT" in
        json)
            cat <<EOF
{
  "domain": "$domain",
  "subject": "$subject",
  "algorithm": "$algorithm",
  "key_length": $key_length,
  "expiry": "$expiry",
  "pqc_ready": $pqc_ready,
  "priority": "$priority",
  "recommendation": "$recommendation"
}
EOF
            ;;
        csv)
            echo "$domain,$subject,$algorithm,$key_length,$expiry,$pqc_ready,$priority"
            ;;
        *)
            echo ""
            echo "Domain: $domain"
            echo "Subject: $subject"
            echo "Algorithm: $algorithm"
            echo "Key Length: $key_length bits"
            echo "Expires: $expiry"
            echo "PQC Ready: $pqc_ready"

            if [[ "$priority" == "critical" ]]; then
                log_error "Priority: CRITICAL - $recommendation"
            elif [[ "$priority" == "high" ]]; then
                log_warning "Priority: HIGH - $recommendation"
            else
                log_info "Priority: MEDIUM - $recommendation"
            fi
            ;;
    esac
}

# Header for CSV
if [[ "$FORMAT" == "csv" ]]; then
    echo "domain,subject,algorithm,key_length,expiry,pqc_ready,priority"
fi

# JSON array start
if [[ "$FORMAT" == "json" && ${#DOMAINS[@]} -gt 1 ]]; then
    echo "["
fi

# Scan each domain
first=true
for domain in "${DOMAINS[@]}"; do
    if [[ "$FORMAT" == "json" && ${#DOMAINS[@]} -gt 1 ]]; then
        [[ "$first" != "true" ]] && echo ","
        first=false
    fi
    scan_domain "$domain" "$PORT"
done

# JSON array end
if [[ "$FORMAT" == "json" && ${#DOMAINS[@]} -gt 1 ]]; then
    echo "]"
fi

if [[ "$FORMAT" == "text" ]]; then
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Scan complete. ${#DOMAINS[@]} domain(s) checked."
    echo ""
    echo "For comprehensive PQC assessment including"
    echo "internal infrastructure, visit qtonicquantum.com"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
fi
