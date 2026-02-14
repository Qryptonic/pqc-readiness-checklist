#!/usr/bin/env python3
"""
check-key-strength.py - Analyze cryptographic key strengths

Checks keys against NIST recommendations for post-quantum readiness.

Usage:
    python check-key-strength.py certificate.pem
    python check-key-strength.py /path/to/certs --threshold nist-2030
"""

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

# NIST SP 800-57 Key Strength Recommendations
# https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final
NIST_THRESHOLDS = {
    'nist-2030': {
        'RSA': 3072,      # 128-bit security
        'ECC': 256,       # P-256 minimum
        'AES': 128,       # AES-128 minimum
        'SHA': 256,       # SHA-256 minimum
    },
    'nist-2031': {
        'RSA': 3072,      # Same as 2030
        'ECC': 256,
        'AES': 256,       # AES-256 recommended
        'SHA': 256,
    },
    'cnsa-2030': {
        # CNSA 2.0 requirements for National Security Systems
        'RSA': 3072,
        'ECC': 384,       # P-384 minimum
        'AES': 256,
        'SHA': 384,
    },
    'pqc-ready': {
        # Post-quantum ready means classical crypto is deprecated
        'RSA': float('inf'),  # No RSA acceptable
        'ECC': float('inf'),  # No ECC acceptable
        'AES': 256,
        'SHA': 256,
    }
}


def check_certificate(cert_path: str, threshold: Dict) -> Tuple[bool, Dict]:
    """Check a certificate against the threshold requirements."""
    try:
        result = subprocess.run(
            ['openssl', 'x509', '-in', cert_path, '-noout', '-text'],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return False, {'error': f'Failed to parse certificate: {result.stderr}'}

        cert_text = result.stdout

        findings = {
            'file': cert_path,
            'algorithm': 'Unknown',
            'key_length': 0,
            'meets_threshold': False,
            'issues': [],
            'recommendations': []
        }

        # Detect RSA
        if 'rsaEncryption' in cert_text:
            findings['algorithm'] = 'RSA'
            for line in cert_text.split('\n'):
                if 'RSA Public-Key:' in line:
                    try:
                        findings['key_length'] = int(line.split('(')[1].split(' ')[0])
                    except (IndexError, ValueError):
                        pass

            min_rsa = threshold.get('RSA', 3072)
            if findings['key_length'] < min_rsa:
                findings['issues'].append(
                    f"RSA key length {findings['key_length']} < {min_rsa} minimum"
                )
                if min_rsa == float('inf'):
                    findings['recommendations'].append(
                        "Migrate to ML-KEM (FIPS 203) for key exchange"
                    )
                else:
                    findings['recommendations'].append(
                        f"Upgrade to RSA-{min_rsa} or migrate to ML-KEM hybrid"
                    )
            else:
                findings['meets_threshold'] = True

        # Detect ECC
        elif 'id-ecPublicKey' in cert_text:
            findings['algorithm'] = 'ECC'
            for line in cert_text.split('\n'):
                if 'NIST CURVE:' in line:
                    try:
                        findings['key_length'] = int(line.split('P-')[1].strip())
                    except (IndexError, ValueError):
                        findings['key_length'] = 256
                elif 'prime256v1' in line:
                    findings['key_length'] = 256
                elif 'secp384r1' in line:
                    findings['key_length'] = 384
                elif 'secp521r1' in line:
                    findings['key_length'] = 521

            min_ecc = threshold.get('ECC', 256)
            if findings['key_length'] < min_ecc:
                findings['issues'].append(
                    f"ECC curve P-{findings['key_length']} < P-{min_ecc} minimum"
                )
                if min_ecc == float('inf'):
                    findings['recommendations'].append(
                        "Migrate to ML-DSA (FIPS 204) for signatures"
                    )
                else:
                    findings['recommendations'].append(
                        f"Upgrade to P-{min_ecc} or migrate to ML-DSA hybrid"
                    )
            else:
                findings['meets_threshold'] = True

        return findings['meets_threshold'], findings

    except Exception as e:
        return False, {'error': str(e)}


def scan_path(path: str, threshold_name: str) -> List[Dict]:
    """Scan path for certificates and check against threshold."""
    threshold = NIST_THRESHOLDS.get(threshold_name, NIST_THRESHOLDS['nist-2030'])
    results = []

    path_obj = Path(path)

    if path_obj.is_file():
        files = [path_obj]
    else:
        files = list(path_obj.rglob('*.pem')) + \
                list(path_obj.rglob('*.crt')) + \
                list(path_obj.rglob('*.cer'))

    for file_path in files:
        passed, findings = check_certificate(str(file_path), threshold)
        results.append(findings)

    return results


def print_results(results: List[Dict], threshold_name: str):
    """Print results in human-readable format."""
    passed = sum(1 for r in results if r.get('meets_threshold', False))
    failed = len(results) - passed

    print("\n" + "=" * 60)
    print(f"KEY STRENGTH CHECK - Threshold: {threshold_name.upper()}")
    print("=" * 60)
    print(f"Total: {len(results)} | Passed: {passed} | Failed: {failed}")
    print("-" * 60)

    for result in results:
        if 'error' in result:
            print(f"\n[ERROR] {result.get('file', 'Unknown')}: {result['error']}")
            continue

        status = "[PASS]" if result['meets_threshold'] else "[FAIL]"
        print(f"\n{status} {result['file']}")
        print(f"       Algorithm: {result['algorithm']} ({result['key_length']} bits)")

        for issue in result.get('issues', []):
            print(f"       - {issue}")

        for rec in result.get('recommendations', []):
            print(f"       > {rec}")

    print("\n" + "=" * 60)

    if failed > 0:
        print(f"WARNING: {failed} certificate(s) do not meet {threshold_name} requirements")
        print("For comprehensive PQC assessment, visit qtonicquantum.com")
    else:
        print(f"All certificates meet {threshold_name} requirements")

    print("=" * 60 + "\n")

    return failed == 0


def main():
    parser = argparse.ArgumentParser(
        description='Check cryptographic key strengths against NIST thresholds'
    )
    parser.add_argument(
        'path',
        help='Path to certificate file or directory'
    )
    parser.add_argument(
        '--threshold', '-t',
        choices=list(NIST_THRESHOLDS.keys()),
        default='nist-2030',
        help='Threshold to check against (default: nist-2030)'
    )
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Only output failures'
    )
    parser.add_argument(
        '--exit-code',
        action='store_true',
        help='Exit with non-zero code if any checks fail'
    )

    args = parser.parse_args()

    if not Path(args.path).exists():
        print(f"Error: Path not found: {args.path}", file=sys.stderr)
        sys.exit(1)

    results = scan_path(args.path, args.threshold)

    if not results:
        print("No certificates found to analyze.", file=sys.stderr)
        sys.exit(0)

    all_passed = print_results(results, args.threshold)

    if args.exit_code and not all_passed:
        sys.exit(1)


if __name__ == '__main__':
    main()
