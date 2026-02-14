#!/usr/bin/env python3
"""
generate-cbom.py - Generate Cryptographic Bill of Materials (CBOM)

Scans certificates and keys to create an inventory of cryptographic assets.

Usage:
    python generate-cbom.py /path/to/certs --output cbom.json
    python generate-cbom.py /etc/ssl/certs --format csv
"""

import argparse
import json
import os
import sys
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional


def parse_certificate(cert_path: str) -> Optional[Dict]:
    """Parse a certificate file and extract cryptographic details."""
    try:
        # Get certificate text
        result = subprocess.run(
            ['openssl', 'x509', '-in', cert_path, '-noout', '-text'],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return None

        cert_text = result.stdout

        # Extract fields
        cert_info = {
            'file': cert_path,
            'type': 'certificate',
            'algorithm': 'Unknown',
            'key_length': 0,
            'subject': '',
            'issuer': '',
            'not_before': '',
            'not_after': '',
            'serial': '',
            'pqc_ready': False,
            'migration_priority': 'medium',
        }

        # Parse algorithm
        if 'rsaEncryption' in cert_text:
            cert_info['algorithm'] = 'RSA'
            # Extract key length
            for line in cert_text.split('\n'):
                if 'RSA Public-Key:' in line:
                    try:
                        cert_info['key_length'] = int(line.split('(')[1].split(' ')[0])
                    except (IndexError, ValueError):
                        pass
        elif 'id-ecPublicKey' in cert_text:
            cert_info['algorithm'] = 'ECC'
            for line in cert_text.split('\n'):
                if 'NIST CURVE:' in line:
                    try:
                        cert_info['key_length'] = int(line.split('P-')[1].strip())
                    except (IndexError, ValueError):
                        cert_info['key_length'] = 256
                elif 'prime256v1' in line:
                    cert_info['key_length'] = 256
                elif 'secp384r1' in line:
                    cert_info['key_length'] = 384

        # Parse subject
        for line in cert_text.split('\n'):
            if 'Subject:' in line and cert_info['subject'] == '':
                cert_info['subject'] = line.split('Subject:')[1].strip()
            elif 'Issuer:' in line and cert_info['issuer'] == '':
                cert_info['issuer'] = line.split('Issuer:')[1].strip()
            elif 'Not Before:' in line:
                cert_info['not_before'] = line.split('Not Before:')[1].strip()
            elif 'Not After :' in line:
                cert_info['not_after'] = line.split('Not After :')[1].strip()
            elif 'Serial Number:' in line:
                cert_info['serial'] = line.split('Serial Number:')[1].strip()

        # Determine migration priority
        if cert_info['algorithm'] == 'RSA':
            if cert_info['key_length'] < 2048:
                cert_info['migration_priority'] = 'critical'
            elif cert_info['key_length'] < 3072:
                cert_info['migration_priority'] = 'high'
        elif cert_info['algorithm'] == 'ECC':
            if cert_info['key_length'] < 256:
                cert_info['migration_priority'] = 'critical'

        return cert_info

    except Exception as e:
        print(f"Warning: Failed to parse {cert_path}: {e}", file=sys.stderr)
        return None


def scan_directory(path: str, include_private: bool = False) -> List[Dict]:
    """Scan a directory for certificates and keys."""
    assets = []

    extensions = ['.pem', '.crt', '.cer', '.cert', '.der']
    if include_private:
        extensions.extend(['.key', '.p12', '.pfx'])

    path_obj = Path(path)

    if path_obj.is_file():
        files = [path_obj]
    else:
        files = []
        for ext in extensions:
            files.extend(path_obj.rglob(f'*{ext}'))

    for file_path in files:
        cert_info = parse_certificate(str(file_path))
        if cert_info:
            assets.append(cert_info)

    return assets


def generate_summary(assets: List[Dict]) -> Dict:
    """Generate summary statistics for the CBOM."""
    summary = {
        'total_assets': len(assets),
        'by_algorithm': {},
        'by_priority': {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        },
        'pqc_ready': 0,
        'requires_migration': 0
    }

    for asset in assets:
        algo = asset.get('algorithm', 'Unknown')
        summary['by_algorithm'][algo] = summary['by_algorithm'].get(algo, 0) + 1

        priority = asset.get('migration_priority', 'medium')
        summary['by_priority'][priority] += 1

        if asset.get('pqc_ready', False):
            summary['pqc_ready'] += 1
        else:
            summary['requires_migration'] += 1

    return summary


def output_json(assets: List[Dict], summary: Dict, output_file: Optional[str] = None):
    """Output CBOM in JSON format."""
    cbom = {
        'cbom_version': '1.0',
        'generated_at': datetime.utcnow().isoformat() + 'Z',
        'generator': 'pqc-readiness-checklist',
        'generator_version': '1.0.0',
        'summary': summary,
        'assets': assets
    }

    json_str = json.dumps(cbom, indent=2)

    if output_file:
        with open(output_file, 'w') as f:
            f.write(json_str)
        print(f"CBOM written to {output_file}")
    else:
        print(json_str)


def output_csv(assets: List[Dict], output_file: Optional[str] = None):
    """Output CBOM in CSV format."""
    headers = ['file', 'type', 'algorithm', 'key_length', 'subject', 'not_after', 'pqc_ready', 'migration_priority']

    lines = [','.join(headers)]
    for asset in assets:
        row = [str(asset.get(h, '')) for h in headers]
        # Escape commas in fields
        row = [f'"{v}"' if ',' in v else v for v in row]
        lines.append(','.join(row))

    csv_str = '\n'.join(lines)

    if output_file:
        with open(output_file, 'w') as f:
            f.write(csv_str)
        print(f"CBOM written to {output_file}")
    else:
        print(csv_str)


def output_text(assets: List[Dict], summary: Dict):
    """Output CBOM in human-readable format."""
    print("\n" + "=" * 60)
    print("CRYPTOGRAPHIC BILL OF MATERIALS (CBOM)")
    print("=" * 60)
    print(f"Generated: {datetime.utcnow().isoformat()}Z")
    print(f"Total Assets: {summary['total_assets']}")
    print()

    print("SUMMARY BY ALGORITHM:")
    for algo, count in summary['by_algorithm'].items():
        print(f"  {algo}: {count}")
    print()

    print("MIGRATION PRIORITY:")
    for priority, count in summary['by_priority'].items():
        if count > 0:
            print(f"  {priority.upper()}: {count}")
    print()

    print(f"PQC Ready: {summary['pqc_ready']}")
    print(f"Requires Migration: {summary['requires_migration']}")
    print()

    print("ASSETS:")
    print("-" * 60)
    for asset in assets:
        priority_marker = {
            'critical': '[!]',
            'high': '[*]',
            'medium': '[ ]',
            'low': '[ ]'
        }.get(asset.get('migration_priority', 'medium'), '[ ]')

        print(f"{priority_marker} {asset.get('file', 'Unknown')}")
        print(f"    Algorithm: {asset.get('algorithm', 'Unknown')} ({asset.get('key_length', 0)} bits)")
        print(f"    Subject: {asset.get('subject', 'Unknown')}")
        print(f"    Expires: {asset.get('not_after', 'Unknown')}")
        print()

    print("=" * 60)
    print("For comprehensive PQC assessment, visit qtonicquantum.com")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description='Generate Cryptographic Bill of Materials (CBOM)'
    )
    parser.add_argument(
        'path',
        help='Path to certificate file or directory'
    )
    parser.add_argument(
        '--output', '-o',
        help='Output file path'
    )
    parser.add_argument(
        '--format', '-f',
        choices=['json', 'csv', 'text'],
        default='text',
        help='Output format (default: text)'
    )
    parser.add_argument(
        '--include-private',
        action='store_true',
        help='Include private key files in scan'
    )

    args = parser.parse_args()

    # Validate path
    if not os.path.exists(args.path):
        print(f"Error: Path not found: {args.path}", file=sys.stderr)
        sys.exit(1)

    # Scan for assets
    print(f"Scanning {args.path}...", file=sys.stderr)
    assets = scan_directory(args.path, args.include_private)

    if not assets:
        print("No cryptographic assets found.", file=sys.stderr)
        sys.exit(0)

    # Generate summary
    summary = generate_summary(assets)

    # Output
    if args.format == 'json':
        output_json(assets, summary, args.output)
    elif args.format == 'csv':
        output_csv(assets, args.output)
    else:
        output_text(assets, summary)


if __name__ == '__main__':
    main()
