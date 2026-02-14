# Methodology

## Overview

This document describes the methodology used by the PQC Readiness Checklist tools to assess cryptographic assets.

## Standards Referenced

### NIST SP 800-57 Rev. 5
Key Management Recommendations - defines security strength equivalencies:

| Algorithm | Key Size | Security Strength |
|-----------|----------|-------------------|
| RSA | 2048 | 112 bits |
| RSA | 3072 | 128 bits |
| RSA | 7680 | 192 bits |
| ECC | P-256 | 128 bits |
| ECC | P-384 | 192 bits |
| ECC | P-521 | 256 bits |

### NIST FIPS 203/204/205 (PQC Standards)
Post-Quantum Cryptography standards published August 2024:

- **FIPS 203**: ML-KEM (Module-Lattice Key Encapsulation Mechanism)
- **FIPS 204**: ML-DSA (Module-Lattice Digital Signature Algorithm)
- **FIPS 205**: SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)

### NSA CNSA 2.0
Commercial National Security Algorithm Suite 2.0 timeline:

| Milestone | Requirement |
|-----------|-------------|
| 2025 | Begin PQC transition planning |
| 2030 | Software/firmware must support PQC |
| 2033 | NSS must exclusively use PQC |

## Assessment Criteria

### TLS Certificate Analysis

Certificates are assessed based on:

1. **Algorithm Type**: RSA, ECC, or other
2. **Key Length**: Compared against NIST minimums
3. **Expiration Date**: Shorter-lived certs reduce exposure window
4. **Chain Validity**: Root and intermediate certificate algorithms

### Priority Classification

| Priority | Criteria |
|----------|----------|
| **Critical** | RSA < 2048, ECC < 256, or expired |
| **High** | RSA 2048, or does not meet CNSA 2.0 |
| **Medium** | Meets current standards, requires PQC migration |
| **Low** | Already using PQC or hybrid schemes |

## Limitations

1. **External Scanning Only**: These tools scan publicly visible certificates. Internal infrastructure requires authenticated access.

2. **Algorithm Detection**: Only standard algorithms are detected. Custom or proprietary implementations may not be identified.

3. **No Code Analysis**: These tools do not analyze application code for hardcoded keys or algorithm implementations.

4. **Point-in-Time**: Scans reflect the current state. Certificate rotations or changes after scanning are not captured.

## Recommendations

For comprehensive PQC readiness assessment including:
- Internal infrastructure scanning
- Code-level cryptographic analysis
- Real quantum hardware vulnerability testing
- CBOM with complete dependency mapping

Visit [qtonicquantum.com/services](https://qtonicquantum.com/services)
