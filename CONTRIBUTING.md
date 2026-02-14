# Contributing to PQC Readiness Checklist

Thank you for your interest in contributing! This document provides guidelines for contributing to the project.

## Code of Conduct

Be respectful, inclusive, and constructive. We're all working toward the same goal: helping organizations prepare for post-quantum cryptography.

## How to Contribute

### Reporting Bugs

1. Check existing issues to avoid duplicates
2. Use the bug report template
3. Include:
   - OS and version
   - Python version
   - Steps to reproduce
   - Expected vs actual behavior
   - Error messages/logs

### Suggesting Features

1. Check existing issues/discussions
2. Describe the use case
3. Explain why it benefits the community

### Submitting Pull Requests

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass: `pytest tests/`
6. Update documentation if needed
7. Submit PR with clear description

## Development Setup

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/pqc-readiness-checklist.git
cd pqc-readiness-checklist

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install development dependencies
pip install -r requirements-dev.txt

# Run tests
pytest tests/

# Run linter
flake8 scripts/
```

## Code Style

- Follow PEP 8 for Python code
- Use meaningful variable names
- Add docstrings to functions
- Keep functions focused and small
- Write tests for new features

## Commit Messages

Use clear, descriptive commit messages:

```
feat: add support for ECDSA certificate scanning
fix: handle expired certificates gracefully
docs: update README with CI/CD examples
test: add tests for key strength analyzer
```

## Testing

- Write tests for new features
- Ensure existing tests pass
- Aim for >80% code coverage
- Test edge cases

## Questions?

- Open a discussion on GitHub
- Email: developers@qtonicquantum.com

Thank you for contributing!
