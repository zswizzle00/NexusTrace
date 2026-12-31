# Contributing to NexusTrace

Thank you for your interest in contributing to NexusTrace! This document provides guidelines and instructions for contributing to the project.

## Getting Started

### Prerequisites

- Python 3.12 or higher (the version the Docker image runs)
- Git
- uv (Python package manager) - Install with: `curl -LsSf https://astral.sh/uv/install.sh | sh`
- Docker (optional, for containerized development)

### Setting Up Development Environment

1. **Clone the repository**
   ```bash
   git clone https://github.com/zswizzle00/NexusTrace.git
   cd NexusTrace
   ```

2. **Install dependencies**
   ```bash
   uv sync
   ```

3. **Configure environment variables**
   ```bash
   cp .env.example .env
   # Edit .env with your API keys
   ```

4. **Run the development server**
   ```bash
   ./start.sh
   ```

5. **Run tests**
   ```bash
   for t in app/tests/test_*.py; do
     [ "$t" = app/tests/test_endpoints.py ] && continue
     uv run python "$t" || echo "FAILED: $t"
   done
   ```

   Each test file is a plain script, run directly rather than through pytest.
   `app/tests/test_endpoints.py` is skipped above because it needs a running server
   (`./start.sh`, or point `NEXUSTRACE_BASE_URL` at one).

## Development Workflow

### Branching Strategy

- `latest-version` is the default branch and the only long-lived one. There is no `main`.
- Work on a short-lived branch cut from `latest-version`, named after the change type:
  `feat/...`, `fix/...`, `chore/...` or `deps/...`.
- Pull requests target `latest-version` and are squash-merged, so each lands as one
  commit whose message is the PR title.

### Making Changes

1. **Create a new branch**
   ```bash
   git checkout latest-version && git pull
   git checkout -b feat/your-change
   ```

2. **Make your changes**
   - Write clean, readable code
   - Follow existing code style
   - Add tests for new functionality
   - Update documentation as needed

3. **Test your changes**
   ```bash
   # Run every test file except the live-server one
   for t in app/tests/test_*.py; do
     [ "$t" = app/tests/test_endpoints.py ] && continue
     uv run python "$t" || echo "FAILED: $t"
   done

   # With the development server running (./start.sh), the endpoint smoke test
   uv run python app/tests/test_endpoints.py
   ```

4. **Commit your changes**

   Use [Conventional Commits](https://www.conventionalcommits.org/) with a scope, for
   example `fix(scanner): ...` or `docs(readme): ...`. The PR title follows the same
   format, because it becomes the squashed commit message.
   ```bash
   git add <files>
   git commit -m "feat(phone): describe the change"
   ```

5. **Push to your branch**
   ```bash
   git push origin feat/your-change
   ```

6. **Create a pull request**
   - Open a pull request against `latest-version` at https://github.com/zswizzle00/NexusTrace/pulls
   - Provide a clear description of your changes
   - The `lockfile` workflow fails the PR if `uv.lock` or `requirements.txt` is out of
     sync; after `uv add`, run `uv lock` and
     `uv export --no-dev --no-hashes -o requirements.txt`

## Code Style Guidelines

### Python Code

- Follow PEP 8 style guidelines
- Use meaningful variable and function names
- Add docstrings to functions and classes
- Keep functions focused and concise
- Use type hints where appropriate

### JavaScript Code

- Use modern JavaScript (ES6+)
- Follow existing code patterns
- Add comments for complex logic
- Keep functions small and focused

### HTML/Templates

- Use semantic HTML
- Follow existing template structure
- Use Tailwind CSS classes consistently
- Keep templates clean and readable

## Testing Guidelines

### Writing Tests

- Write tests for new functionality
- Test both success and error cases
- Use descriptive test names
- Keep tests independent and fast

### Running Tests

Tests live in `app/tests/` as standalone scripts: each one exits non-zero on failure.

```bash
# Run all tests except the live-server one
for t in app/tests/test_*.py; do
  [ "$t" = app/tests/test_endpoints.py ] && continue
  uv run python "$t" || echo "FAILED: $t"
done

# Run a specific test file
uv run python app/tests/test_url_guard.py

# Endpoint smoke test: needs a running server (./start.sh), default
# http://localhost:5050, override with NEXUSTRACE_BASE_URL
uv run python app/tests/test_endpoints.py
```

## Documentation Guidelines

### Updating Documentation

- Keep README.md up to date
- Update relevant documentation files
- Add comments for complex code
- Document new features and APIs

### Documentation Style

- Use clear, concise language
- Provide code examples
- Include screenshots where helpful
- Keep documentation organized

## Security Guidelines

### Reporting Security Issues

- Do not report security issues publicly
- Send security issues to: zackmckone@icloud.com
- Include detailed reproduction steps
- Allow time for the issue to be addressed

### Security Best Practices

- Never commit API keys or secrets
- Use environment variables for sensitive data
- Follow OWASP security guidelines
- Test for common vulnerabilities

## Pull Request Guidelines

### Before Submitting

- Ensure all tests pass
- Update documentation
- Follow code style guidelines
- Add tests for new functionality

### Pull Request Description

- Provide a clear title
- Describe the changes made
- Explain the motivation for the changes
- List any breaking changes
- Reference related issues

### Review Process

- Maintainers will review your pull request
- Address feedback in a timely manner
- Be open to suggestions and improvements
- Keep discussions constructive

## Issue Guidelines

### Reporting Issues

- Search existing issues first
- Use clear, descriptive titles
- Provide detailed information
- Include reproduction steps
- Add relevant logs and screenshots

### Issue Labels

- `bug` - Bug reports
- `enhancement` - Feature requests
- `documentation` - Documentation issues
- `security` - Security issues
- `performance` - Performance issues

## Getting Help

### Resources

- README.md - Project overview and setup
- docs/ directory - Detailed documentation
- GitHub Issues - Known issues and discussions
- TODO.md - Current development priorities

### Communication

- GitHub Issues - For bugs and feature requests
- GitHub Discussions - For questions and ideas
- Email: zackmckone@icloud.com - For security issues

## Recognition

Contributors are credited through the git history of their merged pull requests.

Thank you for contributing to NexusTrace!