FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY tests ./tests
COPY benchmarks ./benchmarks
COPY scripts ./scripts
RUN pip install --no-cache-dir -e ".[dev]"
# Default: run the test suite. Benchmarks: docker run IMAGE python -m agentguard.bench
CMD ["python", "-m", "pytest", "-q"]
