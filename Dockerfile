FROM python:3.12-slim

# pandoc is only needed for --format docx
RUN apt-get update \
    && apt-get install -y --no-install-recommends pandoc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY vulnreport ./vulnreport
RUN pip install --no-cache-dir .

# don't run as root
RUN useradd --create-home scanner
USER scanner
WORKDIR /scan

ENTRYPOINT ["vulnreport"]
CMD ["--help"]
