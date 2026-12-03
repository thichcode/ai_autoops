FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates gnupg libatomic1 \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libffi-dev shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

# Install Gitleaks (multi-arch)
RUN ARCH=$(dpkg --print-architecture) \
    && GL_ARCH=$([ "$ARCH" = "arm64" ] && echo "arm64" || echo "x64") \
    && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_${GL_ARCH}.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks

# Install TruffleHog
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
    | sh -s -- -b /usr/local/bin

# Install Trivy
RUN curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin

# Install Docker CLI (for optional image build + trivy image scan)
RUN apt-get update && apt-get install -y --no-install-recommends docker-cli \
    && rm -rf /var/lib/apt/lists/*

# Install SonarScanner CLI (optional, used when SONAR_HOST_URL is set)
RUN ARCH=$(dpkg --print-architecture) \
    && SQ_ARCH=$([ "$ARCH" = "arm64" ] && echo "aarch64" || echo "x64") \
    && apt-get update && apt-get install -y --no-install-recommends unzip openjdk-21-jre-headless \
    && curl -sSfL "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-6.2.1.4610-linux-${SQ_ARCH}.zip" -o /tmp/sonar.zip \
    && unzip -q /tmp/sonar.zip -d /opt \
    && ln -s "/opt/sonar-scanner-6.2.1.4610-linux-${SQ_ARCH}/bin/sonar-scanner" /usr/local/bin/sonar-scanner \
    && rm -rf /tmp/sonar.zip /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt semgrep \
    && playwright install --with-deps chromium

# Install Nuclei (multi-arch DAST) and pre-fetch templates
RUN ARCH=$(dpkg --print-architecture) \
    && NUC_ARCH=$([ "$ARCH" = "arm64" ] && echo "arm64" || echo "amd64") \
    && curl -sSfL "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_${NUC_ARCH}.zip" -o /tmp/nuclei.zip \
    && unzip -q /tmp/nuclei.zip -d /tmp/nuclei-bin \
    && mv /tmp/nuclei-bin/nuclei /usr/local/bin/nuclei \
    && chmod +x /usr/local/bin/nuclei \
    && rm -rf /tmp/nuclei.zip /tmp/nuclei-bin \
    && nuclei -ut -silent || true

# Install ffuf (multi-arch CLI web fuzzer)
RUN ARCH=$(dpkg --print-architecture) \
    && FF_ARCH=$([ "$ARCH" = "arm64" ] && echo "arm64" || echo "amd64") \
    && curl -sSfL "https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_${FF_ARCH}.tar.gz" \
    | tar -xz -C /usr/local/bin ffuf \
    && chmod +x /usr/local/bin/ffuf

COPY app ./app
COPY templates ./templates
COPY wordlists ./wordlists

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
