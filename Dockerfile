FROM kalilinux/kali-rolling:latest

# Set environment variables
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Update and install security tools
RUN apt-get update && apt-get install -y \
    nmap \
    nikto \
    sqlmap \
    wpscan \
    dirb \
    exploitdb \
    metasploit-framework \
    hydra \
    python3 \
    python3-pip \
    python3-venv \
    curl \
    wget \
    git \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Update exploit database
RUN searchsploit -u || true

# Create working directory
RUN mkdir -p /app
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN python3 -m venv venv && \
    . venv/bin/activate && \
    pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY server.py .

# Expose MCP server port (for reference, MCP uses stdio)
EXPOSE 8000

# Run as root to allow raw socket operations
# Set the entrypoint
ENTRYPOINT ["/app/venv/bin/python", "server.py"]