# Use Kali Linux as base image
FROM kalilinux/kali-rolling:latest

# Set working directory
WORKDIR /app

# Set Python unbuffered mode
ENV PYTHONUNBUFFERED=1

# Update and install Python and required security tools
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    libcap2-bin \
    nmap \
    ffuf \
    amass \
    metasploit-framework \
    exploitdb \
    sublist3r \
    golang-go \
    git \
    netcat-traditional \
    sqlmap \
    nikto \
    dirb \
    wpscan \
    nuclei \
    dnsutils \
    whois \
    curl \
    wget \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install Go-based tools
RUN go install -v github.com/tomnomnom/assetfinder@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest && \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/shuffledns/shuffledns/cmd/shuffledns@latest && \
    go install -v github.com/jaeles-project/gospider@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest && \
    mv /root/go/bin/* /usr/local/bin/ || true

# Create non-root user with necessary capabilities
RUN useradd -m -u 1000 mcpuser && \
    chown -R mcpuser:mcpuser /app
    
# Create a Virtual Environment
RUN python3 -m venv /home/mcpuser/.venv

# Download xssstrike and set it up
RUN cd /opt && \
    git clone https://github.com/s0md3v/XSStrike && \
    cd XSStrike && \
    /home/mcpuser/.venv/bin/pip install -r requirements.txt --break-system-packages && \
    ln -s /opt/XSStrike/xsstrike.py /home/mcpuser/.venv/bin/xsstrike.py && \
    chmod +x /opt/XSStrike/xsstrike.py && \
    cd /app

# Download subdomainizer and set it up
RUN cd /opt && \
    git clone https://github.com/nsonaniya2010/SubDomainizer.git && \
    cd SubDomainizer && \
    /home/mcpuser/.venv/bin/pip install termcolor beautifulsoup4 requests && \
    mv SubDomainizer.py /home/mcpuser/.venv/bin/subdomainizer.py && \
    chmod +x /home/mcpuser/.venv/bin/subdomainizer.py && \
    cd /app

# Install additional tools from GitHub
RUN git clone https://github.com/michenriksen/aquatone.git /opt/aquatone && \
    git clone https://github.com/initstring/cloud_enum.git /opt/cloud_enum && \
    git clone https://github.com/j3ssie/metabigor.git /opt/metabigor && \
    chmod +x /opt/cloud_enum/cloud_enum.py

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python MCP dependencies
RUN /home/mcpuser/.venv/bin/pip install --no-cache-dir -r requirements.txt

# Copy the server code
COPY kali_mcp_server.py .


# Grant network capabilities to Python for tools that need raw sockets
RUN setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(readlink -f /home/mcpuser/.venv/bin/python3)

# Switch to non-root user
#USER mcpuser

# Run the server
CMD ["python3", "kali_mcp_server.py"]
