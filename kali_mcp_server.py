#!/usr/bin/env python3
"""Kali Linux MCP Server - Penetration Testing Tools Interface"""
import sys
import logging
import subprocess
import re
from fastmcp import FastMCP

# Configure logging to stderr
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("kali-mcp-server")

# Initialize MCP server
mcp = FastMCP("kali-mcp")

# Configuration
MAX_OUTPUT_LENGTH = 50000
COMMAND_TIMEOUT = 300

# === UTILITY FUNCTIONS ===


def sanitize_input(input_str):
    """Sanitize input to prevent command injection."""
    if not input_str or not input_str.strip():
        return ""
    # Remove dangerous characters and patterns
    dangerous_chars = [
        ";",
        "&",
        "|",
        ">",
        "<",
        "`",
        "$",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "\\",
        "\n",
        "\r",
    ]
    sanitized = input_str
    for char in dangerous_chars:
        sanitized = sanitized.replace(char, "")
    return sanitized.strip()


def validate_target(target):
    """Validate target is a valid IP or domain."""
    if not target or not target.strip():
        return False
    target = target.strip()
    # Basic IP validation
    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    # Basic domain validation
    domain_pattern = (
        r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
        r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
    )
    if re.match(ip_pattern, target) or re.match(domain_pattern, target):
        return True
    return False


def execute_command(command, timeout=COMMAND_TIMEOUT):
    """Execute system command safely."""
    try:
        logger.info("Executing: %s", command)
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False
        )
        output = result.stdout if result.returncode == 0 else result.stderr
        if len(output) > MAX_OUTPUT_LENGTH:
            output = (
                output[:MAX_OUTPUT_LENGTH]
                + f"\n\n... (truncated, total length: {len(output)} chars)"
            )
        return result.returncode, output
    except subprocess.TimeoutExpired:
        return -1, "⏱️ Command timed out"
    except (subprocess.SubprocessError, OSError) as e:
        logger.error("Command execution error: %s", e)
        return -1, f"Error: {str(e)}"


# === MCP TOOLS ===

@mcp.tool()
async def nmap_scan(
    target: str = "",
    scan_type: str = "-sV",
    ports: str = "",
) -> str:
    """Perform network scanning with Nmap on a target
    with optional scan type and ports.

    Args:
        target: IP address or domain to scan
        scan_type: Nmap scan type flag (default: -sV for version detection)
        ports: Optional ports to scan (e.g. "80,443" or "1-1000")

    Returns:
        str: Scan results or error message
    """
    if not target or not target.strip():
        return "❌ Error: Target is required"

    if not validate_target(target):
        return "❌ Error: Invalid target format"

    target = sanitize_input(target)
    scan_type = sanitize_input(scan_type) if scan_type.strip() else "-sV"

    cmd = ["nmap", scan_type, target]
    if ports.strip():
        ports = sanitize_input(ports)
        cmd.extend(["-p", ports])

    returncode, output = execute_command(cmd)
    if returncode == 0:
        return f"✅ Nmap Scan Results:\n\n{output}"
    return f"❌ Nmap Error:\n{output}"


@mcp.tool()
async def ffuf_scan(
    url: str = "",
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
    extensions: str = "",
) -> str:

    """Perform web fuzzing with ffuf on a URL
    using a wordlist and optional extensions."""

    if not url.strip():
        return "❌ Error: URL is required"

    url = sanitize_input(url)
    wordlist = (
        sanitize_input(wordlist)
        if wordlist.strip()
        else "/usr/share/wordlists/dirb/common.txt"
    )

    cmd = [
      "ffuf",
      "-u",
      url,
      "-w",
      wordlist,
      "-mc",
      "200,204,301,302,307,401,403"
      ]
    if extensions.strip():
        extensions = sanitize_input(extensions)
        cmd.extend(["-e", extensions])

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"✅ Ffuf Results:\n\n{output}"
    return f"❌ Ffuf Error:\n{output}"


@mcp.tool()
async def amass_enum(domain: str = "", passive: str = "true") -> str:

    """Perform subdomain enumeration with Amass on a domain
    with passive or active mode."""

    if not domain.strip():
        return "❌ Error: Domain is required"

    if not validate_target(domain):
        return "❌ Error: Invalid domain format"

    domain = sanitize_input(domain)
    mode = "passive" if passive.lower() == "true" else "active"

    cmd = ["amass", "enum", "-d", domain]
    if mode == "passive":
        cmd.append("-passive")

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"✅ Amass Enumeration Results:\n\n{output}"
    return f"❌ Amass Error:\n{output}"


@mcp.tool()
async def searchsploit_search(query: str = "") -> str:

    """Search for exploits in the Exploit Database
    using searchsploit with a query term."""

    if not query.strip():
        return "❌ Error: Search query is required"

    query = sanitize_input(query)
    cmd = ["searchsploit", query]

    returncode, output = execute_command(cmd)
    if returncode == 0:
        return f"🔍 Searchsploit Results:\n\n{output}"
    return f"❌ Searchsploit Error:\n{output}"


@mcp.tool()
async def sublist3r_enum(domain: str = "") -> str:
    """Enumerate subdomains with Sublist3r for a given domain."""
    if not domain.strip():
        return "❌ Error: Domain is required"

    if not validate_target(domain):
        return "❌ Error: Invalid domain format"

    domain = sanitize_input(domain)
    cmd = ["sublist3r", "-d", domain, "-o", "/tmp/sublist3r_output.txt"]

    returncode, output = execute_command(cmd, timeout=600)

    try:
        with open("/tmp/sublist3r_output.txt", "r", encoding="utf-8") as f:
            results = f.read()
        return f"✅ Sublist3r Results:\n\n{results}"
    except (OSError, IOError):
        if returncode == 0:
            return f"✅ Sublist3r Output:\n\n{output}"
        return f"❌ Sublist3r Error:\n{output}"


@mcp.tool()
async def assetfinder_scan(domain: str = "") -> str:
    """Find assets and subdomains related to a domain using assetfinder."""
    if not domain.strip():
        return "❌ Error: Domain is required"

    if not validate_target(domain):
        return "❌ Error: Invalid domain format"

    domain = sanitize_input(domain)
    cmd = ["assetfinder", "--subs-only", domain]

    returncode, output = execute_command(cmd)
    if returncode == 0:
        return f"✅ Assetfinder Results:\n\n{output}"
    return f"❌ Assetfinder Error:\n{output}"


@mcp.tool()
async def gau_links(domain: str = "") -> str:
    """Get all URLs for a domain using gau from various sources."""
    if not domain.strip():
        return "❌ Error: Domain is required"

    if not validate_target(domain):
        return "❌ Error: Invalid domain format"

    domain = sanitize_input(domain)
    cmd = ["gau", domain]

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"🌐 GAU Results:\n\n{output}"
    return f"❌ GAU Error:\n{output}"


@mcp.tool()
async def subfinder_scan(domain: str = "") -> str:
    """Discover subdomains using subfinder for a given domain."""
    if not domain.strip():
        return "❌ Error: Domain is required"

    if not validate_target(domain):
        return "❌ Error: Invalid domain format"

    domain = sanitize_input(domain)
    cmd = ["subfinder", "-d", domain, "-silent"]

    returncode, output = execute_command(cmd)
    if returncode == 0:
        return f"✅ Subfinder Results:\n\n{output}"
    return f"❌ Subfinder Error:\n{output}"


@mcp.tool()
async def httpx_probe(targets: str = "", status_code: str = "true") -> str:

    """Probe HTTP services using httpx with
    targets and optional status code display."""

    if not targets.strip():
        return "❌ Error: Targets are required"

    targets = sanitize_input(targets)
    cmd = ["httpx", "-silent"]

    if status_code.lower() == "true":
        cmd.append("-status-code")

    cmd.extend(["-list", "-"])

    try:
        result = subprocess.run(
            cmd,
            input=targets,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            check=False
        )
        output = result.stdout if result.returncode == 0 else result.stderr
        if len(output) > MAX_OUTPUT_LENGTH:
            output = output[:MAX_OUTPUT_LENGTH] + "\n\n... (truncated)"

        if result.returncode == 0:
            return f"✅ Httpx Results:\n\n{output}"
        return f"❌ Httpx Error:\n{output}"
    except (subprocess.SubprocessError, OSError) as e:
        return f"❌ Error: {str(e)}"


@mcp.tool()
async def nuclei_scan(target: str = "", templates: str = "") -> str:

    """Run vulnerability scanning with Nuclei
    on a target using optional templates."""

    if not target.strip():
        return "❌ Error: Target is required"

    target = sanitize_input(target)
    cmd = ["nuclei", "-u", target, "-silent"]

    if templates.strip():
        templates = sanitize_input(templates)
        cmd.extend(["-t", templates])

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"🔍 Nuclei Scan Results:\n\n{output}"
    return f"❌ Nuclei Error:\n{output}"


@mcp.tool()
async def katana_crawl(url: str = "", depth: str = "3") -> str:
    """Crawl web applications using Katana with a URL and optional depth."""
    if not url.strip():
        return "❌ Error: URL is required"

    url = sanitize_input(url)
    depth_val = sanitize_input(depth) if depth.strip() else "3"

    cmd = ["katana", "-u", url, "-d", depth_val, "-silent"]

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"🕷️ Katana Crawl Results:\n\n{output}"
    return f"❌ Katana Error:\n{output}"


@mcp.tool()
async def dnsx_resolve(domain: str = "", record_type: str = "A") -> str:

    """Perform DNS resolution with DNSx for a domain
    with optional record type."""

    if not domain.strip():
        return "❌ Error: Domain is required"

    if not validate_target(domain):
        return "❌ Error: Invalid domain format"

    domain = sanitize_input(domain)
    record_type = sanitize_input(record_type) if record_type.strip() else "A"

    cmd = ["dnsx", "-silent", "-a", "-resp"]

    try:
        result = subprocess.run(
            cmd,
            input=domain,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            check=False
        )
        output = result.stdout if result.returncode == 0 else result.stderr

        if result.returncode == 0:
            return f"🌐 DNSx Results:\n\n{output}"
        return f"❌ DNSx Error:\n{output}"
    except (subprocess.SubprocessError, OSError) as e:
        return f"❌ Error: {str(e)}"


@mcp.tool()
async def naabu_portscan(target: str = "", ports: str = "") -> str:

    """Perform fast port scanning with Naabu on a
    target with optional port specification."""

    if not target.strip():
        return "❌ Error: Target is required"

    if not validate_target(target):
        return "❌ Error: Invalid target format"

    target = sanitize_input(target)
    cmd = ["naabu", "-host", target, "-silent"]

    if ports.strip():
        ports = sanitize_input(ports)
        cmd.extend(["-p", ports])

    returncode, output = execute_command(cmd)
    if returncode == 0:
        return f"✅ Naabu Port Scan Results:\n\n{output}"
    return f"❌ Naabu Error:\n{output}"


@mcp.tool()
async def sqlmap_test(url: str = "", parameter: str = "") -> str:

    """Test for SQL injection vulnerabilities with SQLMap
    on a URL with optional parameter."""

    if not url.strip():
        return "❌ Error: URL is required"

    url = sanitize_input(url)
    cmd = ["sqlmap", "-u", url, "--batch", "--random-agent"]

    if parameter.strip():
        parameter = sanitize_input(parameter)
        cmd.extend(["-p", parameter])

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"💉 SQLMap Results:\n\n{output}"
    return f"❌ SQLMap Error:\n{output}"


@mcp.tool()
async def nikto_scan(target: str = "", port: str = "80") -> str:

    """Scan web server with Nikto for
    vulnerabilities on a target and optional port."""

    if not target.strip():
        return "❌ Error: Target is required"

    target = sanitize_input(target)
    port = sanitize_input(port) if port.strip() else "80"

    cmd = ["nikto", "-h", f"{target}:{port}", "-Tuning", "x"]

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"🔍 Nikto Scan Results:\n\n{output}"
    return f"❌ Nikto Error:\n{output}"


@mcp.tool()
async def dirb_scan(
    url: str = "", wordlist: str = "/usr/share/wordlists/dirb/common.txt"
) -> str:
    """Perform directory brute-forcing with Dirb on a URL using a wordlist."""
    if not url.strip():
        return "❌ Error: URL is required"

    url = sanitize_input(url)
    wordlist = (
        sanitize_input(wordlist)
        if wordlist.strip()
        else "/usr/share/wordlists/dirb/common.txt"
    )

    cmd = ["dirb", url, wordlist, "-S", "-w"]

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"📁 Dirb Results:\n\n{output}"
    return f"❌ Dirb Error:\n{output}"


@mcp.tool()
async def wpscan_check(
  url: str = "",
  enum_options: str = "vp"
  ) -> str:

    """Scan WordPress site with WPScan for vulnerabilities
    on a URL with optional enumeration options."""

    if not url.strip():
        return "❌ Error: URL is required"

    url = sanitize_input(url)
    enum_options = (
      sanitize_input(enum_options)
      if enum_options.strip()
      else "vp"
      )

    cmd = [
        "wpscan",
        "--url",
        url,
        "--enumerate",
        enum_options,
        "--random-user-agent",
    ]

    returncode, output = execute_command(cmd, timeout=600)
    if returncode == 0:
        return f"🔍 WPScan Results:\n\n{output}"
    return f"❌ WPScan Error:\n{output}"


@mcp.tool()
async def netcat_connect(
    target: str = "",
    port: str = "80",
    timeout: str = "5"
) -> str:

    """Test network connectivity with Netcat to a target
    and port with optional timeout."""

    if not target.strip():
        return "❌ Error: Target is required"

    if not port.strip():
        return "❌ Error: Port is required"

    target = sanitize_input(target)
    port = sanitize_input(port)
    timeout_val = sanitize_input(timeout) if timeout.strip() else "5"

    cmd = ["nc", "-zv", "-w", timeout_val, target, port]

    returncode, output = execute_command(cmd)
    result_output = output if output else "Connection test completed"

    if returncode == 0:
        return f"✅ Netcat Results:\n\n{result_output}"
    return f"❌ Netcat Error:\n{result_output}"


@mcp.tool()
async def whois_lookup(domain: str = "") -> str:
    """Perform WHOIS lookup for domain registration information on a domain."""
    if not domain.strip():
        return "❌ Error: Domain is required"

    if not validate_target(domain):
        return "❌ Error: Invalid domain format"

    domain = sanitize_input(domain)
    cmd = ["whois", domain]

    returncode, output = execute_command(cmd)
    if returncode == 0:
        return f"📋 WHOIS Information:\n\n{output}"
    return f"❌ WHOIS Error:\n{output}"


@mcp.tool()
async def cewl_wordlist(
  url: str = "",
  depth: str = "2",
  min_length: str = "3"
  ) -> str:

    """Generate custom wordlist from website using
    CeWL with URL and optional depth and minimum length."""

    if not url.strip():
        return "❌ Error: URL is required"

    url = sanitize_input(url)
    depth_val = sanitize_input(depth) if depth.strip() else "2"
    min_len = sanitize_input(min_length) if min_length.strip() else "3"

    cmd = ["cewl", "-d", depth_val, "-m", min_len, url]

    returncode, output = execute_command(cmd, timeout=300)
    if returncode == 0:
        return f"📝 CeWL Wordlist:\n\n{output}"
    return f"❌ CeWL Error:\n{output}"


@mcp.tool()
async def gospider_crawl(url: str = "", depth: str = "2") -> str:
    """Crawl websites with Gospider on a URL with optional depth."""
    if not url.strip():
        return "❌ Error: URL is required"

    url = sanitize_input(url)
    depth_val = sanitize_input(depth) if depth.strip() else "2"

    cmd = ["gospider", "-s", url, "-d", depth_val, "-c", "10"]

    returncode, output = execute_command(cmd, timeout=300)
    if returncode == 0:
        return f"🕷️ Gospider Results:\n\n{output}"
    return f"❌ Gospider Error:\n{output}"


# === SERVER STARTUP ===
if __name__ == "__main__":
    logger.info("Starting Kali Linux MCP server...")
    logger.info(

        """⚠️  SECURITY NOTICE: Use only on systems you own or
        have permission to test"""

    )

    mcp.run(transport="stdio")
