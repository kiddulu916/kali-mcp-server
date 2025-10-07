## File 5: CLAUDE.md
```markdown
# Kali Linux MCP Server - Implementation Guide

## Overview

This MCP server provides Claude with access to industry-standard penetration testing tools through a secure, containerized environment. All tools are wrapped with proper input validation and sanitization.

## Architecture Decisions

### Why Docker with Kali Linux

- **Complete Toolset**: Kali Linux provides pre-configured security tools
- **Isolation**: Docker ensures tools run in isolated environment
- **Security**: Non-root execution with minimal capabilities
- **Portability**: Works consistently across platforms

### Security Implementation

1. **Input Sanitization**: All inputs are sanitized using `sanitize_input()` which removes shell metacharacters
2. **Target Validation**: Domain and IP validation using regex patterns
3. **Command Execution**: Uses `subprocess.run()` with `shell=False` to prevent injection
4. **Output Limits**: Large outputs are truncated to prevent memory issues
5. **Timeouts**: All commands have execution timeouts to prevent hangs
6. **Non-root**: Container runs as mcpuser with only necessary capabilities

### Tool Categories

**Reconnaissance Tools:**
- nmap, naabu (port scanning)
- subfinder, sublist3r, amass, assetfinder (subdomain enumeration)
- dnsx (DNS resolution)
- whois (domain information)

**Web Application Tools:**
- ffuf, dirb (directory fuzzing)
- nikto, nuclei (vulnerability scanning)
- katana, gospider (web crawling)
- httpx (HTTP probing)
- sqlmap (SQL injection testing)
- wpscan (WordPress scanning)

**Exploitation Tools:**
- searchsploit (exploit database)
- metasploit (exploitation framework - limited)

**Utility Tools:**
- netcat (connectivity testing)
- cewl (wordlist generation)
- gau (URL discovery)

## Implementation Patterns

### Tool Wrapper Pattern

Every tool follows this pattern:
```python
@mcp.tool()
async def tool_name(param1: str = "", param2: str = "") -> str:
    """Single-line description."""
    # 1. Validate required parameters
    if not param1.strip():
        return "❌ Error: Parameter required"
    
    # 2. Sanitize all inputs
    param1 = sanitize_input(param1)
    param2 = sanitize_input(param2) if param2.strip() else "default"
    
    # 3. Build command safely
    cmd = ["tool", param1, param2]
    
    # 4. Execute with error handling
    returncode, output = execute_command(cmd)
    
    # 5. Return formatted result
    if returncode == 0:
        return f"✅ Results:\n\n{output}"
    else:
        return f"❌ Error:\n{output}"