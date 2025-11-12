import subprocess
import logging
import sys
import os
import re
from mcp.server.fastmcp import FastMCP

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    stream=sys.stderr
)
logger = logging.getLogger("kali-security-mcp")

mcp = FastMCP("Kali Security Tools")

# 不同工具的超時設定
TIMEOUTS = {
    'nmap': 600,
    'nikto': 600,
    'sqlmap': 1800,  # SQLMap 需要更長時間
    'wpscan': 600,
    'dirb': 900,
    'searchsploit': 30
}

# 常見的字典檔路徑
WORDLIST_PATHS = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/opt/wordlists/common.txt"
]

def sanitize_input(input_str):
    """Sanitize input to prevent command injection"""
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '<', '>', '\n', '\r']
    for char in dangerous_chars:
        if char in input_str:
            return None
    return input_str

def strip_ansi_codes(text):
    """Remove ANSI color codes from text"""
    ansi_escape = re.compile(r'\x1b\[[0-9;]*m')
    return ansi_escape.sub('', text)

def find_wordlist():
    """
    Find available wordlist file.
    If not found, create a minimal wordlist for quick testing.
    """
    # 第一步：尝试找现有的字典文件
    for path in WORDLIST_PATHS:
        if os.path.exists(path):
            logger.info(f"Found wordlist: {path}")
            return path
    
    # 第二步：如果都找不到，创建最小字典用于测试
    logger.warning("No standard wordlist found. Creating minimal wordlist for testing...")
    
    min_wordlist_path = "/tmp/dirb_minimal.txt"
    
    # 避免重复创建
    if os.path.exists(min_wordlist_path):
        logger.info(f"Using existing minimal wordlist: {min_wordlist_path}")
        return min_wordlist_path
    
    # 常见的Web目录和文件
    minimal_words = [
        # 常见管理面板
        "admin",
        "administrator",
        "wp-admin",
        "wp-login",
        "phpmyadmin",
        "cpanel",
        "plesk",
        "webmin",
        
        # 常见配置文件
        "config",
        "config.php",
        "configuration.php",
        "wp-config.php",
        
        # 常见备份文件
        "backup",
        "backup.zip",
        "backup.sql",
        ".backup",
        
        # 常见上传目录
        "uploads",
        "files",
        "attachments",
        "media",
        
        # 常见资源目录
        "images",
        "img",
        "css",
        "js",
        "javascript",
        "styles",
        "fonts",
        "assets",
        
        # 常见日志目录
        "logs",
        "log",
        "error_log",
        "access_log",
        
        # 常见临时目录
        "tmp",
        "temp",
        "cache",
        "session",
        "sessions",
        
        # 常见数据目录
        "data",
        "database",
        "db",
        "sql",
        
        # 常见应用目录
        "app",
        "application",
        "include",
        "includes",
        "lib",
        "library",
        "module",
        "modules",
        "plugin",
        "plugins",
        "theme",
        "themes",
        
        # 其他常见文件
        "index.php",
        "index.html",
        "index.htm",
        "readme.html",
        "readme.txt",
        "README.md",
        ".htaccess",
        "robots.txt",
        "sitemap.xml",
        "web.config",
        
        # WordPress特定
        "wp-content",
        "wp-includes",
        "wp-cron.php",
        "wp-mail.php",
        "xmlrpc.php",
        "wp-json",
        
        # 其他框架
        "laravel",
        "app",
        "storage",
        "vendor",
        "public",
        "routes",
        
        # 数据库管理
        "myadmin",
        "sqlitebrowser",
        
        # 开发工具
        "test",
        "tests",
        "debug",
        ".git",
        ".svn",
        "version",
        ".well-known",
        "api",
        "v1",
        "v2",
        "service",
        "services"
    ]
    
    try:
        # 创建目录如果不存在
        os.makedirs(os.path.dirname(min_wordlist_path), exist_ok=True)
        
        # 写入最小字典
        with open(min_wordlist_path, 'w') as f:
            f.write('\n'.join(minimal_words))
        
        logger.info(f"✓ Created minimal wordlist at {min_wordlist_path}")
        logger.info(f"  Words count: {len(minimal_words)}")
        logger.warning("Note: This is a minimal wordlist for quick testing. For production use, install official wordlists with: apt install wordlists")
        
        return min_wordlist_path
    
    except Exception as e:
        logger.error(f"Failed to create minimal wordlist: {str(e)}")
        return None


#def find_wordlist():
#    """Find available wordlist file"""
#    for path in WORDLIST_PATHS:
#        if os.path.exists(path):
#            return path
#    return None

def run_command(cmd, timeout=600, strip_colors=True):
    """Execute command with timeout and return output"""
    try:
        logger.info(f"Executing command: {' '.join(cmd)}")
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )
        
        output = result.stdout
        if result.stderr:
            output += f"\n\nSTDERR:\n{result.stderr}"
        
        if result.returncode != 0:
            output += f"\n\nCommand exited with code: {result.returncode}"
        
        # 移除 ANSI 顏色碼
        if strip_colors and output:
            output = strip_ansi_codes(output)
        
        return output if output else "Command completed with no output"
    
    except subprocess.TimeoutExpired:
        return f"Error: Command timed out after {timeout} seconds"
    except Exception as e:
        logger.error(f"Command execution error: {str(e)}")
        return f"Error executing command: {str(e)}"


@mcp.tool()
def nmap_scan(target: str, options: str = "-sV -sC"):
    """Perform network scanning with nmap. Target must be an IP or hostname. Options default to version detection and default scripts."""
    if not target:
        return "Error: Target is required"
    
    target = sanitize_input(target)
    if not target:
        return "Error: Invalid target - contains potentially dangerous characters"
    
    options = sanitize_input(options) if options else "-sV -sC"
    if not options:
        return "Error: Invalid options - contains potentially dangerous characters"
    
    cmd = ["nmap"] + options.split() + [target]
    return run_command(cmd, timeout=TIMEOUTS['nmap'])


@mcp.tool()
def nikto_scan(target: str, options: str = ""):
    """Scan web server for vulnerabilities using Nikto. Target should be a URL like http://example.com"""
    if not target:
        return "Error: Target URL is required"
    
    target = sanitize_input(target)
    if not target:
        return "Error: Invalid target - contains potentially dangerous characters"
    
    cmd = ["nikto", "-h", target]
    
    if options:
        options = sanitize_input(options)
        if not options:
            return "Error: Invalid options - contains potentially dangerous characters"
        cmd.extend(options.split())
    
    return run_command(cmd, timeout=TIMEOUTS['nikto'])


@mcp.tool()
def sqlmap_scan(target: str, options: str = "--batch --crawl=2"):
    """Test for SQL injection vulnerabilities. Target should be a URL. Use --batch for non-interactive mode."""
    if not target:
        return "Error: Target URL is required"
    
    target = sanitize_input(target)
    if not target:
        return "Error: Invalid target - contains potentially dangerous characters"
    
    options = sanitize_input(options) if options else "--batch --crawl=2"
    if not options:
        return "Error: Invalid options - contains potentially dangerous characters"
    
    # 关键修改：确保 --batch 总是存在
    if "--batch" not in options:
        options = "--batch " + options
    
    cmd = ["sqlmap", "-u", target] + options.split()
    return run_command(cmd, timeout=TIMEOUTS['sqlmap'])


@mcp.tool()
def wpscan_scan(target: str, options: str = "--enumerate vp"):
    """Scan WordPress sites for vulnerabilities. Target should be a WordPress URL."""
    if not target:
        return "Error: Target URL is required"
    
    target = sanitize_input(target)
    if not target:
        return "Error: Invalid target - contains potentially dangerous characters"
    
    options = sanitize_input(options) if options else "--enumerate vp"
    if not options:
        return "Error: Invalid options - contains potentially dangerous characters"
    
    cmd = ["wpscan", "--url", target] + options.split()
    return run_command(cmd, timeout=TIMEOUTS['wpscan'])


@mcp.tool()
def dirb_scan(target: str, wordlist: str = "auto"):
    """Bruteforce directories and files on web servers. Target should be a URL. Use 'auto' to automatically find wordlist."""
    if not target:
        return "Error: Target URL is required"
    
    target = sanitize_input(target)
    if not target:
        return "Error: Invalid target - contains potentially dangerous characters"
    
    # 自動尋找字典檔
    if wordlist == "auto":
        wordlist = find_wordlist()
        if not wordlist:
            return f"Error: No wordlist found. Searched paths:\n" + "\n".join(WORDLIST_PATHS)
    else:
        wordlist = sanitize_input(wordlist)
        if not wordlist:
            return "Error: Invalid wordlist path - contains potentially dangerous characters"
        if not os.path.exists(wordlist):
            return f"Error: Wordlist file not found: {wordlist}"
    
    logger.info(f"Using wordlist: {wordlist}")
    cmd = ["dirb", target, wordlist]
    return run_command(cmd, timeout=TIMEOUTS['dirb'])


@mcp.tool()
def searchsploit_search(query: str, options: str = ""):
    """Search the Exploit Database for exploits and vulnerabilities. Query is the search term."""
    if not query:
        return "Error: Search query is required"
    
    query = sanitize_input(query)
    if not query:
        return "Error: Invalid query - contains potentially dangerous characters"
    
    cmd = ["searchsploit", query]
    
    if options:
        options = sanitize_input(options)
        if not options:
            return "Error: Invalid options - contains potentially dangerous characters"
        cmd.extend(options.split())
    
    return run_command(cmd, timeout=TIMEOUTS['searchsploit'])


@mcp.tool()
def hydra_bruteforce(target: str, service: str, username: str = "", options: str = ""):
    """Bruteforce passwords using Hydra. Example: hydra_bruteforce('192.168.1.1', 'ssh', 'admin', '-P /path/to/passwords.txt')"""
    if not target or not service:
        return "Error: Target and service are required"
    
    target = sanitize_input(target)
    service = sanitize_input(service)
    if not target or not service:
        return "Error: Invalid input - contains potentially dangerous characters"
    
    cmd = ["hydra"]
    
    if username:
        username = sanitize_input(username)
        if username:
            cmd.extend(["-l", username])
    
    if options:
        options = sanitize_input(options)
        if options:
            cmd.extend(options.split())
    
    cmd.extend([target, service])
    
    return run_command(cmd, timeout=1200)


@mcp.tool()
def metasploit_search(query: str):
    """Search Metasploit modules. Query is the search term."""
    if not query:
        return "Error: Search query is required"
    
    query = sanitize_input(query)
    if not query:
        return "Error: Invalid query - contains potentially dangerous characters"
    
    cmd = ["msfconsole", "-q", "-x", f"search {query}; exit"]
    return run_command(cmd, timeout=60)


if __name__ == "__main__":
    import sys
    print("=" * 60, file=sys.stderr)
    print("🚀 Kali Security MCP Server Started!", file=sys.stderr)
    print("=" * 60, file=sys.stderr)
    # ... 原有的启动代码 ...
    mcp.run()