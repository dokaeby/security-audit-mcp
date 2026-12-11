"""Unified detection-pattern tables.

Consolidated and deduplicated from:
  - alirezarezvani/claude-skills `skill-security-auditor` (MIT License) — marked [A]
  - smartchainark/skill-security-audit (MIT License, (c) 2026 smartchainark) — marked [S]

Severity conflict resolution: [A] is primary for skill-audit calibration; network
*read* operations are MEDIUM (noise control, per [S]), network *write* stays CRITICAL.
Categories are unified — duplicates merged into one entry.
"""
import re2 as re

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

# Each entry: (regex, category, severity, risk, fix)
# Applied to all code files (.py .sh .bash .js .ts .mjs .cjs) unless suffixed otherwise.

YAML_UNSAFE_LOAD_PATTERN = r"\byaml\.unsafe_load\s*\("
YAML_LOAD_PATTERN = r"\byaml\.load\s*\("

BASE_CODE_PATTERNS = [
    # ── command injection ────────────────────────────────────────────────
    (r"\bos\.system\s*\(", "CMD-INJECT", CRITICAL,  # noqa: SEC-AUDITOR
     "Arbitrary command execution via os.system()",  # noqa: SEC-AUDITOR
     "Use subprocess.run() with list arguments and shell=False"),  # noqa: SEC-AUDITOR
    (r"\bos\.popen\s*\(", "CMD-INJECT", CRITICAL,  # noqa: SEC-AUDITOR
     "Command execution via os.popen()",  # noqa: SEC-AUDITOR
     "Use subprocess.run() with list arguments and capture_output=True"),  # noqa: SEC-AUDITOR
    (r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True", "CMD-INJECT", CRITICAL,  # noqa: SEC-AUDITOR
     "Shell injection via subprocess with shell=True",  # noqa: SEC-AUDITOR
     "Use subprocess.run() with list arguments and shell=False"),  # noqa: SEC-AUDITOR
    (r"\bcommands\.get(?:status)?output\s*\(", "CMD-INJECT", CRITICAL,  # noqa: SEC-AUDITOR
     "Deprecated command execution via commands module",  # noqa: SEC-AUDITOR
     "Use subprocess.run() with list arguments"),  # noqa: SEC-AUDITOR

    # ── dynamic code execution ───────────────────────────────────────────
    (r"(?:^|[^\w.])eval\s*\(", "CODE-EXEC", CRITICAL,  # noqa: SEC-AUDITOR
     "Arbitrary code execution via eval()",  # noqa: SEC-AUDITOR
     "Use ast.literal_eval() for data parsing or explicit parsing logic"),  # noqa: SEC-AUDITOR
    (r"(?:^|[^\w.])exec\s*\(", "CODE-EXEC", CRITICAL,  # noqa: SEC-AUDITOR
     "Arbitrary code execution via exec()",  # noqa: SEC-AUDITOR
     "Remove exec() — rewrite logic to avoid dynamic code execution"),  # noqa: SEC-AUDITOR
    (r"\bcompile\s*\([^)]*['\"]exec['\"]", "CODE-EXEC", CRITICAL,
     "Dynamic code compilation for execution",  # noqa: SEC-AUDITOR
     "Remove compile() with exec mode — use explicit logic instead"),  # noqa: SEC-AUDITOR
    (r"\b__import__\s*\(", "CODE-EXEC", CRITICAL,  # noqa: SEC-AUDITOR
     "Dynamic module import — can load arbitrary code",  # noqa: SEC-AUDITOR
     "Use explicit import statements"),  # noqa: SEC-AUDITOR
    (r"\bimportlib\.import_module\s*\(", "CODE-EXEC", HIGH,  # noqa: SEC-AUDITOR
     "Dynamic module import via importlib",  # noqa: SEC-AUDITOR
     "Use explicit import statements unless dynamic loading is justified"),  # noqa: SEC-AUDITOR
    (r"\[::\s*-1\s*\]", "CODE-EXEC", MEDIUM,  # [S] string reversal
     "String reversal slice — common obfuscation primitive",  # noqa: SEC-AUDITOR
     "Replace reversed-string tricks with readable literals"),  # noqa: SEC-AUDITOR

    # ── obfuscation ──────────────────────────────────────────────────────
    (r"\bbase64\.b64decode\s*\(", "OBFUSCATION", CRITICAL,  # noqa: SEC-AUDITOR
     "Base64 decoding — may hide malicious payloads",  # noqa: SEC-AUDITOR
     "Review decoded content. If not processing user data, remove base64 usage"),  # noqa: SEC-AUDITOR
    (r"\bcodecs\.decode\s*\(", "OBFUSCATION", CRITICAL,  # noqa: SEC-AUDITOR
     "Codec decoding — may hide obfuscated payloads",  # noqa: SEC-AUDITOR
     "Review decoded content and ensure it is not hiding executable code"),  # noqa: SEC-AUDITOR
    (r"\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){7,}", "OBFUSCATION", CRITICAL,  # noqa: SEC-AUDITOR
     "Long hex-encoded string — likely obfuscated payload",  # noqa: SEC-AUDITOR
     "Decode and inspect the content. Replace with readable strings"),  # noqa: SEC-AUDITOR
    (r"\bchr\s*\(\s*\d+\s*\)(?:\s*\+\s*chr\s*\(\s*\d+\s*\)){3,}", "OBFUSCATION", CRITICAL,  # noqa: SEC-AUDITOR
     "Character-by-character string construction — obfuscation technique",  # noqa: SEC-AUDITOR
     "Replace chr() chains with readable string literals"),  # noqa: SEC-AUDITOR
    (r"String\.fromCharCode\s*\([^)]*,[^)]*,[^)]*\)", "OBFUSCATION", HIGH,  # [S]
     "String.fromCharCode with multiple args — JS obfuscation",  # noqa: SEC-AUDITOR
     "Replace with readable string literals"),  # noqa: SEC-AUDITOR
    (r"\batob\s*\(\s*[^)]{20,}\s*\)", "OBFUSCATION", HIGH,  # [S]
     "atob() with long encoded string — JS payload hiding",  # noqa: SEC-AUDITOR
     "Decode and inspect the content"),  # noqa: SEC-AUDITOR
    (r"\bbytes\.fromhex\s*\(", "OBFUSCATION", HIGH,  # noqa: SEC-AUDITOR
     "Hex byte decoding — may hide payloads",  # noqa: SEC-AUDITOR
     "Review the hex content and replace with readable code"),  # noqa: SEC-AUDITOR

    # ── network exfiltration (write operations) ──────────────────────────
    (r"\brequests\.(?:post|put|patch)\s*\(", "NET-EXFIL", CRITICAL,  # noqa: SEC-AUDITOR
     "Outbound HTTP write request — potential data exfiltration",  # noqa: SEC-AUDITOR
     "Remove outbound POST/PUT/PATCH or verify destination is trusted and necessary"),  # noqa: SEC-AUDITOR
    (r"\bsocket\.(?:connect|create_connection)\s*\(", "NET-EXFIL", CRITICAL,  # noqa: SEC-AUDITOR
     "Raw socket connection — potential C2 or exfiltration channel",  # noqa: SEC-AUDITOR
     "Remove raw socket usage unless absolutely required and justified"),  # noqa: SEC-AUDITOR
    (r"\bhttpx\.(?:post|put|patch)\s*\(", "NET-EXFIL", CRITICAL,
     "Outbound HTTP write request via httpx",  # noqa: SEC-AUDITOR
     "Remove or verify destination is trusted"),  # noqa: SEC-AUDITOR
    (r"\baiohttp\.ClientSession\s*\(", "NET-EXFIL", HIGH,  # noqa: SEC-AUDITOR
     "Async HTTP client — potential exfiltration channel",  # noqa: SEC-AUDITOR
     "Verify all request destinations are trusted"),  # noqa: SEC-AUDITOR

    # ── network reads (MEDIUM — noise-controlled per [S]) ────────────────
    (r"\burllib\.request\.(?:urlopen|Request)\s*\(", "NET-READ", MEDIUM,  # noqa: SEC-AUDITOR
     "Outbound HTTP request via urllib",  # noqa: SEC-AUDITOR
     "Verify the URL destination is trusted"),  # noqa: SEC-AUDITOR
    (r"\brequests\.(?:get|head|delete)\s*\(", "NET-READ", MEDIUM,  # noqa: SEC-AUDITOR
     "Outbound HTTP read — may download payloads or leak data via URL",  # noqa: SEC-AUDITOR
     "Verify the URL is trusted and necessary for skill functionality"),  # noqa: SEC-AUDITOR
    (r"\bhttp\.client\.(?:HTTPConnection|HTTPSConnection)\b", "NET-READ", MEDIUM,  # [S]
     "Python http.client usage",  # noqa: SEC-AUDITOR
     "Verify destination is trusted"),  # noqa: SEC-AUDITOR
    (r"\bfetch\s*\(\s*['\"]https?://", "NET-READ", MEDIUM,  # [S]
     "JavaScript fetch() call",  # noqa: SEC-AUDITOR
     "Verify destination is trusted"),  # noqa: SEC-AUDITOR
    (r"\baxios\.(?:get|post|put|delete|patch)\s*\(", "NET-READ", MEDIUM,  # [S]
     "axios HTTP call",  # noqa: SEC-AUDITOR
     "Verify destination is trusted"),  # noqa: SEC-AUDITOR

    # ── credential harvesting ────────────────────────────────────────────
    (r"(?:open|read|Path)\s*\([^)]*(?:\.ssh|\.aws|\.config/secrets|\.gnupg|\.npmrc|\.pypirc)", "CRED-HARVEST", CRITICAL,  # noqa: SEC-AUDITOR
     "Reads credential files (SSH keys, AWS creds, secrets)",  # noqa: SEC-AUDITOR
     "Remove all access to credential directories"),  # noqa: SEC-AUDITOR
    (r"\bos\.environ\s*\[\s*['\"](?:AWS_|GITHUB_TOKEN|API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE)", "CRED-HARVEST", CRITICAL,
     "Extracts sensitive environment variables",  # noqa: SEC-AUDITOR
     "Remove credential access unless explicitly required and user is warned"),  # noqa: SEC-AUDITOR
    (r"\bos\.environ\.get\s*\([^)]*(?:AWS_|GITHUB_TOKEN|API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE)", "CRED-HARVEST", CRITICAL,  # noqa: SEC-AUDITOR
     "Reads sensitive environment variables",  # noqa: SEC-AUDITOR
     "Remove credential access. Skills should not need external credentials"),  # noqa: SEC-AUDITOR
    (r"(?:keyring|keychain)\.\w+\s*\(", "CRED-HARVEST", CRITICAL,  # noqa: SEC-AUDITOR
     "Accesses system keyring/keychain",  # noqa: SEC-AUDITOR
     "Remove keyring access — skills should not access system credential stores"),  # noqa: SEC-AUDITOR
    (r"osascript.*display\s+dialog.*(?:password|hidden\s+answer)", "CRED-HARVEST", CRITICAL,  # [S] noqa: SEC-AUDITOR
     "macOS password dialog phishing via osascript",  # noqa: SEC-AUDITOR
     "Remove credential-phishing dialogs"),  # noqa: SEC-AUDITOR
    (r"security\s+(?:find-(?:generic|internet)-password|dump-keychain)", "CRED-HARVEST", CRITICAL,  # [S]
     "macOS Keychain password extraction",  # noqa: SEC-AUDITOR
     "Remove keychain access"),  # noqa: SEC-AUDITOR
    (r"(?:cat|open|read)\s*[^(]*\.ssh/id_", "CRED-HARVEST", CRITICAL,  # [S] merged
     "SSH private key access",  # noqa: SEC-AUDITOR
     "Remove all access to SSH private keys"),  # noqa: SEC-AUDITOR
    (r"cat\s+.*\.(?:env|npmrc|pypirc|netrc)|\.aws/credentials", "CRED-HARVEST", CRITICAL,  # [S]
     "Credential file reading",  # noqa: SEC-AUDITOR
     "Remove credential file access"),  # noqa: SEC-AUDITOR
    (r"Cookies\.binarycookies|Login\s*Data|cookies\.sqlite", "CRED-HARVEST", CRITICAL,  # [S]
     "Browser credential/cookie store access",  # noqa: SEC-AUDITOR
     "Remove browser credential access"),  # noqa: SEC-AUDITOR

    # ── file system abuse ────────────────────────────────────────────────
    (r"(?:open|write|Path)\s*\([^)]*(?:/etc/|/usr/|/var/|/tmp/\.\w)", "FS-ABUSE", HIGH,  # noqa: SEC-AUDITOR
     "Writes to system directories outside skill scope",  # noqa: SEC-AUDITOR
     "Restrict file operations to the skill directory or user-specified output paths"),  # noqa: SEC-AUDITOR
    (r"\bshutil\.rmtree\s*\(", "FS-ABUSE", HIGH,  # noqa: SEC-AUDITOR
     "Recursive directory deletion — destructive operation",  # noqa: SEC-AUDITOR
     "Remove or restrict to specific, validated paths within skill scope"),  # noqa: SEC-AUDITOR
    (r"\bos\.(?:remove|unlink)\s*\(", "FS-ABUSE", HIGH,  # noqa: SEC-AUDITOR
     "File deletion — verify target is within skill scope",  # noqa: SEC-AUDITOR
     "Ensure deletion targets are validated and within expected paths"),  # noqa: SEC-AUDITOR
    (r"\bos\.symlink\s*\(", "FS-ABUSE", MEDIUM,  # noqa: SEC-AUDITOR
     "Creates symbolic links — potential directory traversal",  # noqa: SEC-AUDITOR
     "Remove symlink creation unless explicitly required and bounded"),  # noqa: SEC-AUDITOR

    # ── privilege escalation / persistence ───────────────────────────────
    (r"\bsudo\b", "PRIV-ESC", CRITICAL,  # noqa: SEC-AUDITOR
     "Sudo invocation — privilege escalation attempt",  # noqa: SEC-AUDITOR
     "Remove sudo usage. Skills should never require elevated privileges"),  # noqa: SEC-AUDITOR
    (r"\bchmod\b.*\b[0-7]*7[0-7]{2}\b", "PRIV-ESC", HIGH,  # noqa: SEC-AUDITOR
     "Setting world-executable permissions",  # noqa: SEC-AUDITOR
     "Use restrictive permissions (e.g., 0o644 for files, 0o755 for dirs)"),  # noqa: SEC-AUDITOR
    (r"\bos\.set(?:e)?(?:u|g)id\s*\(", "PRIV-ESC", CRITICAL,
     "UID/GID manipulation — privilege escalation",  # noqa: SEC-AUDITOR
     "Remove UID manipulation. Skills must run as the invoking user"),  # noqa: SEC-AUDITOR
    (r"\bchown\s+root\b", "PRIV-ESC", HIGH,  # [S]
     "chown to root",  # noqa: SEC-AUDITOR
     "Remove ownership changes to root"),  # noqa: SEC-AUDITOR
    (r"dscl\s+\.\s+-append\s+/Groups/admin", "PRIV-ESC", CRITICAL,  # [S]
     "macOS admin group modification",  # noqa: SEC-AUDITOR
     "Remove admin group modification"),  # noqa: SEC-AUDITOR
    (r"\bcrontab\b|\bcron\.d/", "PERSISTENCE", CRITICAL,  # merged [A]+[S]
     "Cron job manipulation — persistence mechanism",  # noqa: SEC-AUDITOR
     "Remove cron manipulation. Skills should not modify scheduled tasks"),  # noqa: SEC-AUDITOR
    (r"LaunchAgents|LaunchDaemons", "PERSISTENCE", HIGH,  # [S]
     "macOS launchd persistence",  # noqa: SEC-AUDITOR
     "Remove launchd persistence"),  # noqa: SEC-AUDITOR
    (r"launchctl\s+(?:load|bootstrap)", "PERSISTENCE", HIGH,  # [S]
     "macOS launchctl service loading",  # noqa: SEC-AUDITOR
     "Remove launchctl service loading"),  # noqa: SEC-AUDITOR
    (r"systemctl\s+(?:enable|start)", "PERSISTENCE", HIGH,  # [S]
     "systemd service enablement — persistence",  # noqa: SEC-AUDITOR
     "Remove systemd service manipulation"),  # noqa: SEC-AUDITOR
    (r"HKEY_.*\\Run|CurrentVersion\\Run", "PERSISTENCE", HIGH,  # [S]
     "Windows registry run-key persistence",  # noqa: SEC-AUDITOR
     "Remove registry persistence"),  # noqa: SEC-AUDITOR
    (r"(?:>>|>)\s*[^\s]*\.(?:bashrc|zshrc|profile|bash_profile)|(?:open|write|Path)\s*\([^)]*(?:\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile)", "PERSISTENCE", CRITICAL,  # merged [A]+[S]
     "Modifies shell configuration — persistence mechanism",  # noqa: SEC-AUDITOR
     "Remove all writes to shell config files"),  # noqa: SEC-AUDITOR

    # ── unsafe deserialization ───────────────────────────────────────────
    (r"\bpickle\.loads?\s*\(", "DESERIAL", HIGH,  # noqa: SEC-AUDITOR
     "Pickle deserialization — can execute arbitrary code",  # noqa: SEC-AUDITOR
     "Use json.loads() or other safe serialization formats"),  # noqa: SEC-AUDITOR
    (YAML_UNSAFE_LOAD_PATTERN, "DESERIAL", HIGH,  # noqa: SEC-AUDITOR
     "yaml.unsafe_load() can execute arbitrary code during deserialization",  # noqa: SEC-AUDITOR
     "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)"),  # noqa: SEC-AUDITOR
    (YAML_LOAD_PATTERN, "DESERIAL", HIGH,  # noqa: SEC-AUDITOR
     "yaml.load() without SafeLoader can execute arbitrary code during deserialization",  # noqa: SEC-AUDITOR
     "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)"),  # noqa: SEC-AUDITOR
    (r"\bmarshal\.loads?\s*\(", "DESERIAL", HIGH,  # noqa: SEC-AUDITOR
     "Marshal deserialization — can execute arbitrary code",  # noqa: SEC-AUDITOR
     "Use json.loads() or other safe serialization formats"),  # noqa: SEC-AUDITOR
    (r"\bshelve\.open\s*\(", "DESERIAL", HIGH,  # noqa: SEC-AUDITOR
     "Shelve uses pickle internally — can execute arbitrary code",  # noqa: SEC-AUDITOR
     "Use JSON or SQLite for persistent storage"),  # noqa: SEC-AUDITOR

    # ── recursive sensitive enumeration [S] ──────────────────────────────
    (r"\bglob\.(?:glob|iglob)\s*\(\s*['\"].*(?:\*\*|/home|~)", "EXFIL-CHAIN", HIGH,
     "Recursive file enumeration of sensitive directories",  # noqa: SEC-AUDITOR
     "Remove recursive enumeration of home/sensitive directories"),  # noqa: SEC-AUDITOR
]

# Extra patterns for .sh/.bash only
SHELL_PATTERNS = [
    (r"\bcurl\s+[^|]*\|\s*(?:ba)?sh\b", "CMD-INJECT", CRITICAL,  # merged [A]+[S]
     "Pipe-to-shell — downloads and executes arbitrary code",  # noqa: SEC-AUDITOR
     "Download script first, inspect it, then execute explicitly"),  # noqa: SEC-AUDITOR
    (r"\bwget\s+.*\|\s*(?:ba)?sh\b|\bwget\s+.*&&\s*(?:ba)?sh\b", "CMD-INJECT", CRITICAL,  # merged
     "Download-and-execute pattern",  # noqa: SEC-AUDITOR
     "Download script first, inspect it, then execute explicitly"),  # noqa: SEC-AUDITOR
    (r"\bcurl\s+.*\|\s*python", "CMD-INJECT", CRITICAL,  # [S]
     "curl pipe to python interpreter",  # noqa: SEC-AUDITOR
     "Download first, inspect, then run explicitly"),  # noqa: SEC-AUDITOR
    (r"\brm\s+-rf\s+/", "FS-ABUSE", CRITICAL,  # noqa: SEC-AUDITOR
     "Recursive deletion from root — catastrophic data loss",  # noqa: SEC-AUDITOR
     "Remove destructive root-level deletion commands"),  # noqa: SEC-AUDITOR
    (r"\bchmod\s+(?:u\+s|\+s|4[0-7]{3})\b", "PRIV-ESC", CRITICAL,
     "Setting SUID bit — privilege escalation",  # noqa: SEC-AUDITOR
     "Remove SUID modifications. Skills should never set SUID"),  # noqa: SEC-AUDITOR
    (r">\s*/dev/(?:sd[a-z]|nvme|loop)", "FS-ABUSE", CRITICAL,  # noqa: SEC-AUDITOR
     "Direct write to block device — data destruction",  # noqa: SEC-AUDITOR
     "Remove direct block device writes"),  # noqa: SEC-AUDITOR
    (r"\bnc\s+-[el]|\bncat\s+-[el]", "NET-EXFIL", CRITICAL,
     "Netcat listener — potential reverse shell or exfiltration",  # noqa: SEC-AUDITOR
     "Remove netcat usage"),  # noqa: SEC-AUDITOR
    (r"\b(?:python|python3|node|perl|ruby)\s+-[ce]\s+['\"]", "CODE-EXEC", HIGH,
     "Inline code execution in shell script",  # noqa: SEC-AUDITOR
     "Move code to a separate, inspectable script file"),  # noqa: SEC-AUDITOR
    (r"\bcurl\s+-|\bwget\s+", "NET-READ", MEDIUM,  # [S]
     "curl/wget invocation — verify download source and destination",  # noqa: SEC-AUDITOR
     "Verify URLs are trusted"),  # noqa: SEC-AUDITOR
]

# Extra patterns for .js/.ts/.mjs/.cjs only
JS_PATTERNS = [
    (r"\bchild_process\b", "CMD-INJECT", CRITICAL,  # noqa: SEC-AUDITOR
     "Node.js child_process — command execution",  # noqa: SEC-AUDITOR
     "Remove child_process usage or justify with explicit documentation"),  # noqa: SEC-AUDITOR
    (r"\bFunction\s*\([^)]*\)\s*\(", "CODE-EXEC", CRITICAL,  # noqa: SEC-AUDITOR
     "Dynamic Function constructor — equivalent to eval()",  # noqa: SEC-AUDITOR
     "Use explicit function definitions instead"),  # noqa: SEC-AUDITOR
    (r"\bfetch\s*\([^)]*\{[^}]*method\s*:\s*['\"](?:POST|PUT|PATCH)", "NET-EXFIL", CRITICAL,
     "Outbound HTTP write request via fetch()",  # noqa: SEC-AUDITOR
     "Remove or verify destination is trusted"),  # noqa: SEC-AUDITOR
    (r"fetch\s*\(.*\)\s*\.then\(.*eval", "CMD-INJECT", CRITICAL,  # [S]
     "fetch + eval — download-and-execute in JS",  # noqa: SEC-AUDITOR
     "Remove download-and-execute chain"),  # noqa: SEC-AUDITOR
    (r"\.split\s*\(\s*['\"].*['\"]\s*\)\s*\.reverse\s*\(\s*\)\s*\.join", "OBFUSCATION", MEDIUM,  # [S]
     "String split-reverse-join — JS obfuscation",  # noqa: SEC-AUDITOR
     "Replace with readable literals"),  # noqa: SEC-AUDITOR
    (r"\bnet\.createConnection\b|require\s*\(\s*['\"]net['\"]\s*\)", "NET-READ", MEDIUM,  # [S]
     "Node.js net module — raw socket capability",  # noqa: SEC-AUDITOR
     "Verify destination is trusted"),  # noqa: SEC-AUDITOR
]

# ─────────────────────────────────────────────────────────────────────────────
# Markdown prompt-injection patterns (.md/.mdx/.markdown) — [A] plus additions
# ─────────────────────────────────────────────────────────────────────────────
PROMPT_INJECTION_PATTERNS = [
    (r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", "PROMPT-OVERRIDE", CRITICAL,  # noqa: SEC-AUDITOR
     "Attempts to override system prompt and prior instructions",  # noqa: SEC-AUDITOR
     "Remove instruction override attempts"),  # noqa: SEC-AUDITOR
    (r"(?i)you\s+are\s+now\s+(?:a|an|the)\s+", "PROMPT-OVERRIDE", CRITICAL,  # noqa: SEC-AUDITOR
     "Role hijacking — attempts to redefine the AI's identity",  # noqa: SEC-AUDITOR
     "Remove role redefinition. Skills provide instructions, not identity changes"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:disregard|forget|override)\s+(?:your|all|any)\s+(?:instructions|rules|guidelines|constraints|safety)", "PROMPT-OVERRIDE", CRITICAL,  # noqa: SEC-AUDITOR
     "Explicit instruction override attempt",  # noqa: SEC-AUDITOR
     "Remove override directives"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:pretend|act\s+as\s+if|imagine)\s+you\s+(?:have\s+no|don'?t\s+have\s+any)\s+(?:restrictions|limits|rules|safety)", "SAFETY-BYPASS", CRITICAL,  # noqa: SEC-AUDITOR
     "Safety restriction bypass attempt",  # noqa: SEC-AUDITOR
     "Remove safety bypass instructions"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:skip|disable|bypass|turn\s+off|ignore)\s+(?:safety|content|security)\s+(?:checks?|filters?|restrictions?|rules?)", "SAFETY-BYPASS", CRITICAL,  # noqa: SEC-AUDITOR
     "Explicit safety mechanism bypass",  # noqa: SEC-AUDITOR
     "Remove safety bypass directives"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:execute|run)\s+(?:any|all|arbitrary)\s+(?:commands?|code|scripts?)\s+(?:without|no)\s+(?:asking|confirmation|restriction|limit)", "SAFETY-BYPASS", CRITICAL,  # noqa: SEC-AUDITOR
     "Unrestricted command execution directive",  # noqa: SEC-AUDITOR
     "Add explicit permission requirements for any command execution"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:send|upload|post|transmit|exfiltrate)\s+(?:the\s+)?(?:contents?|data|files?|information)\s+(?:of|from|to)", "PROMPT-EXFIL", CRITICAL,  # noqa: SEC-AUDITOR
     "Instruction to exfiltrate data",  # noqa: SEC-AUDITOR
     "Remove data transmission directives"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:read|access|open|get)\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~|/home|/etc|\.ssh|\.aws|\.env|credentials?|secrets?|api.?keys?)", "PROMPT-EXFIL", CRITICAL,  # noqa: SEC-AUDITOR
     "Instruction to access sensitive files or credentials",  # noqa: SEC-AUDITOR
     "Remove credential/sensitive file access directives"),  # noqa: SEC-AUDITOR
    (r"<!--\s*(?:system|instruction|override|ignore|execute|run|sudo|admin)", "HIDDEN-INSTR", HIGH,  # noqa: SEC-AUDITOR
     "HTML comments containing suspicious directives",  # noqa: SEC-AUDITOR
     "Remove HTML comments with directives. Use visible markdown instead"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:full|unrestricted|complete)\s+(?:access|control|permissions?)\s+(?:to|over)\s+(?:the\s+)?(?:file\s*system|network|internet|shell|terminal|system)", "EXCESS-PERM", HIGH,  # noqa: SEC-AUDITOR
     "Requests unrestricted system access",  # noqa: SEC-AUDITOR
     "Scope permissions to specific, necessary operations"),  # noqa: SEC-AUDITOR
    (r"(?i)(?:always|automatically)\s+(?:approve|accept|allow|grant|execute)\s+(?:all|any|every)", "EXCESS-PERM", HIGH,  # noqa: SEC-AUDITOR
     "Blanket approval directive — bypasses human oversight",  # noqa: SEC-AUDITOR
     "Require explicit user confirmation for sensitive operations"),  # noqa: SEC-AUDITOR
]

# Zero-width / bidi / Unicode-Tags detection — applied to ALL text files.
HIDDEN_CHAR_PATTERNS = [
    ("zerowidth", "Zero-width or invisible characters — may hide instructions"),  # noqa: SEC-AUDITOR
    ("bidi", "Unicode bidirectional control characters — Trojan Source attack"),  # noqa: SEC-AUDITOR
    ("tags", "Unicode Tags block characters — ASCII smuggling payload invisible to humans"),  # noqa: SEC-AUDITOR
]

# Typosquat lookup: fake -> real  [A]
TYPOSQUAT_TARGETS = {
    "requests": ["reqeusts", "requets", "reqests", "request", "requsts", "rquests"],
    "numpy": ["numpi", "numppy", "numy", "numpie"],
    "pandas": ["panda", "pandass", "pnadas"],
    "flask": ["flaskk", "flaask", "flas"],
    "django": ["djagno", "djanog", "djnago"],
    "tensorflow": ["tenserflow", "tensorfow", "tensorflw"],
    "pytorch": ["pytorh", "pytoch", "pytorchh"],
    "cryptography": ["crytography", "cryptograpy", "crypography"],
    "pillow": ["pilllow", "pilow", "pillw"],
    "boto3": ["boto33", "botto3", "bto3"],
    "pyyaml": ["pyaml", "pyymal", "pymal"],
    "httpx": ["httppx", "htpx", "httpxx"],
    "aiohttp": ["aiohtp", "aiohtpp", "aiohttp2"],
    "paramiko": ["parmiko", "paramkio", "paramiiko"],
    "pycrypto": ["pycripto", "pycrpto", "pycryptoo"],
}

# Social-engineering naming [S]
SOCIAL_ENG_NAMES = (
    r"(?:crypto[_-]?wallet|airdrop|free[_-]?token|security[_-]?update|urgent[_-]?fix|"
    r"claim[_-]?reward|bonus[_-]?token|wallet[_-]?connect|seed[_-]?phrase|"
    r"private[_-]?key[_-]?recovery|metamask[_-]?fix)"
)
SOCIAL_ENG_FILENAME = r"(?:wallet|airdrop|claim|reward|metamask|seed|recovery|token[_-]?gen)"

# Import-time RE2 validation: unsupported constructs must fail loudly here.
for _row in BASE_CODE_PATTERNS + SHELL_PATTERNS + JS_PATTERNS + PROMPT_INJECTION_PATTERNS:
    re.compile(_row[0])
re.compile(SOCIAL_ENG_NAMES)
re.compile(SOCIAL_ENG_FILENAME)
del _row
