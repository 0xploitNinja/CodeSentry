"""
CodeSentry - Security Rules Engine
Maps vulnerability patterns to OWASP Top 10 (Web/Mobile/AI), ASVS, MASVS, and AISVS
By: 0xploitNinja
"""

import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class StandardMapping:
    owasp_web: Optional[str] = None       # e.g., "A03:2021 - Injection"
    owasp_mobile: Optional[str] = None    # e.g., "M04 - Insufficient Input/Output Validation"
    owasp_ai: Optional[str] = None        # e.g., "LLM01 - Prompt Injection"
    asvs: Optional[str] = None            # e.g., "V5.3.4 - Query Parameterization"
    masvs: Optional[str] = None           # e.g., "MASVS-CODE-4"
    aisvs: Optional[str] = None           # e.g., "AISVS-3.1 - Input Validation"


@dataclass
class SecurityRule:
    rule_id: str
    name: str
    description: str
    impact: str
    remediation: str
    remediation_verification: str
    secure_example: str
    cwe: str
    severity: str  # Critical, High, Medium, Low, Informational
    confidence: str  # High, Medium, Low
    patterns: list = field(default_factory=list)
    languages: list = field(default_factory=list)  # empty = all languages
    standards: StandardMapping = field(default_factory=StandardMapping)
    detection_source: str = "Static Analysis"


# =============================================================================
# INJECTION RULES
# =============================================================================

INJECTION_RULES = [
    SecurityRule(
        rule_id="CS-INJ-001",
        name="SQL Injection",
        description="User-controlled input is incorporated into a database query without safe parameterization.",
        impact="Potential unauthorized access to or modification of application data, authentication bypass, or remote code execution.",
        remediation="Use parameterized database queries, enforce appropriate input validation and apply least-privilege database permissions.",
        remediation_verification="Confirm that user-controlled values are passed separately from query instructions and add automated security regression tests.",
        secure_example='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
        cwe="CWE-89",
        severity="High",
        confidence="High",
        patterns=[
            r'(?:execute|query|raw)\s*\(\s*[f"\'].*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*\{.*\}',
            r'(?:execute|query|raw)\s*\(\s*["\'].*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*["\']\s*%\s*',
            r'(?:execute|query|raw)\s*\(\s*["\'].*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*["\']\s*\+\s*',
            r'(?:execute|query|raw)\s*\(\s*["\'].*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*["\']\s*\.format\s*\(',
            r'\$\{.*\}.*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)',
            r'(?:SELECT|INSERT|UPDATE|DELETE)\s+.*\+\s*(?:req|request|params|query|body|input|args)',
            r'f["\'](?:SELECT|INSERT|UPDATE|DELETE)\s+',
            r'String\.Format\s*\(\s*"(?:SELECT|INSERT|UPDATE|DELETE)',
            r'"\s*\+\s*(?:request|req)\.',
        ],
        languages=["python", "javascript", "typescript", "java", "csharp", "go", "ruby", "php"],
        standards=StandardMapping(
            owasp_web="A03:2021 - Injection",
            owasp_mobile="M04 - Insufficient Input/Output Validation",
            asvs="V1.5.4 - Query Parameterization",
            masvs="MASVS-CODE-4",
        ),
    ),
    SecurityRule(
        rule_id="CS-INJ-002",
        name="Command Injection",
        description="User-controlled input is passed to a system command execution function without sanitization.",
        impact="Remote code execution on the server, allowing an attacker to run arbitrary commands with application privileges.",
        remediation="Avoid calling OS commands with user input. If necessary, use allowlists for permitted values and avoid shell=True.",
        remediation_verification="Verify that no user-controlled data reaches command execution functions and add tests for command injection payloads.",
        secure_example='subprocess.run(["ls", "-la", safe_path], shell=False, check=True)',
        cwe="CWE-78",
        severity="Critical",
        confidence="High",
        patterns=[
            r'os\.system\s*\(.*(?:request|input|args|params|query|argv)',
            r'os\.popen\s*\(.*(?:request|input|args|params|query|argv)',
            r'subprocess\.(?:call|run|Popen|check_output)\s*\(.*shell\s*=\s*True',
            r'subprocess\.(?:call|run|Popen|check_output)\s*\(\s*f["\']',
            r'exec\s*\(\s*(?:request|input|args|params|query)',
            r'child_process\.exec\s*\(',
            r'Runtime\.getRuntime\(\)\.exec\s*\(',
            r'ProcessBuilder\s*\(.*(?:request|input|params)',
            r'os/exec\.Command\s*\(.*(?:r\.Form|r\.URL|input)',
            r'system\s*\(\s*\$',
            r'`.*\$\{.*(?:req|request|input|params).*\}`',
        ],
        languages=["python", "javascript", "typescript", "java", "go", "ruby", "php"],
        standards=StandardMapping(
            owasp_web="A03:2021 - Injection",
            owasp_mobile="M04 - Insufficient Input/Output Validation",
            asvs="V1.2.2 - OS Command Injection Prevention",
            masvs="MASVS-CODE-4",
        ),
    ),
    SecurityRule(
        rule_id="CS-INJ-003",
        name="NoSQL Injection",
        description="User-controlled input is used in NoSQL queries without proper sanitization, allowing query manipulation.",
        impact="Unauthorized data access, authentication bypass, or data manipulation in NoSQL databases.",
        remediation="Sanitize and validate all user inputs before incorporating into NoSQL queries. Use query builders or ODMs with parameterized inputs.",
        remediation_verification="Confirm that user input cannot modify query logic and test with NoSQL injection payloads.",
        secure_example='db.users.find({"email": sanitize(user_email)})',
        cwe="CWE-943",
        severity="High",
        confidence="Medium",
        patterns=[
            r'\$(?:where|ne|gt|lt|gte|lte|in|nin|regex|exists|or|and)\b.*(?:req|request|input|body|params)',
            r'\.find\s*\(\s*\{.*(?:req\.|request\.|body\.|params\.)',
            r'\.(?:find|findOne|update|delete|remove)\s*\(\s*(?:req\.body|req\.query|req\.params)',
            r'JSON\.parse\s*\(\s*(?:req|request)',
        ],
        languages=["javascript", "typescript", "python"],
        standards=StandardMapping(
            owasp_web="A03:2021 - Injection",
            asvs="V1.5.4 - Query Parameterization",
        ),
    ),
    SecurityRule(
        rule_id="CS-INJ-004",
        name="LDAP Injection",
        description="User-controlled input is included in LDAP queries without escaping, enabling query manipulation.",
        impact="Authentication bypass, unauthorized directory access, or information disclosure.",
        remediation="Use LDAP query parameterization or escape special LDAP characters in user input.",
        remediation_verification="Verify LDAP queries use escaped or parameterized user input and test with LDAP injection payloads.",
        secure_example='ldap.filter.escape_filter_chars(user_input)',
        cwe="CWE-90",
        severity="High",
        confidence="Medium",
        patterns=[
            r'ldap\.search\s*\(.*(?:f["\']|\.format|%\s*\()',
            r'(?:search_s|search_ext_s)\s*\(.*(?:f["\']|\.format|%\s*\()',
            r'(?:DirContext|InitialDirContext).*(?:search|lookup)\s*\(.*\+',
        ],
        languages=["python", "java"],
        standards=StandardMapping(
            owasp_web="A03:2021 - Injection",
            asvs="V1.5.7 - LDAP Injection Prevention",
        ),
    ),
    SecurityRule(
        rule_id="CS-INJ-005",
        name="XPath Injection",
        description="User-controlled input is included in XPath queries without sanitization.",
        impact="Unauthorized access to XML data, authentication bypass, or information disclosure.",
        remediation="Use parameterized XPath queries or validate and sanitize user input before including in XPath expressions.",
        remediation_verification="Confirm XPath queries do not incorporate raw user input and test with XPath injection payloads.",
        secure_example='tree.xpath("//user[@id=$id]", id=user_id)',
        cwe="CWE-643",
        severity="High",
        confidence="Medium",
        patterns=[
            r'xpath\s*\(.*(?:f["\']|\.format|%\s*\(|\+\s*(?:req|request|input))',
            r'XPathFactory.*(?:evaluate|compile)\s*\(.*\+',
        ],
        languages=["python", "java"],
        standards=StandardMapping(
            owasp_web="A03:2021 - Injection",
            asvs="V1.5.6 - XPath Injection Prevention",
        ),
    ),
    SecurityRule(
        rule_id="CS-INJ-006",
        name="Server-Side Template Injection (SSTI)",
        description="User-controlled input is passed directly to a template engine for rendering, allowing server-side code execution.",
        impact="Remote code execution, server compromise, data exfiltration.",
        remediation="Never pass user input directly to template render functions. Use sandboxed template environments and pre-defined templates.",
        remediation_verification="Verify that templates are loaded from files, not constructed from user input, and test with SSTI payloads.",
        secure_example='render_template("page.html", name=user_name)  # Jinja2 with file template',
        cwe="CWE-1336",
        severity="Critical",
        confidence="High",
        patterns=[
            r'(?:Template|Environment)\s*\(.*(?:request|input|args|params|body)',
            r'render_template_string\s*\(.*(?:request|input|args|params)',
            r'Jinja2\s*\(.*string_source',
            r'\.from_string\s*\(.*(?:request|input|args|params)',
            r'nunjucks\.renderString\s*\(',
            r'Handlebars\.compile\s*\(.*(?:req|request|input)',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_web="A03:2021 - Injection",
            asvs="V1.2.5 - Template Injection Prevention",
        ),
    ),
]

# =============================================================================
# AUTHENTICATION & SESSION RULES
# =============================================================================

AUTH_RULES = [
    SecurityRule(
        rule_id="CS-AUTH-001",
        name="Hardcoded Credentials",
        description="Credentials (passwords, API keys, tokens, secrets) are hardcoded in the source code.",
        impact="Credential exposure through source code access, version control, or decompilation, leading to unauthorized access.",
        remediation="Store credentials in environment variables, a secrets manager (e.g., AWS Secrets Manager, HashiCorp Vault), or encrypted configuration files.",
        remediation_verification="Confirm no credentials remain in source code, secrets are loaded from secure storage, and git history is cleaned if previously committed.",
        secure_example='api_key = os.environ.get("API_KEY")',
        cwe="CWE-798",
        severity="Critical",
        confidence="High",
        patterns=[
            r'(?:password|passwd|pwd|secret|api_key|apikey|api_secret|token|auth_token|access_token|private_key|secret_key|db_password|database_password)\s*=\s*["\'][^"\']{8,}["\']',
            r'(?:PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\s*=\s*["\'][^"\']{8,}["\']',
            r'(?:Bearer|Basic)\s+[A-Za-z0-9+/=]{20,}',
            r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}',
            r'(?:sk|pk)[-_](?:live|test)[-_][A-Za-z0-9]{20,}',
            r'AKIA[0-9A-Z]{16}',
            r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----',
            r'(?:mongodb|postgres|mysql|redis|amqp)://[^/\s]+:[^@/\s]+@',
        ],
        languages=[],
        standards=StandardMapping(
            owasp_web="A07:2021 - Identification and Authentication Failures",
            owasp_mobile="M01 - Improper Credential Usage",
            asvs="V6.2.4 - Credential Storage",
            masvs="MASVS-STORAGE-1",
        ),
    ),
    SecurityRule(
        rule_id="CS-AUTH-002",
        name="Weak Password Hashing",
        description="Passwords are hashed using weak or deprecated algorithms (MD5, SHA1, SHA256 without salting/key stretching).",
        impact="Password compromise through rainbow table attacks, brute force, or collision attacks.",
        remediation="Use purpose-built password hashing algorithms: bcrypt, scrypt, or Argon2id with appropriate work factors.",
        remediation_verification="Confirm all password hashing uses bcrypt/scrypt/Argon2id with adequate cost parameters and add regression tests.",
        secure_example='hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))',
        cwe="CWE-916",
        severity="High",
        confidence="Medium",
        patterns=[
            r'(?:hashlib\.)?(?:md5|sha1|sha256|sha512)\s*\(.*(?:password|passwd|pwd)',
            r'MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-1|SHA1|SHA-256)["\']',
            r'crypto\.createHash\s*\(\s*["\'](?:md5|sha1|sha256)["\']',
            r'(?:MD5|SHA1)\.(?:Create|HashData)\s*\(',
            r'hashlib\.(?:md5|sha1)\s*\(',
        ],
        languages=["python", "javascript", "typescript", "java", "csharp", "go"],
        standards=StandardMapping(
            owasp_web="A02:2021 - Cryptographic Failures",
            owasp_mobile="M10 - Insufficient Cryptography",
            asvs="V6.4.1 - Password Hashing",
            masvs="MASVS-CRYPTO-1",
        ),
    ),
    SecurityRule(
        rule_id="CS-AUTH-003",
        name="Missing Authentication Check",
        description="An API endpoint or route handler lacks authentication middleware or access control checks.",
        impact="Unauthorized access to protected resources, data, or functionality.",
        remediation="Apply authentication middleware to all protected routes and enforce access control checks at the controller level.",
        remediation_verification="Verify all sensitive endpoints require authentication and test with unauthenticated requests.",
        secure_example='@app.route("/admin", methods=["GET"])\n@login_required\ndef admin_panel():',
        cwe="CWE-306",
        severity="High",
        confidence="Low",
        patterns=[
            r'@app\.route\s*\(\s*["\'](?:/admin|/api/(?:users|accounts|settings|config|internal))',
            r'router\.(?:get|post|put|delete|patch)\s*\(\s*["\'](?:/admin|/api/(?:users|accounts|settings|config|internal)).*(?:req|request)\s*,\s*(?:res|response)',
            r'@(?:Get|Post|Put|Delete|Patch)Mapping\s*\(\s*["\'](?:/admin|/api/(?:users|accounts|settings))',
        ],
        languages=["python", "javascript", "typescript", "java"],
        standards=StandardMapping(
            owasp_web="A01:2021 - Broken Access Control",
            owasp_mobile="M03 - Insecure Authentication/Authorization",
            asvs="V8.1.1 - Access Control Verification",
            masvs="MASVS-AUTH-1",
        ),
    ),
    SecurityRule(
        rule_id="CS-AUTH-004",
        name="Insecure JWT Configuration",
        description="JWT implementation uses insecure algorithms (none), lacks expiration, or exposes secrets.",
        impact="Token forgery, authentication bypass, or session hijacking.",
        remediation="Use strong signing algorithms (RS256/ES256), enforce expiration, validate all claims, and store secrets securely.",
        remediation_verification="Verify JWT uses secure algorithms, tokens have expiration, and signing keys are stored in secure configuration.",
        secure_example='jwt.encode(payload, private_key, algorithm="RS256")',
        cwe="CWE-347",
        severity="High",
        confidence="Medium",
        patterns=[
            r'algorithm\s*=\s*["\'](?:none|HS256)["\']',
            r'algorithms\s*=\s*\[.*["\']none["\']',
            r'jwt\.(?:encode|sign)\s*\(.*["\'](?:secret|password|key123|mysecret)["\']',
            r'verify\s*[:=]\s*(?:false|False)',
            r'options\s*[:=]\s*\{.*verify\s*[:=]\s*(?:false|False)',
            r'JWT\.decode\s*\(.*verify\s*=\s*False',
        ],
        languages=["python", "javascript", "typescript", "java"],
        standards=StandardMapping(
            owasp_web="A07:2021 - Identification and Authentication Failures",
            asvs="V9.1.1 - Token-based Session Management",
        ),
    ),
    SecurityRule(
        rule_id="CS-AUTH-005",
        name="Insecure Session Configuration",
        description="Session cookies lack security flags (Secure, HttpOnly, SameSite) or use predictable session IDs.",
        impact="Session hijacking via XSS, network interception, or cross-site request forgery.",
        remediation="Set Secure, HttpOnly, and SameSite flags on all session cookies. Use cryptographically random session IDs.",
        remediation_verification="Verify session cookies include all security flags and session IDs are generated with a CSPRNG.",
        secure_example='app.config["SESSION_COOKIE_SECURE"] = True\napp.config["SESSION_COOKIE_HTTPONLY"] = True\napp.config["SESSION_COOKIE_SAMESITE"] = "Lax"',
        cwe="CWE-614",
        severity="Medium",
        confidence="Medium",
        patterns=[
            r'(?:SESSION_COOKIE_SECURE|cookie_secure)\s*=\s*(?:False|false)',
            r'(?:SESSION_COOKIE_HTTPONLY|httponly)\s*[:=]\s*(?:False|false)',
            r'(?:SESSION_COOKIE_SAMESITE|samesite)\s*[:=]\s*(?:None|["\']None["\'])',
            r'httpOnly\s*:\s*false',
            r'secure\s*:\s*false',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_web="A07:2021 - Identification and Authentication Failures",
            asvs="V7.4.1 - Cookie Security",
            masvs="MASVS-AUTH-2",
        ),
    ),
]

# =============================================================================
# CRYPTOGRAPHIC FAILURE RULES
# =============================================================================

CRYPTO_RULES = [
    SecurityRule(
        rule_id="CS-CRYPTO-001",
        name="Weak Cryptographic Algorithm",
        description="Application uses deprecated or cryptographically weak algorithms (DES, 3DES, RC4, MD5, SHA1 for integrity).",
        impact="Data exposure through cryptographic attacks, compromised data integrity, or broken confidentiality.",
        remediation="Use AES-256-GCM for encryption, SHA-256 or higher for integrity, and RSA-2048+ or ECDSA for asymmetric operations.",
        remediation_verification="Confirm all cryptographic operations use approved algorithms and key sizes per industry standards.",
        secure_example='cipher = AES.new(key, AES.MODE_GCM)',
        cwe="CWE-327",
        severity="High",
        confidence="High",
        patterns=[
            r'(?:DES|DESede|RC4|RC2|Blowfish|ARC4)\s*[\.(]',
            r'AES\.(?:MODE_ECB|new\s*\(.*MODE_ECB)',
            r'Cipher\.getInstance\s*\(\s*["\'](?:DES|DESede|RC4|AES/ECB)',
            r'createCipher(?:iv)?\s*\(\s*["\'](?:des|rc4|aes-128-ecb)',
            r'(?:DES|TripleDES|RC2)\.Create\s*\(',
        ],
        languages=["python", "javascript", "typescript", "java", "csharp", "go"],
        standards=StandardMapping(
            owasp_web="A02:2021 - Cryptographic Failures",
            owasp_mobile="M10 - Insufficient Cryptography",
            asvs="V11.2.1 - Approved Cryptographic Algorithms",
            masvs="MASVS-CRYPTO-1",
        ),
    ),
    SecurityRule(
        rule_id="CS-CRYPTO-002",
        name="Hardcoded Cryptographic Key",
        description="Cryptographic keys or initialization vectors are hardcoded in source code.",
        impact="Encryption bypass if keys are exposed through source code access, defeating all cryptographic protections.",
        remediation="Generate keys using a CSPRNG, store them in a key management system, and rotate them periodically.",
        remediation_verification="Confirm keys are loaded from secure key management and not present in source code or version history.",
        secure_example='key = os.urandom(32)  # or load from KMS',
        cwe="CWE-321",
        severity="Critical",
        confidence="Medium",
        patterns=[
            r'(?:aes_key|encryption_key|cipher_key|secret_key|iv|nonce)\s*=\s*b?["\'][A-Za-z0-9+/=]{16,}["\']',
            r'(?:AES|DES|Cipher).*(?:key|iv)\s*=\s*["\'][^"\']{16,}["\']',
            r'SecretKeySpec\s*\(\s*["\'][^"\']+["\']',
        ],
        languages=[],
        standards=StandardMapping(
            owasp_web="A02:2021 - Cryptographic Failures",
            owasp_mobile="M10 - Insufficient Cryptography",
            asvs="V11.4.1 - Key Management",
            masvs="MASVS-CRYPTO-2",
        ),
    ),
    SecurityRule(
        rule_id="CS-CRYPTO-003",
        name="Insecure Random Number Generation",
        description="Application uses non-cryptographic random number generators for security-sensitive operations.",
        impact="Predictable tokens, session IDs, or cryptographic keys that can be guessed by attackers.",
        remediation="Use cryptographically secure random number generators (os.urandom, secrets module, SecureRandom).",
        remediation_verification="Confirm all security-sensitive random values use a CSPRNG and test for predictability.",
        secure_example='import secrets\ntoken = secrets.token_hex(32)',
        cwe="CWE-330",
        severity="High",
        confidence="Medium",
        patterns=[
            r'random\.(?:random|randint|choice|randrange|uniform)\s*\(.*(?:token|session|password|key|nonce|salt|otp|code|pin)',
            r'Math\.random\s*\(\).*(?:token|session|password|key|nonce|otp)',
            r'java\.util\.Random\b(?!.*Secure)',
            r'rand\.(?:Intn|Int31|Float64)\s*\(.*(?:token|session|key)',
        ],
        languages=["python", "javascript", "typescript", "java", "go"],
        standards=StandardMapping(
            owasp_web="A02:2021 - Cryptographic Failures",
            owasp_mobile="M10 - Insufficient Cryptography",
            asvs="V11.3.1 - Random Values",
            masvs="MASVS-CRYPTO-1",
        ),
    ),
    SecurityRule(
        rule_id="CS-CRYPTO-004",
        name="Insecure TLS/SSL Configuration",
        description="Application disables TLS certificate verification or allows insecure SSL/TLS protocol versions.",
        impact="Man-in-the-middle attacks, data interception, or communication with impersonated servers.",
        remediation="Enable certificate verification, use TLS 1.2 or higher, and configure proper certificate chains.",
        remediation_verification="Confirm TLS certificate verification is enabled and only TLS 1.2+ is accepted in all HTTP clients.",
        secure_example='requests.get(url, verify=True)  # default, verify certs',
        cwe="CWE-295",
        severity="High",
        confidence="High",
        patterns=[
            r'verify\s*=\s*False',
            r'CERT_NONE',
            r'InsecureRequestWarning',
            r'check_hostname\s*=\s*False',
            r'rejectUnauthorized\s*:\s*false',
            r'NODE_TLS_REJECT_UNAUTHORIZED.*["\']0["\']',
            r'SSLv2|SSLv3|TLSv1(?:\.0)?["\'\s,)]',
            r'setHostnameVerifier\s*\(\s*(?:ALLOW_ALL|NoopHostnameVerifier)',
            r'TrustAllCerts|AcceptAllCerts|InsecureTrust',
        ],
        languages=[],
        standards=StandardMapping(
            owasp_web="A02:2021 - Cryptographic Failures",
            owasp_mobile="M05 - Insecure Communication",
            asvs="V12.1.1 - TLS Configuration",
            masvs="MASVS-NETWORK-1",
        ),
    ),
]

# =============================================================================
# XSS AND OUTPUT ENCODING RULES
# =============================================================================

XSS_RULES = [
    SecurityRule(
        rule_id="CS-XSS-001",
        name="Cross-Site Scripting (XSS)",
        description="User-controlled input is reflected in HTML output without proper encoding or sanitization.",
        impact="Session hijacking, credential theft, defacement, or malware distribution via injected scripts.",
        remediation="Apply context-appropriate output encoding (HTML, JavaScript, URL, CSS) for all user-controlled data. Use auto-escaping template engines.",
        remediation_verification="Confirm all user output is encoded for its context and test with XSS payloads across all reflection points.",
        secure_example='<!-- Jinja2 auto-escaping -->\n{{ user_input | e }}',
        cwe="CWE-79",
        severity="High",
        confidence="Medium",
        patterns=[
            r'innerHTML\s*=\s*(?!.*sanitize|.*DOMPurify)',
            r'\.html\s*\(\s*(?:req|request|input|params|query|data|user)',
            r'document\.write\s*\(.*(?:location|document\.URL|document\.referrer)',
            r'outerHTML\s*=',
            r'insertAdjacentHTML\s*\(',
            r'v-html\s*=\s*["\']',
            r'dangerouslySetInnerHTML',
            r'\|\s*safe\b',
            r'Markup\s*\(.*(?:request|input|args)',
            r'render_template_string\s*\(.*(?:request|input)',
            r'<%[-=]?\s*.*(?:params|request|query)',
        ],
        languages=["javascript", "typescript", "python", "ruby", "java", "php"],
        standards=StandardMapping(
            owasp_web="A03:2021 - Injection",
            owasp_mobile="M04 - Insufficient Input/Output Validation",
            asvs="V1.3.3 - Output Encoding",
            masvs="MASVS-CODE-4",
        ),
    ),
]

# =============================================================================
# ACCESS CONTROL RULES
# =============================================================================

ACCESS_CONTROL_RULES = [
    SecurityRule(
        rule_id="CS-AC-001",
        name="Insecure Direct Object Reference (IDOR)",
        description="Resources are accessed using user-supplied identifiers without authorization verification.",
        impact="Unauthorized access to other users' data, records, or resources through ID manipulation.",
        remediation="Implement authorization checks for every resource access. Use indirect references or verify ownership before serving data.",
        remediation_verification="Confirm every data access verifies the requesting user's authorization and test with cross-user ID manipulation.",
        secure_example='user = get_current_user()\norder = Order.query.filter_by(id=order_id, user_id=user.id).first_or_404()',
        cwe="CWE-639",
        severity="High",
        confidence="Low",
        patterns=[
            r'\.(?:get|find|findById|findOne|objects\.get)\s*\(\s*(?:req\.|request\.|params\.|args\.)',
            r'\.query\.get\s*\(\s*(?:request|args|params)',
            r'WHERE\s+id\s*=.*(?:req\.|request\.|params\.)',
        ],
        languages=["python", "javascript", "typescript", "java"],
        standards=StandardMapping(
            owasp_web="A01:2021 - Broken Access Control",
            owasp_mobile="M03 - Insecure Authentication/Authorization",
            asvs="V8.2.1 - Object Level Access Control",
        ),
    ),
    SecurityRule(
        rule_id="CS-AC-002",
        name="Missing CSRF Protection",
        description="State-changing endpoints lack Cross-Site Request Forgery tokens or validation.",
        impact="Attackers can forge requests on behalf of authenticated users, leading to unauthorized actions.",
        remediation="Implement CSRF tokens for all state-changing requests. Use SameSite cookie attributes and verify Origin/Referer headers.",
        remediation_verification="Confirm CSRF tokens are present and validated on all state-changing endpoints and test with cross-origin requests.",
        secure_example='from flask_wtf.csrf import CSRFProtect\ncsrf = CSRFProtect(app)',
        cwe="CWE-352",
        severity="Medium",
        confidence="Low",
        patterns=[
            r'csrf\s*[:=]\s*(?:false|False|disabled)',
            r'WTF_CSRF_ENABLED\s*=\s*False',
            r'@csrf_exempt',
            r'csrf_enabled\s*=\s*False',
            r'disable.*csrf',
        ],
        languages=["python", "javascript", "typescript", "java"],
        standards=StandardMapping(
            owasp_web="A01:2021 - Broken Access Control",
            asvs="V8.2.2 - CSRF Prevention",
        ),
    ),
    SecurityRule(
        rule_id="CS-AC-003",
        name="CORS Misconfiguration",
        description="Cross-Origin Resource Sharing policy allows any origin or reflects the Origin header without validation.",
        impact="Cross-origin data theft, credential exfiltration, or unauthorized API access from malicious websites.",
        remediation="Restrict CORS to specific trusted origins. Never use wildcard (*) with credentials. Validate Origin headers server-side.",
        remediation_verification="Confirm CORS policy allows only trusted origins and credentials are not exposed to arbitrary origins.",
        secure_example='CORS(app, origins=["https://app.example.com"])',
        cwe="CWE-942",
        severity="Medium",
        confidence="High",
        patterns=[
            r'Access-Control-Allow-Origin.*\*',
            r'(?:CORS|cors)\s*\(\s*(?:app)?\s*\)',
            r'origin\s*:\s*(?:true|["\']\*["\'])',
            r'Access-Control-Allow-Credentials.*true.*Access-Control-Allow-Origin.*\*',
            r'(?:allowedOrigins|allowed_origins)\s*[:=]\s*\[?\s*["\']\*["\']',
        ],
        languages=[],
        standards=StandardMapping(
            owasp_web="A01:2021 - Broken Access Control",
            asvs="V13.5.2 - CORS Configuration",
        ),
    ),
]

# =============================================================================
# SSRF AND PATH TRAVERSAL RULES
# =============================================================================

SSRF_PATH_RULES = [
    SecurityRule(
        rule_id="CS-SSRF-001",
        name="Server-Side Request Forgery (SSRF)",
        description="User-controlled URLs or hostnames are used in server-side HTTP requests without validation.",
        impact="Access to internal services, cloud metadata endpoints, port scanning, or remote code execution.",
        remediation="Validate and allowlist permitted URLs/hosts. Block internal/private IP ranges. Use a URL parser to verify the destination.",
        remediation_verification="Confirm URL validation prevents access to internal resources and test with internal IP and metadata endpoint payloads.",
        secure_example='from urllib.parse import urlparse\nparsed = urlparse(url)\nif parsed.hostname not in ALLOWED_HOSTS:\n    raise ValueError("Host not allowed")',
        cwe="CWE-918",
        severity="High",
        confidence="Medium",
        patterns=[
            r'requests\.(?:get|post|put|delete|head|patch)\s*\(\s*(?:req\.|request\.|args\.|params\.|body\.|input)',
            r'urllib\.request\.urlopen\s*\(\s*(?:request|input|args|params)',
            r'http\.(?:Get|Post|Do)\s*\(\s*(?:r\.Form|r\.URL|input)',
            r'fetch\s*\(\s*(?:req\.|request\.|body\.|params\.|query\.)',
            r'axios\.(?:get|post)\s*\(\s*(?:req\.|request\.|body\.)',
            r'HttpClient.*(?:GetAsync|PostAsync|SendAsync)\s*\(.*(?:request|input|params)',
            r'URL\s*\(\s*(?:request|input|params)',
        ],
        languages=["python", "javascript", "typescript", "java", "go", "csharp"],
        standards=StandardMapping(
            owasp_web="A10:2021 - Server-Side Request Forgery",
            asvs="V4.3.1 - SSRF Prevention",
        ),
    ),
    SecurityRule(
        rule_id="CS-PATH-001",
        name="Path Traversal",
        description="User-controlled input is used to construct file paths without proper validation, allowing directory traversal.",
        impact="Unauthorized access to files outside the intended directory, including system files, configuration, and credentials.",
        remediation="Validate and canonicalize file paths. Use os.path.realpath() to resolve paths and verify they remain within the intended directory.",
        remediation_verification="Confirm file paths are validated against an allowlist or root directory and test with ../ traversal payloads.",
        secure_example='import os\nbase = "/app/uploads"\npath = os.path.realpath(os.path.join(base, filename))\nif not path.startswith(base):\n    raise ValueError("Path traversal detected")',
        cwe="CWE-22",
        severity="High",
        confidence="Medium",
        patterns=[
            r'open\s*\(\s*(?:request|input|args|params|body|filename|path).*(?:\+|\.format|f["\'])',
            r'os\.path\.join\s*\(.*(?:request|input|args|params|body)',
            r'send_file\s*\(\s*(?:request|input|args|params)',
            r'sendFile\s*\(\s*(?:req\.|request\.|params\.|body\.)',
            r'File\s*\(\s*(?:request|input|params).*(?:getPath|toPath)',
            r'path\.join\s*\(.*(?:req\.|request\.|params\.|body\.)',
            r'\.\./',
        ],
        languages=["python", "javascript", "typescript", "java", "go"],
        standards=StandardMapping(
            owasp_web="A01:2021 - Broken Access Control",
            asvs="V5.3.1 - File Path Validation",
        ),
    ),
]

# =============================================================================
# DESERIALIZATION AND DATA INTEGRITY RULES
# =============================================================================

DESERIALIZATION_RULES = [
    SecurityRule(
        rule_id="CS-DESER-001",
        name="Insecure Deserialization",
        description="Application deserializes untrusted data using unsafe functions that can execute arbitrary code.",
        impact="Remote code execution, privilege escalation, or denial of service through malicious serialized objects.",
        remediation="Avoid deserializing untrusted data. Use safe serialization formats (JSON) instead of pickle/marshal. If unavoidable, use allowlists for permitted classes.",
        remediation_verification="Confirm no untrusted data reaches unsafe deserialization functions and test with crafted serialization payloads.",
        secure_example='import json\ndata = json.loads(request.data)  # Safe: JSON instead of pickle',
        cwe="CWE-502",
        severity="Critical",
        confidence="High",
        patterns=[
            r'pickle\.loads?\s*\(.*(?:request|input|data|body|file)',
            r'yaml\.(?:load|unsafe_load)\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)',
            r'marshal\.loads?\s*\(',
            r'shelve\.open\s*\(.*(?:request|input)',
            r'ObjectInputStream\s*\(',
            r'(?:unserialize|json_decode)\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE)',
            r'eval\s*\(\s*(?:request|input|body|data|params)',
            r'JSON\.parse\s*\(.*(?:eval|Function)',
        ],
        languages=["python", "java", "php", "javascript", "ruby"],
        standards=StandardMapping(
            owasp_web="A08:2021 - Software and Data Integrity Failures",
            asvs="V2.5.1 - Deserialization Controls",
        ),
    ),
]

# =============================================================================
# LOGGING AND MONITORING RULES
# =============================================================================

LOGGING_RULES = [
    SecurityRule(
        rule_id="CS-LOG-001",
        name="Sensitive Data in Logs",
        description="Sensitive information (passwords, tokens, credit card numbers, PII) is written to log output.",
        impact="Credential or PII exposure through log files, log aggregation systems, or monitoring dashboards.",
        remediation="Sanitize sensitive data before logging. Use structured logging with field-level redaction. Never log credentials or full payment card numbers.",
        remediation_verification="Confirm log statements do not include sensitive data and implement automated log scanning for PII/credentials.",
        secure_example='logger.info("User login", extra={"user_id": user.id})  # No password logged',
        cwe="CWE-532",
        severity="Medium",
        confidence="Medium",
        patterns=[
            r'(?:log(?:ger)?|print|console)\s*\.?\s*(?:info|debug|warn|error|log|warning|critical|fatal)\s*\(.*(?:password|passwd|pwd|secret|token|api_key|credit_card|ssn|card_number|cvv)',
            r'print\s*\(.*(?:password|token|secret|api_key|credit_card)',
            r'System\.out\.print(?:ln)?\s*\(.*(?:password|token|secret)',
            r'fmt\.Print(?:ln|f)?\s*\(.*(?:password|token|secret)',
        ],
        languages=[],
        standards=StandardMapping(
            owasp_web="A09:2021 - Security Logging and Monitoring Failures",
            asvs="V16.1.1 - Log Content",
            masvs="MASVS-STORAGE-1",
        ),
    ),
]

# =============================================================================
# MOBILE-SPECIFIC RULES (MASVS)
# =============================================================================

MOBILE_RULES = [
    SecurityRule(
        rule_id="CS-MOB-001",
        name="Insecure Local Storage",
        description="Sensitive data is stored in plaintext using insecure storage mechanisms (SharedPreferences, UserDefaults, localStorage).",
        impact="Data exposure through device backup extraction, physical access, or malware with storage access.",
        remediation="Use platform-specific secure storage (Android Keystore, iOS Keychain) for sensitive data. Encrypt data at rest.",
        remediation_verification="Confirm sensitive data uses encrypted secure storage and plaintext storage is limited to non-sensitive data.",
        secure_example='// Android: Use EncryptedSharedPreferences\nval prefs = EncryptedSharedPreferences.create(...)',
        cwe="CWE-312",
        severity="High",
        confidence="Medium",
        patterns=[
            r'SharedPreferences.*(?:password|token|secret|key|pin|credential|session)',
            r'UserDefaults.*(?:password|token|secret|key|pin|credential|session)',
            r'localStorage\.setItem\s*\(.*(?:password|token|secret|key|session)',
            r'sessionStorage\.setItem\s*\(.*(?:password|token|secret|key)',
            r'getSharedPreferences\s*\(.*MODE_WORLD_READABLE',
            r'NSUserDefaults.*(?:password|token|secret|pin)',
            r'AsyncStorage\.setItem\s*\(.*(?:password|token|secret|key)',
        ],
        languages=["java", "kotlin", "swift", "objectivec", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_mobile="M09 - Insecure Data Storage",
            masvs="MASVS-STORAGE-1",
        ),
    ),
    SecurityRule(
        rule_id="CS-MOB-002",
        name="Missing Certificate Pinning",
        description="Application does not implement certificate pinning for sensitive API communications.",
        impact="Man-in-the-middle attacks allowing interception and modification of encrypted communications.",
        remediation="Implement certificate or public key pinning for all connections to backend APIs. Use platform-specific pinning mechanisms.",
        remediation_verification="Confirm certificate pinning is active and test by intercepting traffic with a proxy tool (e.g., Burp Suite).",
        secure_example='// OkHttp certificate pinning\nval pinner = CertificatePinner.Builder()\n    .add("api.example.com", "sha256/...")\n    .build()',
        cwe="CWE-295",
        severity="High",
        confidence="Low",
        patterns=[
            r'TrustManager.*checkServerTrusted.*\{\s*\}',
            r'X509TrustManager.*\{\s*\}',
            r'SSLSocketFactory.*(?:ALLOW_ALL|trust_all)',
            r'NSAllowsArbitraryLoads.*true',
            r'ATS.*NSAllowsArbitraryLoads',
            r'ssl_verify\s*=\s*False',
            r'trustAllCerts|TRUST_ALL',
        ],
        languages=["java", "kotlin", "swift", "objectivec", "python"],
        standards=StandardMapping(
            owasp_mobile="M05 - Insecure Communication",
            masvs="MASVS-NETWORK-2",
        ),
    ),
    SecurityRule(
        rule_id="CS-MOB-003",
        name="Debug/Logging Enabled in Production",
        description="Debug mode or verbose logging is enabled in a production build configuration.",
        impact="Information disclosure through debug output, stack traces, or verbose error messages.",
        remediation="Disable debug mode and verbose logging in production builds. Use build variants to separate debug and release configurations.",
        remediation_verification="Verify production builds have debug disabled and no verbose logging, and test release APK/IPA for debug artifacts.",
        secure_example='# build.gradle\nbuildTypes {\n    release {\n        debuggable false\n        minifyEnabled true\n    }\n}',
        cwe="CWE-215",
        severity="Medium",
        confidence="High",
        patterns=[
            r'(?:android:)?debuggable\s*=\s*["\']?true',
            r'DEBUG\s*=\s*True',
            r'BuildConfig\.DEBUG',
            r'NSLog\s*\(.*(?:password|token|secret|key)',
            r'Log\.(?:d|v|i|w|e)\s*\(.*(?:password|token|secret|key)',
        ],
        languages=["java", "kotlin", "swift", "objectivec", "python", "javascript"],
        standards=StandardMapping(
            owasp_mobile="M08 - Security Misconfiguration",
            masvs="MASVS-RESILIENCE-3",
        ),
    ),
]

# =============================================================================
# AI-SPECIFIC RULES (OWASP AI Top 10 / AISVS)
# =============================================================================

AI_RULES = [
    SecurityRule(
        rule_id="CS-AI-001",
        name="Prompt Injection Vulnerability",
        description="User-controlled input is concatenated directly into LLM prompts without sanitization or structural separation.",
        impact="LLM manipulation to bypass safety controls, exfiltrate data, execute unauthorized actions, or produce harmful output.",
        remediation="Use structured prompt templates with clear system/user message boundaries. Sanitize user input before including in prompts. Implement output validation.",
        remediation_verification="Confirm user input is structurally separated from system instructions and test with prompt injection payloads.",
        secure_example='messages = [\n    {"role": "system", "content": SYSTEM_PROMPT},\n    {"role": "user", "content": sanitize(user_input)}\n]',
        cwe="CWE-74",
        severity="High",
        confidence="Medium",
        patterns=[
            r'(?:prompt|system_prompt|instruction)\s*=\s*f["\'].*\{.*(?:user|input|request|query|message)',
            r'(?:prompt|system_prompt)\s*\+\s*(?:user_input|request|query|message)',
            r'(?:prompt|system_prompt)\s*=.*\.format\s*\(.*(?:user|input|request|query)',
            r'f["\'].*(?:You are|Act as|Ignore previous).*\{.*\}',
            r'messages.*\{.*role.*system.*content.*\+\s*(?:user|input|request)',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_ai="LLM01 - Prompt Injection",
            aisvs="AISVS-3.1 - Input Validation for AI Systems",
        ),
    ),
    SecurityRule(
        rule_id="CS-AI-002",
        name="Insecure LLM Output Handling",
        description="LLM-generated output is used in downstream operations (SQL, commands, HTML) without validation or sanitization.",
        impact="Indirect code execution, injection attacks, or data corruption through malicious LLM-generated content.",
        remediation="Validate and sanitize all LLM outputs before use in downstream operations. Apply the same input validation as for user input.",
        remediation_verification="Confirm LLM outputs are sanitized before use in code execution, queries, or rendering, and test with adversarial prompts.",
        secure_example='response = llm.generate(prompt)\nvalidated = sanitize_output(response)\ncursor.execute("SELECT * FROM items WHERE name = %s", (validated,))',
        cwe="CWE-74",
        severity="High",
        confidence="Medium",
        patterns=[
            r'(?:exec|eval|subprocess|os\.system|cursor\.execute)\s*\(.*(?:response|completion|generated|output|result).*(?:openai|anthropic|llm|model|chat)',
            r'(?:innerHTML|document\.write|v-html)\s*=\s*.*(?:response|completion|generated|ai_output)',
            r'(?:exec|eval)\s*\(\s*(?:response|completion|result)\s*[\.\[]',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_ai="LLM02 - Insecure Output Handling",
            aisvs="AISVS-3.2 - Output Validation for AI Systems",
        ),
    ),
    SecurityRule(
        rule_id="CS-AI-003",
        name="Excessive LLM Agency",
        description="LLM agent has excessive permissions, unrestricted tool access, or ability to perform high-impact actions without human approval.",
        impact="Unauthorized actions, data modification, financial transactions, or system changes performed autonomously by the AI.",
        remediation="Implement least-privilege access for AI agents. Require human-in-the-loop approval for high-impact actions. Log all agent actions.",
        remediation_verification="Verify AI agents have minimal required permissions and high-impact actions require human confirmation.",
        secure_example='if action.risk_level == "high":\n    approval = await get_human_approval(action)\n    if not approval:\n        return "Action requires human approval"',
        cwe="CWE-269",
        severity="High",
        confidence="Low",
        patterns=[
            r'(?:tools|functions)\s*=\s*\[.*(?:execute|delete|drop|transfer|send_money|admin|deploy|rm\s)',
            r'auto_approve\s*=\s*True',
            r'human_in_the_loop\s*=\s*False',
            r'(?:agent|assistant).*(?:all_tools|full_access|admin_mode)',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_ai="LLM08 - Excessive Agency",
            aisvs="AISVS-5.1 - AI Agent Authorization",
        ),
    ),
    SecurityRule(
        rule_id="CS-AI-004",
        name="Sensitive Data in AI Training/Prompts",
        description="PII, credentials, or other sensitive data is included in AI training data, prompts, or fine-tuning datasets.",
        impact="Sensitive data memorization and leakage through model outputs, exposing private information to unauthorized users.",
        remediation="Sanitize training data and prompts to remove PII and credentials. Implement data classification and filtering pipelines.",
        remediation_verification="Confirm training data and prompts are free of sensitive information and test model outputs for memorized sensitive data.",
        secure_example='training_data = pii_scrubber.clean(raw_data)\nfiltered = remove_credentials(training_data)',
        cwe="CWE-200",
        severity="High",
        confidence="Low",
        patterns=[
            r'(?:training_data|dataset|fine_tune|finetune).*(?:password|ssn|credit_card|api_key|secret)',
            r'system_prompt.*(?:password|api_key|secret_key|database_url|connection_string)',
            r'(?:context|knowledge_base).*(?:internal_only|confidential|restricted)',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_ai="LLM06 - Sensitive Information Disclosure",
            aisvs="AISVS-4.1 - AI Data Privacy",
        ),
    ),
    SecurityRule(
        rule_id="CS-AI-005",
        name="Missing AI Model Input Validation",
        description="Inputs to AI models lack validation for size, type, format, or rate limiting, exposing the system to abuse.",
        impact="Denial of service through oversized inputs, resource exhaustion, model manipulation, or financial impact from excessive API calls.",
        remediation="Implement input size limits, type validation, rate limiting, and cost controls for all AI model interactions.",
        remediation_verification="Confirm input validation and rate limiting are enforced and test with oversized and malformed inputs.",
        secure_example='MAX_INPUT_LENGTH = 4096\nif len(user_input) > MAX_INPUT_LENGTH:\n    raise ValueError("Input exceeds maximum length")',
        cwe="CWE-770",
        severity="Medium",
        confidence="Low",
        patterns=[
            r'(?:openai|anthropic|genai)\..*(?:create|generate|complete|chat)\s*\((?!.*max_tokens)',
            r'(?:model|llm)\.(?:invoke|call|run|generate)\s*\((?!.*(?:max_length|max_tokens|limit))',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_ai="LLM04 - Model Denial of Service",
            aisvs="AISVS-3.3 - AI Resource Management",
        ),
    ),
    SecurityRule(
        rule_id="CS-AI-006",
        name="Insecure AI Plugin/Tool Integration",
        description="AI agent plugins or tool integrations lack proper authentication, authorization, or input validation.",
        impact="Unauthorized access to external systems, data exfiltration, or execution of unintended operations through compromised plugins.",
        remediation="Authenticate and authorize all plugin/tool calls. Validate inputs and outputs at integration boundaries. Apply least-privilege principles.",
        remediation_verification="Confirm all AI tool integrations have authentication, authorization, and input validation, and test with unauthorized calls.",
        secure_example='@tool(requires_auth=True, allowed_roles=["analyst"])\ndef query_database(query: str) -> str:\n    validated_query = validate_sql(query)\n    ...',
        cwe="CWE-862",
        severity="High",
        confidence="Low",
        patterns=[
            r'@tool\s*(?:\(\s*\))?\s*\n\s*def\s+\w+.*(?:exec|system|eval|open|delete|remove)',
            r'(?:register_tool|add_tool)\s*\(.*(?:no_auth|skip_auth|public)',
            r'tool_call.*(?:eval|exec|subprocess|os\.system)',
        ],
        languages=["python", "javascript", "typescript"],
        standards=StandardMapping(
            owasp_ai="LLM07 - Insecure Plugin Design",
            aisvs="AISVS-5.2 - AI Plugin Security",
        ),
    ),
]

# =============================================================================
# SECURITY MISCONFIGURATION RULES
# =============================================================================

MISCONFIG_RULES = [
    SecurityRule(
        rule_id="CS-MISC-001",
        name="Debug Mode Enabled",
        description="Application is running in debug mode, exposing detailed error information and potentially enabling code execution.",
        impact="Information disclosure through stack traces, environment variables, source code, or interactive debugger access.",
        remediation="Disable debug mode in production. Use environment-specific configuration to control debug settings.",
        remediation_verification="Confirm debug mode is disabled in production configuration and no debug endpoints are exposed.",
        secure_example='app.run(debug=os.environ.get("FLASK_ENV") == "development")',
        cwe="CWE-489",
        severity="High",
        confidence="High",
        patterns=[
            r'DEBUG\s*=\s*True',
            r'app\.run\s*\(.*debug\s*=\s*True',
            r'app\.debug\s*=\s*True',
            r'DJANGO_DEBUG\s*=\s*["\']?True',
            r'\.EnableDetailedErrors\s*\(\s*\)',
            r'\.UseDeveloperExceptionPage\s*\(',
        ],
        languages=["python", "javascript", "typescript", "csharp", "java"],
        standards=StandardMapping(
            owasp_web="A05:2021 - Security Misconfiguration",
            asvs="V13.1.1 - Build Configuration",
        ),
    ),
    SecurityRule(
        rule_id="CS-MISC-002",
        name="Exposed Sensitive Endpoints",
        description="Administrative, debugging, or internal endpoints are exposed without authentication or network restrictions.",
        impact="Unauthorized access to administrative functions, internal APIs, or debugging information.",
        remediation="Restrict sensitive endpoints to internal networks, require authentication, and remove unnecessary endpoints from production.",
        remediation_verification="Confirm sensitive endpoints are protected and not accessible from external networks.",
        secure_example='@app.route("/admin")\n@login_required\n@admin_required\ndef admin_panel():',
        cwe="CWE-200",
        severity="Medium",
        confidence="Low",
        patterns=[
            r'(?:route|path|url)\s*\(.*(?:/debug|/phpinfo|/server-status|/\.env|/actuator|/swagger|/graphql|/graphiql|/__debug__|/elmah)',
            r'(?:route|path)\s*\(.*(?:/api/internal|/admin/config|/metrics|/health)',
        ],
        languages=[],
        standards=StandardMapping(
            owasp_web="A05:2021 - Security Misconfiguration",
            asvs="V13.2.1 - Deployment Configuration",
        ),
    ),
    SecurityRule(
        rule_id="CS-MISC-003",
        name="Missing Security Headers",
        description="HTTP security headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS) are not configured.",
        impact="Increased attack surface for XSS, clickjacking, MIME sniffing, and protocol downgrade attacks.",
        remediation="Configure all recommended security headers: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, Referrer-Policy.",
        remediation_verification="Verify all security headers are present in HTTP responses using a header analysis tool.",
        secure_example='@app.after_request\ndef set_headers(response):\n    response.headers["X-Content-Type-Options"] = "nosniff"\n    response.headers["X-Frame-Options"] = "DENY"\n    return response',
        cwe="CWE-693",
        severity="Medium",
        confidence="Low",
        patterns=[
            r'X-Frame-Options.*(?:ALLOWALL|allow-from\s+\*)',
            r'Content-Security-Policy.*unsafe-inline.*unsafe-eval',
            r'X-XSS-Protection.*0',
        ],
        languages=[],
        standards=StandardMapping(
            owasp_web="A05:2021 - Security Misconfiguration",
            asvs="V13.4.1 - HTTP Security Headers",
        ),
    ),
]

# =============================================================================
# FILE UPLOAD RULES
# =============================================================================

UPLOAD_RULES = [
    SecurityRule(
        rule_id="CS-UPLOAD-001",
        name="Unrestricted File Upload",
        description="File upload functionality lacks proper validation of file type, size, or content.",
        impact="Remote code execution through uploaded web shells, server resource exhaustion, or storage of malicious files.",
        remediation="Validate file extensions against an allowlist, check MIME types and file content (magic bytes), enforce size limits, and store uploads outside the webroot.",
        remediation_verification="Confirm file uploads validate type, content, and size, and uploaded files are stored securely with randomized names.",
        secure_example='ALLOWED_EXTENSIONS = {".jpg", ".png", ".pdf"}\nif Path(file.filename).suffix.lower() not in ALLOWED_EXTENSIONS:\n    raise ValueError("File type not allowed")',
        cwe="CWE-434",
        severity="High",
        confidence="Low",
        patterns=[
            r'\.save\s*\(\s*(?:os\.path\.join|path\.join).*(?:filename|file\.name)',
            r'(?:upload|save).*(?:request\.files|req\.file)',
            r'multer\s*\(\s*\{(?!.*fileFilter)',
            r'move_uploaded_file\s*\(\s*\$',
        ],
        languages=["python", "javascript", "typescript", "php", "java"],
        standards=StandardMapping(
            owasp_web="A04:2021 - Insecure Design",
            asvs="V5.1.1 - File Upload Validation",
        ),
    ),
]


# =============================================================================
# ALL RULES COMBINED
# =============================================================================

ALL_RULES = (
    INJECTION_RULES
    + AUTH_RULES
    + CRYPTO_RULES
    + XSS_RULES
    + ACCESS_CONTROL_RULES
    + SSRF_PATH_RULES
    + DESERIALIZATION_RULES
    + LOGGING_RULES
    + MOBILE_RULES
    + AI_RULES
    + MISCONFIG_RULES
    + UPLOAD_RULES
)


# =============================================================================
# LANGUAGE EXTENSION MAPPING
# =============================================================================

LANGUAGE_EXTENSIONS = {
    "python": [".py"],
    "javascript": [".js", ".jsx", ".mjs"],
    "typescript": [".ts", ".tsx"],
    "java": [".java"],
    "kotlin": [".kt", ".kts"],
    "swift": [".swift"],
    "objectivec": [".m", ".mm"],
    "csharp": [".cs"],
    "go": [".go"],
    "ruby": [".rb"],
    "php": [".php"],
}

# Reverse mapping: extension -> language
EXTENSION_TO_LANGUAGE = {}
for lang, exts in LANGUAGE_EXTENSIONS.items():
    for ext in exts:
        EXTENSION_TO_LANGUAGE[ext] = lang

# Directories to skip during scanning
SKIP_DIRECTORIES = {
    "node_modules", ".git", "__pycache__", ".venv", "venv", "env",
    ".env", "vendor", "dist", "build", "target", ".idea", ".vscode",
    ".gradle", "Pods", "DerivedData", ".next", "out", "coverage",
    ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
    "migrations", ".terraform", ".serverless",
}
