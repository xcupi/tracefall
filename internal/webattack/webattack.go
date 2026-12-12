// Package webattack recognises the shape of common web attacks in a logged
// request.
//
// It reads the request as the server logged it -- method, URL, user agent --
// and returns the kinds of attack the text resembles. That is all it can
// say. A request that looks like SQL injection is an attempt: the log does
// not show what the application did with it. A 200 answer is not proof the
// attack worked, and a 404 is not proof it failed. Callers must keep that
// wording.
//
// The URL is decoded (percent-encoding, repeatedly, and "+" as a space)
// before matching, because attackers encode precisely to defeat a match on
// the raw text. Matching is on the decoded text only; the logged text is
// never altered.
package webattack

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Categories.
const (
	SQLInjection        = "sql_injection"
	PathTraversal       = "path_traversal"
	CommandInjection    = "command_injection"
	CrossSiteScripting  = "cross_site_scripting"
	WebShell            = "web_shell"
	Scanner             = "scanner_user_agent"
	AdminInterfaceProbe = "admin_interface_probe"
	TemplateInjection   = "template_injection"
	MiddlewareBypass    = "middleware_auth_bypass"
	AuthBypassWebshell  = "auth_bypass_webshell"
	Shellshock          = "shellshock"
	PHPCGIExploit       = "php_cgi_exploitation"
	CredentialStuffing  = "credential_stuffing"
	RESTBatchAbuse      = "rest_batch_abuse"
	ASPNetCodeInjection = "aspnet_code_injection"
)

// Techniques returns the ATT&CK techniques a category corresponds to.
func Techniques(category string) []string {
	switch category {
	case WebShell:
		return []string{"T1505.003"}
	case AuthBypassWebshell:
		return []string{"T1190", "T1505.003"}
	case Scanner:
		return []string{"T1595.002"}
	case AdminInterfaceProbe:
		return []string{"T1595.003"}
	case Shellshock:
		return []string{"T1190", "T1059.004"}
	case PHPCGIExploit:
		return []string{"T1190", "T1505.003"}
	case CredentialStuffing:
		return []string{"T1110.001"}
	case RESTBatchAbuse:
		return []string{"T1190"}
	case ASPNetCodeInjection:
		return []string{"T1190", "T1059"}
	default:
		return []string{"T1190"}
	}
}

// Technique returns the primary ATT&CK technique a category corresponds to.
func Technique(category string) string {
	return Techniques(category)[0]
}

// Label is a short human name for a category.
func Label(category string) string {
	switch category {
	case SQLInjection:
		return "SQL injection"
	case PathTraversal:
		return "path traversal / file inclusion"
	case CommandInjection:
		return "command injection"
	case CrossSiteScripting:
		return "cross-site scripting"
	case WebShell:
		return "web shell access"
	case Scanner:
		return "vulnerability scanner"
	case AdminInterfaceProbe:
		return "administration interface probe"
	case TemplateInjection:
		return "server-side template injection / OGNL RCE"
	case MiddlewareBypass:
		return "middleware authentication bypass"
	case AuthBypassWebshell:
		return "authentication bypass / webshell upload"
	case Shellshock:
		return "Shellshock bash function injection"
	case PHPCGIExploit:
		return "PHP or CGI exploitation probe"
	case CredentialStuffing:
		return "web login brute-force / credential stuffing"
	case RESTBatchAbuse:
		return "WordPress REST API batch endpoint abuse (HTTP 207 Multi-Status)"
	case ASPNetCodeInjection:
		return "ASP.NET dynamic compilation code injection"
	}
	return category
}

type pattern struct {
	category string
	re       *regexp.Regexp
}

func p(category, expr string) pattern {
	return pattern{category, regexp.MustCompile(`(?i)` + expr)}
}

// Patterns run over the decoded URL. They aim at constructs that do not occur
// in ordinary browsing, not at single words: "select" alone is a word, while
// "union select" is an attack.
var urlPatterns = []pattern{
	p(SQLInjection, `union[\s/*+(]+(?:all[\s/*+(]+)?select\b`),
	p(SQLInjection, `information_schema|sqlite_master|sysobjects|pg_catalog`),
	p(SQLInjection, `\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d`),
	p(SQLInjection, `waitfor\s+delay`),
	p(SQLInjection, `\b(?:extractvalue|updatexml|load_file)\s*\(`),
	p(SQLInjection, `into\s+(?:out|dump)file`),
	p(SQLInjection, `['"]\s*(?:or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+`),
	p(SQLInjection, `\b(?:or|and)\s+\d+\s*=\s*\d+`),
	p(SQLInjection, `;\s*(?:drop|insert|update|delete|alter|truncate)\s+\w`),
	p(SQLInjection, `\bchar\(\s*\d+(?:\s*,\s*\d+)+\s*\)`),
	p(SQLInjection, `0x[0-9a-f]{8,}`),
	p(PathTraversal, `/etc/(?:passwd|shadow|group|hosts)\b|/proc/self/|boot\.ini|win\.ini|\\windows\\system32|c:[/\\]windows`),
	p(PathTraversal, `/public/plugins/[^?#]*(?:\.\.|/(?:etc/passwd|conf/defaults\.ini|[^/?#]*\.ini)\b)`),
	p(PathTraversal, `(?:^|[/\\])conf/(?:defaults|custom|grafana)\.ini\b`),
	p(PathTraversal, `(?:php|expect|data|zip|phar|file|gopher)://`),
	p(AuthBypassWebshell, `;\.jsp(?:[/?#&\s]|$)`),
	p(CommandInjection, `[;|&]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python|perl|powershell|cmd)(?:\s|$|[;|&<>])`),
	p(CommandInjection, "`[^`]+`|\\$\\([^)]+\\)"),
	p(CommandInjection, `(?:cmd|command|exec|execute|shell|run)=.*(?:/bin/(?:ba)?sh|cmd\.exe|powershell)`),
	p(CommandInjection, `\(\)\s*\{\s*[:\w]*;?\s*\}\s*;`), // () { :;}; (shellshock)
	p(CrossSiteScripting, `<\s*script|javascript:|\bon(?:error|load|mouseover|focus)\s*=|<\s*(?:img|svg|iframe)[^>]*\s(?:src|onload)|\bdocument\.(?:cookie|domain|write\s*\()|\balert\s*\(`),
}

// dotDotTraversalRe matches relative directory-traversal sequences ("../" or
// "..\"). Evaluated with benign static-asset root-containment filtering in
// ClassifyRequest so ordinary CSS/browser relative image URLs such as
// "/assets/css/../../images/bg.jpg" do not trigger false positives.
var dotDotTraversalRe = regexp.MustCompile(`(?i)(?:\.\.[/\\]){2,}|(?:^|[/\\=])\.\.[/\\]`)

// xssPattern matches cross-site scripting constructs in decoded request URLs
// and referrers.
var xssPattern = regexp.MustCompile(`(?i)<\s*script|javascript:|\bon(?:error|load|mouseover|focus)\s*=|<\s*(?:img|svg|iframe)[^>]*\s(?:src|onload)|\bdocument\.(?:cookie|domain|write\s*\()|\balert\s*\(`)

// shellshockRe matches bash function-definition exploit payloads ("() { :;};"
// and bare "() {") across URI, User-Agent, Referer, and extra header fields.
var shellshockRe = regexp.MustCompile(`\(\)\s*\{`)

// middlewareBypassRe matches the Next.js middleware bypass header indicator.
var middlewareBypassRe = regexp.MustCompile(`(?i)x-middleware-subrequest`)

// templateInjectionPatterns match SSTI and Log4Shell/JNDI lookup payloads
// across decoded URI, User-Agent, Referer, and extra header fields.
var templateInjectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\$\{\s*jndi\s*:`),
	regexp.MustCompile(`(?i)\$\{\s*\$\{(?:lower|upper|env|sys|java|::-)[^}]*\}`),
	regexp.MustCompile(`(?i)\{\{\s*(?:\d+\s*[*+\-/]\s*['"]?\d+['"]?|(?:config|self|request|cycler|joiner|namespace|lipsum|__class__|__mro__|__subclasses__|__globals__|__builtins__|os\.popen)\b)`),
	regexp.MustCompile(`(?i)\$\{\s*\d+\s*[*+\-/]\s*\d+\s*\}`),
	regexp.MustCompile(`(?i)<%=\s*\d+\s*[*+\-/]\s*\d+\s*%>`),
	regexp.MustCompile(`(?i)\{\%[^%]*\b(?:import|exec|eval|popen|__class__)\b`),
}

// phpCGIExploitPatterns match suspicious PHP/CGI RCE probes, wrappers,
// argument injection flags, and high-risk CGI endpoints without flagging
// ordinary benign scripts like /cgi-bin/count.cgi.
var phpCGIExploitPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:eval|base64_decode|system|passthru|shell_exec|proc_open|popen)\s*\(`),
	regexp.MustCompile(`(?i)\b(?:allow_url_include|auto_prepend_file|auto_append_file)\b`),
	regexp.MustCompile(`(?i)(?:php://(?:input|filter)|expect://|data://text/plain)`),
	regexp.MustCompile(`(?i)/cgi-bin/(?:php(?:-cgi|\d)?(?:\.exe)?|bash|sh|dash|ksh|cmd(?:\.exe)?|test-cgi|printenv)(?:[/?#\s]|$)`),
	regexp.MustCompile(`(?i)php(?:-cgi|\d)?(?:\.exe)?\?[^#]*(?:-d\b|\xad\s*d\b)`),
}

// aspNetCodeInjectionPatterns match classic ASP.NET System.Web dynamic
// compilation code-injection payloads delivered via URL/cookieless-session
// modifiers and Unicode line/paragraph separators (U+2028 / U+2029) or
// embedded .NET process-execution constructs.
var aspNetCodeInjectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)/\(\s*[XSAF]\([^)]*\)\s*\)/[^\s]*(?:\x{2028}|\x{2029}|diagnostics\.process(?:startinfo|\.start)|httpcontext\.current|shared\s+sub\s+new)`),
	regexp.MustCompile(`(?i)(?:diagnostics\.processstartinfo|diagnostics\.process\.start|system\.diagnostics\.process).*(?:\.aspx|\.ashx|\.asmx|\.axd|\x{2028}|\x{2029})`),
	regexp.MustCompile(`(?i)httpcontext\.current[^\r\n]*(?:response\.addheader|request\.headers|processstartinfo)`),
}

// sensitiveAdminPath matches sensitive administrative endpoints used in
// middleware bypass correlation.
var sensitiveAdminPath = regexp.MustCompile(`(?i)^/(?:api/(?:v\d+/)?)?admin(?:/|$)`)

// Admin interfaces that attackers probe. Matched against the path only.
var adminPaths = regexp.MustCompile(`(?i)/(?:phpmyadmin|pma|myadmin|mysqladmin|phpmanager|adminer(?:\.php)?|manager/html|wp-login\.php|xmlrpc\.php|server-status|\.git/(?:config|head)|\.env|\.svn/entries|\.htpasswd)(?:/|$|\?)`)

// Names that web shells are commonly dropped under, matched against the last
// path element.
var shellNames = regexp.MustCompile(`(?i)^(?:c99|r57|b374k|wso|webshell|shell|cmd|backdoor|eval|up|uploader|alfa|indoxploit|china|chopper)(?:\d*)\.(?:php\d?|phtml|asp|aspx|jsp|jspx|cfm|pl|cgi)$`)

// A script path plus a parameter that carries a command.
var shellParam = regexp.MustCompile(`(?i)\.(?:php\d?|phtml|asp|aspx|jsp|jspx|cgi)\b[^#]*[?&](?:cmd|exec|command|shell|execute|system|passthru)=[^&]+`)

var scannerAgents = regexp.MustCompile(`(?i)sqlmap|nikto|nmap|masscan|acunetix|nessus|openvas|w3af|dirbuster|gobuster|wpscan|havij|zgrab|nuclei|burp|metasploit|hydra|arachni|skipfish|whatweb|jaeles|wfuzz|ffuf|feroxbuster|netsparker|appscan|webinspect`)

// Decode percent-decodes s up to three rounds and turns "+" into a space, so
// double-encoded input is reached. It stops when a round changes nothing or
// fails.
func Decode(s string) string {
	for i := 0; i < 3; i++ {
		s2 := strings.ReplaceAll(s, "+", " ")
		d, err := url.PathUnescape(s2)
		if err != nil {
			// A stray % makes PathUnescape fail; decode what is decodable.
			d = lenientUnescape(s2)
		}
		if d == s {
			break
		}
		s = d
	}
	return s
}

func lenientUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// Classify returns the attack categories a request resembles, sorted and
// without duplicates. uri is the logged request URL (path and query).
func Classify(uri, userAgent string) []string {
	return ClassifyRequest(uri, userAgent, "")
}

// ClassifyRequest inspects the logged request URL, user agent, referrer, and
// any additional logged header/trailing fields, returning matching attack
// categories sorted and without duplicates.
func ClassifyRequest(uri, userAgent, referrer string, extra ...string) []string {
	found := map[string]bool{}
	decoded := Decode(uri)
	for _, pt := range urlPatterns {
		if pt.re.MatchString(decoded) {
			found[pt.category] = true
		}
	}
	if !found[PathTraversal] && dotDotTraversalRe.MatchString(decoded) && !isBenignNormalizedStaticPath(decoded) {
		found[PathTraversal] = true
	}
	path := decoded
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if adminPaths.MatchString(decoded) {
		found[AdminInterfaceProbe] = true
	}
	last := path
	if i := strings.LastIndexByte(last, '/'); i >= 0 {
		last = last[i+1:]
	}
	if shellNames.MatchString(last) || shellParam.MatchString(decoded) {
		found[WebShell] = true
	}
	if userAgent != "" && scannerAgents.MatchString(userAgent) {
		found[Scanner] = true
	}

	// Check decoded URI and referrer for PHP/CGI exploitation probes.
	decodedRef := ""
	if referrer != "" {
		decodedRef = Decode(referrer)
		if xssPattern.MatchString(decodedRef) {
			found[CrossSiteScripting] = true
		}
	}
	for _, re := range phpCGIExploitPatterns {
		if re.MatchString(decoded) || (decodedRef != "" && re.MatchString(decodedRef)) {
			found[PHPCGIExploit] = true
			break
		}
	}
	for _, re := range aspNetCodeInjectionPatterns {
		if re.MatchString(decoded) {
			found[ASPNetCodeInjection] = true
			break
		}
	}

	// Inspect URI, User-Agent, Referer, and extra logged fields for header-borne
	// exploits: Shellshock, SSTI/Log4Shell, and Next.js middleware bypass.
	fields := make([]string, 0, 3+len(extra))
	if decoded != "" {
		fields = append(fields, decoded)
	}
	if userAgent != "" {
		fields = append(fields, Decode(userAgent))
	}
	if decodedRef != "" {
		fields = append(fields, decodedRef)
	}
	for _, ex := range extra {
		if ex != "" {
			fields = append(fields, Decode(ex))
		}
	}
	for _, f := range fields {
		if shellshockRe.MatchString(f) {
			found[Shellshock] = true
		}
		if middlewareBypassRe.MatchString(f) {
			found[MiddlewareBypass] = true
		}
		if !found[TemplateInjection] {
			for _, re := range templateInjectionPatterns {
				if re.MatchString(f) {
					found[TemplateInjection] = true
					break
				}
			}
		}
	}

	out := make([]string, 0, len(found))
	for c := range found {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// IsNextJSProbe reports whether a request looks like Next.js internal/middleware
// probing rather than ordinary static asset loading.
func IsNextJSProbe(uri, status string) bool {
	decoded := Decode(uri)
	path := decoded
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	lower := strings.ToLower(path)
	if !strings.HasPrefix(lower, "/_next/") {
		return false
	}
	if strings.HasPrefix(lower, "/_next/static/") || strings.HasPrefix(lower, "/_next/image") {
		if strings.Contains(lower, "middleware") || strings.Contains(lower, "admin") ||
			strings.Contains(lower, "_buildmanifest") || strings.Contains(lower, "_ssgmanifest") {
			return true
		}
		return len(status) == 3 && (status[0] == '4' || status[0] == '5')
	}
	return true
}

// IsSensitiveAdmin2xx reports whether a request received an HTTP 2xx status
// on a sensitive administrative route such as /admin or /api/admin.
func IsSensitiveAdmin2xx(uri, status string) bool {
	if len(status) != 3 || status[0] != '2' {
		return false
	}
	decoded := Decode(uri)
	path := decoded
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return sensitiveAdminPath.MatchString(path)
}

var (
	textInlineTemplateRe = regexp.MustCompile(`(?i)/template/aui/text-inline\.vm(?:[/?#]|$)`)
	velocityTemplateRe   = regexp.MustCompile(`(?i)/template/[^?#]*\.vm(?:[/?#]|$)`)
	nonBrowserUARe       = regexp.MustCompile(`(?i)python-requests|python-urllib|curl/|wget/|go-http-client|java/|okhttp|httpie|libwww-perl|aiohttp|httpx|powershell|axios|node-fetch|ruby`)
	pluginUploadRe       = regexp.MustCompile(`(?i)(?:^|/)pluginupload\.html(?:[/?#]|$)`)
	pluginJSPRe          = regexp.MustCompile(`(?i)/plugins/[^?#]+\.jsp(?:[/?#]|$)`)
)

// IsTemplateEndpointExploit reports whether a POST request targets a known
// Atlassian/Velocity OGNL template-injection endpoint (/template/aui/text-inline.vm)
// or a /template/*.vm endpoint invoked by a scripted / non-browser client.
func IsTemplateEndpointExploit(method, uri, userAgent string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), "POST") {
		return false
	}
	decoded := Decode(uri)
	if textInlineTemplateRe.MatchString(decoded) {
		return true
	}
	if velocityTemplateRe.MatchString(decoded) {
		ua := strings.TrimSpace(userAgent)
		if ua == "" || nonBrowserUARe.MatchString(ua) {
			return true
		}
	}
	return false
}

// IsVelocityTemplatePost200 reports whether a POST request to a /template/*.vm
// endpoint received an HTTP 200 status (used for repeated-POST correlation).
func IsVelocityTemplatePost200(method, uri, status string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), "POST") || status != "200" {
		return false
	}
	return velocityTemplateRe.MatchString(Decode(uri))
}

// IsPluginUploadRequest reports whether a request targets a CI/CD plugin upload
// endpoint (pluginUpload.html).
func IsPluginUploadRequest(uri string) bool {
	return pluginUploadRe.MatchString(Decode(uri))
}

// IsPluginJSPExecution reports whether a request invokes a JSP file under a
// /plugins/ path, as observed after malicious plugin upload webshell deployment.
func IsPluginJSPExecution(uri string) bool {
	return pluginJSPRe.MatchString(Decode(uri))
}

// IsTomcatManagerDeploy reports whether a request is an Apache Tomcat Manager
// WAR upload or text deployment (POST to /manager/html/upload or PUT to
// /manager/text/deploy) answered with a 2xx HTTP status.
func IsTomcatManagerDeploy(method, uri, status string) bool {
	if len(status) != 3 || status[0] != '2' {
		return false
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	decoded := strings.ToLower(Decode(uri))
	path := decoded
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	switch m {
	case "POST":
		return strings.Contains(path, "/manager/html/upload")
	case "PUT":
		return strings.Contains(path, "/manager/text/deploy")
	}
	return false
}

var benignStaticAssetExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true,
	".eot": true, ".otf": true, ".css": true, ".js": true, ".map": true,
}

// isBenignNormalizedStaticPath reports whether a decoded request URI containing
// "../" is an ordinary in-root relative static asset reference (for example,
// "/assets/css/../../images/bg.jpg" resolving cleanly to "/images/bg.jpg").
// Query-parameter traversal, backslash traversal, web-root escapes, and
// non-static targets always return false.
func isBenignNormalizedStaticPath(decoded string) bool {
	if decoded == "" || strings.ContainsAny(decoded, "\\\x00") {
		return false
	}
	pathPart := decoded
	if idx := strings.IndexAny(decoded, "?#"); idx >= 0 {
		if strings.Contains(decoded[idx:], "..") {
			return false
		}
		pathPart = decoded[:idx]
	}
	if !strings.HasPrefix(pathPart, "/") {
		return false
	}
	depth := 0
	lastSeg := ""
	for _, seg := range strings.Split(pathPart, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			depth--
			if depth < 0 {
				return false
			}
			lastSeg = ""
		default:
			depth++
			lastSeg = seg
		}
	}
	if depth <= 0 || lastSeg == "" {
		return false
	}
	dot := strings.LastIndexByte(lastSeg, '.')
	if dot <= 0 || dot == len(lastSeg)-1 {
		return false
	}
	return benignStaticAssetExts[strings.ToLower(lastSeg[dot:])]
}

var (
	loginPostPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:wp-login\.php|xmlrpc\.php|admin/login|api/(?:v\d+/)?(?:auth/)?login|signin|login)(?:[/?#]|$)`)
	wpRestBatchRe   = regexp.MustCompile(`(?i)(?:/wp-json/batch/v1(?:[/?#]|$)|[?&]rest_route=/batch/v1(?:[&#]|$))`)
)

// IsLoginPostRequest reports whether a request is an HTTP POST to a web login
// or authentication endpoint (e.g. /wp-login.php, /xmlrpc.php, /api/login).
func IsLoginPostRequest(method, uri string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), "POST") {
		return false
	}
	return loginPostPathRe.MatchString(Decode(uri))
}

// IsWordPressRESTBatch207 reports whether a request is an HTTP POST to the
// WordPress REST API batch endpoint (/wp-json/batch/v1 or
// /?rest_route=/batch/v1) answered with HTTP 207 Multi-Status (or 2xx), where
// up to 25 sub-requests can be multiplexed inside a single logged entry.
func IsWordPressRESTBatch207(method, uri, status string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), "POST") {
		return false
	}
	if status != "207" && (len(status) != 3 || status[0] != '2') {
		return false
	}
	return wpRestBatchRe.MatchString(Decode(uri))
}

// IsAutomatedUserAgent reports whether a User-Agent string belongs to a
// scripted HTTP client or security scanner rather than an interactive browser.
func IsAutomatedUserAgent(ua string) bool {
	u := strings.TrimSpace(ua)
	return u == "" || nonBrowserUARe.MatchString(u) || scannerAgents.MatchString(u)
}
