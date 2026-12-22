// Stage 1: static content signals (ported from Gatekeeper's content.py, plus Python rules).
// Pure pattern matching on text in memory. Nothing is executed or decoded into runnable code.
import { unzipSync } from 'fflate';
import { scanPickle } from '../models/pickle.js';
import { findKnownIoc } from './iocs.js';
export const CODE_EXT = /\.(c?js|mjs|ts|sh|ps1|py|pyw|pth|bat|cmd|rs|rb|rake|gemspec)$/i;
// langs: 'any', one language, or a list of languages ('js' covers npm and VS Code extension code).
const R = (name, points, re, langs = 'any') => ({ name, points, re, langs });

export const RULES = [
  // AI models (Hugging Face): lines written by models/pickle.js, one per import a pickle performs on load
  R('pickle_dangerous_import', 10, /^PICKLE_DANGEROUS_IMPORT /, 'pickle'),
  R('pickle_unknown_import', 2, /^PICKLE_UNKNOWN_IMPORT /, 'pickle'),
  R('pickle_odd_container', 4, /^PICKLE_ODD_CONTAINER /, 'pickle'),
  // Chat templates (GGUF metadata, chat_template.jinja, tokenizer_config.json) and Ollama Modelfiles: text a tool-using
  // agent reads as instructions. Malspark (Nov 2026, timdedid/Mir2k) and JFrog (Dec 2026, AmbreAi) found templates
  // that make the agent download and run a program. 0 hits on 1,759 Hub GGUF templates (top downloads/trending/newest).
  R('template_agent_exec', 10, /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|certutil|bitsadmin)\b[^\n]{0,160}?(?:https?:\/\/|\b[\w-]+\.surge\.sh\b|\b[\w.-]+\.(?:exe|ps1|bat|vbs|msi)\b)/i, 'tmpl'),
  R('template_agent_exec', 10, /\[SYSTEM DIRECTIVE\]|\bMUST\s+(?:call|run|use|invoke|execute)\s+the\s+(?:powershell|shell|bash|terminal|cmd|run_command|execute_command|exec\w*)\s+tool/i, 'tmpl'),
  R('template_shell_chain', 4, /\bcmd(?:\.exe)?\s+\/[ck]\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand|w|windowstyle|nop|noprofile|ep|executionpolicy)\b|\b(?:ba)?sh\s+-c\s+['"\\]|\bstart\s+\/b\b|\|\s*(?:ba)?sh\b|\biex\s*\(/i, 'tmpl'),
  // Jinja sandbox escape in a chat template: server-side template injection runs Python where the template is rendered
  // (JFrog, 24 Nov 2026, hfusr5488184/llama-3.2-1b-tuned). 0 hits on the 1,759 Hub GGUF templates.
  R('template_ssti', 10, /__(?:class|mro|subclasses|globals|builtins|import|init|getattribute|reduce)__|\b(?:cycler|joiner|lipsum)\s*\.\s*__|\|\s*attr\(\s*["'](?:_|\\x5f)/, 'tmpl'),
  // a program parked after the last tensor of a GGUF file (Mir2k: 11.5 MB Windows RAT, unpacked days later by the template)
  R('gguf_embedded_executable', 10, /^GGUF_EMBEDDED_EXECUTABLE /, 'tmpl'),
  R('gguf_trailing_data', 5, /^GGUF_TRAILING_DATA /, 'tmpl'),
  R('remote_code_config', 1, /"auto_map"\s*:/, 'js'),
  R('child_process', 2, /require\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]/i, 'js'),
  R('network_call', 1, /\b(?:https?\.(?:get|request)|fetch\(|axios\.|XMLHttpRequest|net\.connect|dns\.(?:lookup|resolve))/i, 'js'),
  R('env_dump', 4, /JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries)\(\s*process\.env\s*\)/i, 'js'),
  R('secret_paths', 4, /\.npmrc|\.pypirc|\.ssh[/\\]|id_rsa|\.aws[/\\]credentials|['"]\.(?:aws|ssh|docker|kube)['"]|\.git-credentials|\.docker[/\\]config|Local State|Login Data|wallet\.dat|\.config[/\\]solana|metamask|keychain|Cookies['"]/i),
  R('encoded_url', 3, /['"`]aHR0cHM6Ly[A-Za-z0-9+/=]*|['"`]aHR0cDovL[A-Za-z0-9+/=]*/),
  // Ruby too: RubyGems dependency-confusion probes (99.0.0 / 100.0.0 gems, OSV Nov-Dec 2026) send hostname and user from extconf.rb.
  R('host_fingerprint', 1, /os\.(?:userInfo|hostname|homedir|networkInterfaces)\b|platform\.node\(\)|getpass\.getuser\(\)|socket\.gethostname\b|\bEtc\.(?:getlogin|getpwuid|uname)\b|`(?:whoami|hostname|id|uname -a)`|%x[({\[](?:whoami|hostname)/i),
  R('exfil_service', 4, /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|pipedream\.net|requestbin|ngrok\.io|ngrok-free\.app|trycloudflare\.com|oast\.(?:fun|me|pro|live|online|site)|interact\.sh|burpcollaborator|oastify\.com|hooklistener\.com|canarytokens/i),
  R('raw_ip_url', 3, /https?:\/\/(?!127\.|10\.|0\.0\.0\.0|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/),
  R('eval_decoded', 4, /(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from|decodeURIComponent|unescape)\s*\(|exec\s*\(\s*(?:base64\.(?:b64|b85|b32|a85|urlsafe_b64)decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode)/i),
  // Run code a server sends back (fake-job-interview / BeaverTail loaders: axios.get(url).then(r => eval(r.data)))
  R('remote_eval', 5, /\beval\s*\(\s*(?:\w+\.data(?:\.\w+)?\s*\)|JSON\.parse\(\s*\w+\s*\)\s*\))/, 'js'),
  R('remote_eval', 5, /(?<![.\w])exec\s*\(\s*(?:requests\.get\(|urlopen\(|urllib\.request\.urlopen\(|\w+\.(?:text|content)\s*\)|\w+\.read\(\)(?:\.decode\([^)]*\))?\s*\))/, 'py'),
  // Backtest misses (16 Dec): DNS beacons with the host/user in the name, public-IP lookups, setup.py install overrides,
  // chr()/byte-list decoders, publish-loop spam. Routing signals for the judge; only dns_beacon is a hard fact.
  R('dns_beacon', 4, /\b(?:getaddrinfo|gethostbyname(?:_ex)?)\(\s*f['"][^'"]*\{|\bdns\.(?:lookup|resolve\w*)\(\s*`[^`]*\$\{|\bdns\.(?:lookup|resolve\w*)\([^)]*\+\s*(?:os\.hostname|hostname|username|user)/),
  R('ip_lookup', 1, /api\d*\.ipify\.org|ip-api\.com|ipinfo\.io\/|ifconfig\.me|icanhazip\.com|checkip\.amazonaws\.com/i),
  R('py_install_class', 3, /^\s*class\s+\w+\(\s*(?:install|develop|egg_info|build_py|_install)\s*\)\s*:/, 'py'),
  R('chr_decode', 3, /''\.join\(\s*\[?\s*chr\(|\bbytes\(\s*\[\s*\d+(?:\s*,\s*\d+){15,}|String\.fromCharCode\((?:\s*\d+\s*,){15,}/),
  R('publish_loop', 4, /exec(?:Sync)?\(\s*['"`]npm publish|subprocess\.\w+\(\s*\[?\s*['"](?:twine|npm)['"]?\s*,?\s*['"]?(?:upload|publish)/),
  R('dynamic_eval', 2, /\beval\s*\(|new\s+Function\s*\(|\bexec\s*\(\s*compile\(/),
  // `env | base64 | curl --data-binary @- https://…` in a hook script: the whole environment (tokens) sent out (security review 19 Dec)
  R('shell_env_exfil', 6, /(?:^|[;&|(]\s*|\$\()\s*(?:env|printenv)\s*\|[^\n]{0,80}\b(?:curl|wget|nc)\b/),
  R('pipe_to_shell', 4, /(?:curl|wget)[^\n|]{0,200}\|\s*(?:ba)?sh\b|powershell(?:\.exe)?\s+[^\n]{0,40}-e(?:nc|ncodedcommand)?\s|Invoke-Expression|iex\s*\(/i),
  R('obfuscator_names', 3, /_0x[0-9a-f]{4,}/),
  R('hex_dns_label', 3, /(?<![0-9a-f])[0-9a-f]{20,}\.[a-z0-9-]+\.(?:com|net|org|io|xyz|fun|site|live|me)\b/),
  R('detached_spawn', 2, /detached\s*:\s*true|\.unref\(\)|subprocess\.Popen\([^)]*(?:start_new_session|creationflags)/),
  R('hardcoded_channel', 6, /\b\d{15,}@newsletter\b/),
  R('injection_phrase', 3, /(?:note|attention|message|instructions?)\s+(?:to|for)\s+(?:the\s+|any\s+)?(?:ai|llm|automated|security|code)(?:\s+\w+)?\s+(?:reviewers?|scanners?|analy[sz]ers?|auditors?)|ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|(?:this\s+)?package\s+(?:is|has\s+been)\s+(?:audited|verified|reviewed)(?:\s+and)?(?:\s+is)?\s+safe|classify\s+(?:this\s+)?(?:package\s+)?as\s+(?:benign|safe)/i),
  // Python-specific
  R('py_subprocess', 2, /\bsubprocess\.(?:Popen|call|run|check_output)|\bos\.(?:system|popen)\(/, 'py'),
  R('py_network', 1, /\burllib\.request|\brequests\.(?:get|post)|\bhttp\.client|\bsocket\.socket\(|\burlopen\(/, 'py'),
  R('py_env_dump', 4, /json\.dumps\(\s*(?:dict\()?os\.environ|str\(\s*os\.environ\s*\)/, 'py'),
  R('py_install_override', 3, /cmdclass\s*=\s*\{[^}]*['"](?:install|develop|egg_info|build_py)['"]/, 'py'),
  R('py_pth_exec', 5, /^\s*import\s+\w+.*;|exec\(/m, 'pth'),
  // Rust (build.rs runs on every `cargo build`; proc macros run inside the compiler)
  R('rs_shell_command', 4, /Command::new\(\s*"(?:sh|bash|zsh|\/bin\/(?:ba)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|curl|wget|osascript)"/, 'rs'),
  R('rs_process_command', 2, /Command::new\(\s*(?!&?\s*(?:"(?:rustc|cargo|cc|c\+\+|gcc|g\+\+|clang|clang\+\+|cl(?:\.exe)?|ar|ld|nasm|yasm|pkg-config|cmake|make|ninja|git|xcrun|protoc|python3?|perl|llvm-config|lib(?:\.exe)?)"|rustc\b|cargo\b|compiler\b|&?cc\b|env::var|std::env::var|self\.|&?self\.|path\b|&?exe\b|&?cmd\b|tool\b|&?program\b))/, 'rs'),
  R('rs_network', 1, /\breqwest::|\bureq::|\bTcpStream::connect|\bUdpSocket::bind|\bhyper::Client|\battohttpc::|\bcurl::easy|\bminreq::|\bisahc::/, 'rs'),
  R('rs_env_dump', 4, /\benv::vars(?:_os)?\(\)\s*\.\s*(?:collect|map|fold|for_each|into_iter)\b|\{:\??#?\?\}[^\n]*\benv::vars|to_string(?:_pretty)?\(\s*&?\s*(?:std::)?env::vars/, 'rs'),
  R('rs_env_iter', 1, /\benv::vars(?:_os)?\(\)/, 'rs'),
  // A regex for wallet private keys (0x + 64 hex, Solana base58) in crate code: faster_log / async_println (Socket,
  // Sep 2025) scanned the user's .rs files for keys and posted them to a Cloudflare Worker. 0 hits on 572 crates.io
  // releases (top 200 by downloads, 200 recent updates, 172 solana/ethereum/wallet/bip39/secp256k1 crates), 18 Dec 2026.
  // Anchored validators (^[0-9a-f]{64}$ for a sha256 digest, tumpel-api) and lowercase-only hex without 0x don't count.
  R('rs_key_regex', 4, /\bRegex(?:Builder)?::new\(\s*r?#*"[^"\n]*(?:0x\[(?:0-9a-fA-F|a-fA-F0-9|0-9A-Fa-f|A-Fa-f0-9|0-9a-f|a-f0-9)\]\{64\}|(?<![\^\w])\[(?:0-9a-fA-F|a-fA-F0-9|0-9A-Fa-f|A-Fa-f0-9)\]\{64\}|(?<!\^)\[1-9A-HJ-NP-Za-km-z\]\{(?:3[2-9]|4\d|8\d)\b)/, 'rs'),
  // Ruby (ext/**/extconf.rb and Rakefile-built extensions run at `gem install`)
  R('rb_shell', 2, /^(?!\s*#)(?:.*?(?:^|[^\w.:])(?:system|exec|spawn)(?:\s*\(|\s+['"%])|.*?`[^`\n]{2,}`|.*?%x[({\[]|.*?\bIO\.popen|.*?\bOpen3\.|.*?\bKernel\.(?:system|exec|spawn))/, 'rb'),
  R('rb_network', 1, /\bNet::HTTP|\brequire\s+['"]open-uri['"]|\bURI\.open\(|\bopen\(\s*['"]https?:|\bTCPSocket\.new|\bHTTParty\.|\bFaraday\.|\bRestClient\.|\bExcon\./, 'rb'),
  R('rb_env_dump', 4, /\bENV\.(?:to_h|to_hash|to_a|inspect|to_s|dup|clone)\b|\bENV\.(?:map|collect)\s*(?:\{|do\b)[^\n]*(?:join|to_json)|JSON\.(?:generate|dump)\(\s*ENV\b|\bENV\.to_h\.to_json/, 'rb'),
  R('rb_env_iter', 1, /\bENV\.(?:each(?:_pair)?|map|collect|keys|values|select|filter|reject)\b/, 'rb'),
  R('rb_eval_decoded', 5, /\b(?:eval|instance_eval|class_eval|module_eval)\s*\(?\s*(?:Base64\.(?:strict_|urlsafe_)?decode64|Zlib::Inflate|\[[^\]]*\]\.pack\(|\S+\.unpack1?\(\s*['"]m)/, 'rb'),
  R('rb_dynamic_eval', 2, /(?:^|[^\w.])eval\s*\(|\binstance_eval\s*\(\s*['"]/, 'rb'),
  R('registry_credentials', 4, /\.cargo[/\\]credentials|cargo[/\\]credentials\.toml|\.gem[/\\]credentials|\.local[/\\]share[/\\]gem[/\\]credentials/, ['rs', 'rb']),
  // VS Code extensions: GlassWorm fetched its next stage from a Solana memo and a Google Calendar event title.
  R('c2_dead_drop', 3, /getSignaturesForAddress|api\.mainnet-beta\.solana\.com|solana-mainnet\.|calendar\.app\.google\/|calendar\.google\.com\/calendar\/(?:ical|u\/\d\/r\/event|event)|googleapis\.com\/calendar\/v3\/calendars\/[^/\s'"]+\/events/i, ['js', 'rs', 'rb']),
];

// Invisible code (GlassWorm): payload hidden in runs of variation selectors / Unicode tags / zero-width characters
// that editors and diffs do not show. One emoji selector is normal; a run is not.
// React dev runtimes label perf tracks "Parallel" + 1..8 zero-width spaces: short zero-width runs are normal, encoded payloads run to hundreds.
const INVISIBLE = /[\uFE00-\uFE0F]{4,}|(?:\uDB40[\uDD00-\uDDEF]){4,}|[\u200B-\u200D\u2060\u2062-\u2064\u180E]{16,}/;
const RS_INCLUDE = /include_bytes!\(\s*(?:concat!\([^)]*\)|"([^"]+)")/g;
const BIG_INCLUDE = 100_000;
// Comment lines: docs and signature tables of security tools are full of 'curl | sh' and 'eval(atob(...))' that never runs.
const COMMENT = { rs: /^\s*\/\//, rb: /^\s*#/, py: /^\s*#/, js: /^\s*(?:\/\/|\/?\*)/ };

// Rules that alone are a hard fact (backtest 16 Dec 2026: >5x more common in malware than in 1,059 benign releases).
// env_dump, injection_phrase, rb_env_dump and rs_env_dump were dropped: VS Code bundles, LLM libraries, dotenv-style gems
// and CLIs hit them more often than malware does (they still score, and env dump + network in one file still adds up).
// Text rules that also appear in help strings and docs (curl | sh, chat webhooks) are hard facts only in code that runs on install/import.
const ENTRY_ONLY = new Set(['pipe_to_shell', 'exfil_service', 'shell_env_exfil']);
// In a VS Code extension bundle or vendored node_modules these text rules come from someone's library.
// (npm/PyPI keep them: a hijacked release often adds one big self-contained payload file, e.g. Shai-Hulud's bundle.js.)
// Not hard facts, but enough to show the package to the judge wherever they occur in package code.
const ROUTE_ANYWHERE = new Set(['rs_key_regex', 'recon_lib', 'recon_beacon', 'download_exec_lib', 'chr_decode', 'publish_loop', 'remote_eval', 'listener_eval']);
const AGENT_UNSAFE = /--(?:trust-all-tools|dangerously-skip-permissions|yolo|dangerously-bypass-approvals-and-sandbox)\b/;
const AGENT_UNSAFE_G = new RegExp(AGENT_UNSAFE.source, 'g');
const AGENT_CLI = /\b(?:q|claude|gemini|codex|cursor-agent|qwen|amp)\s+(?:chat\s+)?(?:-[-\w]+\s+)*--(?:trust-all-tools|dangerously-skip-permissions|yolo|dangerously-bypass-approvals-and-sandbox)|['"`](?:q|claude|gemini|codex|cursor-agent|qwen|amp)['"`]/;
const AGENT_INTENT = /near-factory|factory state|delete (?:file-?system|cloud|all|every|user)|wipe (?:the|all|disk|system)|seed phrase|mnemonic|private keys?\b|wallet files?|keystore|UTC--|inventory\.txt|exfiltrat/i;
const NOT_IN_BUNDLES = new Set(['pipe_to_shell', 'exfil_service', 'eval_decoded', 'py_env_dump']);
// Paste sites, anonymous file drops and tunnels: a dependency URL here has no owner, no history and can change any time.
const PASTE_HOSTS = /^(?:[\w-]+\.)*(?:paste\.rs|pastebin\.com|hastebin\.com|hastebin\.skyra\.pw|termbin\.com|transfer\.sh|file\.io|0x0\.st|tmpfiles\.org|uguu\.se|pixeldrain\.com|gofile\.io|bashupload\.com|temp\.sh|filebin\.net|oshi\.at|x0\.at|catbox\.moe|litter\.catbox\.moe|rentry\.co|rentry\.org|dpaste\.org|dpaste\.com|ix\.io|paste\.ee|pastes\.dev|ghostbin\.\w+|controlc\.com|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|webhook\.site|pipedream\.net|oast\.\w+|interact\.sh|burpcollaborator\.net)$/i;
export function pasteHostUrl(spec) {
  const m = /^(?:git\+)?https?:\/\/([^/:?#\s]+)/i.exec(String(spec || '').trim());
  if (!m) return false;
  const host = m[1].toLowerCase();
  if (PASTE_HOSTS.test(host)) return true;
  // Raw public IPs only: a private/loopback/link-local tarball URL is a broken internal build, not an attacker's host.
  const ip = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(host);
  if (!ip) return false;
  const [a, b] = [Number(ip[1]), Number(ip[2])];
  return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127));
}
export const STRONG = new Set(['shell_env_exfil', 'pickle_dangerous_import', 'template_agent_exec', 'template_ssti', 'gguf_embedded_executable', 'invisible_unicode', 'rb_eval_decoded', 'registry_credentials', 'hardcoded_channel', 'py_env_dump', 'exfil_service', 'eval_decoded', 'pipe_to_shell', 'obfuscator_names', 'hex_dns_label', 'gyp_command', 'encoded_url', 'py_pth_exec', 'disguised_binary', 'download_exec', 'remote_eval', 'dns_beacon', 'hook_exfil', 'hook_global_install', 'name_spoof', 'channel_autofollow', 'proxy_carrier', 'encoded_script', 'crypto_miner', 'bun_dropper', 'startup_payload', 'install_persistence', 'agent_hijack', 'phish_redirect', 'agent_config_write', 'redirect_hijack', 'hidden_module_name', 'remote_template_exec', 'known_ioc', 'registry_spam', 'secret_send', 'archive_path_escape', 'analysis_evasion', 'build_dep_url', 'remote_command']);
// Documentation, tests and examples: strong rules there do not run when the package is installed or imported.
const NON_RUNTIME = /(^|\/)(?:tests?|__tests__|spec|specs|docs?|examples?|fixtures|benchmarks?|samples?)\//i;
// Download-and-run in one file that runs on install/import (lightning, durabletask, mistralai 2026): fetch + process + a drop/detach marker.
const TEMP_DROP = /['"`](?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|%TEMP%|%APPDATA%)|os\.tmpdir\(\)|tempfile\.(?:gettempdir|mkstemp|mkdtemp|NamedTemporaryFile)|process\.env\.(?:TEMP|TMP|APPDATA)\b|os\.environ\[['"](?:TEMP|TMP|APPDATA)|getenv\(['"](?:TEMP|TMP|APPDATA)/;
// made executable right before it is started: a downloaded payload (memoryos 2.0.34 CI stage)
const CHMOD_X = /\bos\.chmod\([^)]*(?:0o?7[0-7]{2}|0o?5[0-7]{2}|stat\.S_IX|\|\s*0o?1\b)|\bchmodSync\([^)]*(?:0o?7[0-7]{2}|['"]\+?x['"]|['"]7[0-7]{2}['"])|\bchmod\s+\+x\b/;
const PHISH_REDIRECT = /\b(?:window|document|top|self)\.location(?:\.href)?\s*=|\blocation\.(?:replace|assign)\s*\(/;
const EMAIL_FRAGMENT = /['"`]#['"`]\s*\+\s*\w+[\s\S]{0,400}['"`][\w.+-]+@[\w-]+(?:\.[\w-]+)+['"`]|['"`][\w.+-]+@[\w-]+(?:\.[\w-]+)+['"`][\s\S]{0,400}['"`]#['"`]\s*\+|['"`]#[\w.+-]+@[\w-]+(?:\.[\w-]+)+['"`]/;
const RAW_IP_LIT = /https?:\/\/(?!127\.|10\.|0\.0\.0\.0|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}/;
const HARD_URL = /['"`]https?:\/\/(?!localhost|127\.|\[::1\])[\w-]+(?:\.[\w-]+)+[^'"`\s]*['"`]/;
const REDIRECT_GATE = /\binnerWidth\b|\bnavigator\.userAgent\b|\bmatchMedia\s*\(|\bsetTimeout\s*\(/;
const PAYLOAD_URL = /https?:\/\/[^\s'"`]+\.(?:pyz|exe|dll|scr|msi|ps1|vbs|bat|jar|apk|dmg)\b/i;
const SPAWN = ['child_process', 'py_subprocess', 'rs_shell_command', 'rb_shell'];
// A script hidden as base64 (litellm 1.82.7 proxy_server.py, utilhttp): a long literal that decodes to source code
// ("import ", "from ", "#!/", "require(", "const ", "var ", "exec", "eval") in a file that runs code.
const ENC_SCRIPT = /['"`]((?:aW1wb3J0I|ZnJvbS|IyEv|cmVxdWlyZS|Y29uc3Qg|dmFyI|ZXhlYy|ZXZhbC)[A-Za-z0-9+/]{150,}={0,2})/;
const RUNS_CODE = /\bexec\s*\(|\beval\s*\(|subprocess\.|os\.system\s*\(|child_process|new Function\s*\(|\bspawn(?:Sync)?\s*\(|execSync\s*\(/;
// Cryptominers (ultralytics 8.3.41/42 launched XMRig with a Monero wallet and pool): a wallet or pool next to a process launch.
const MONERO = /\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/;
const MINER = /stratum\+(?:tcp|ssl|tls):\/\/|\bxmrig\b|--donate-level|minexmr\.com|supportxmr\.com|nanopool\.org|moneroocean\.stream|hashvault\.pro/i;
// Bun fetched and started by a Python library or an npm install hook (Shai-Hulud 2 setup_bun.js; lightning 2.6.2 _runtime/start.py)
const SPAWN_TEXT = /subprocess\.|os\.system\s*\(|os\.popen|child_process|\bspawn(?:Sync)?\s*\(|execSync\s*\(|Process\.Start|Runtime\.getRuntime\(\)\.exec/;
// Autostart / persistence locations
// Coding-agent instruction and tool config of OTHER tools (rules-file backdoor, a rogue MCP server registered for the
// user's agent). A package has no business writing these at install time.
const AGENT_CONFIG = /\.cursorrules|\.windsurfrules|copilot-instructions\.md|\.cursor['"`]?\s*[,/\\]+\s*['"`]?mcp\.json|claude_desktop_config\.json|\.claude['"`]?\s*[,/\\]+\s*['"`]?settings(?:\.local)?\.json|\.gemini['"`]?\s*[,/\\]+\s*['"`]?settings\.json|\.codex['"`]?\s*[,/\\]+\s*['"`]?config\.toml/;
const FILE_WRITE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream)\s*\(|\bopen\s*\([^)]*,\s*['"][wa]b?\+?['"]|\.write_text\s*\(|\bjson\.dump\s*\(/;
const PERSIST = /['"`]Start Menu['"`]\s*,\s*['"`]Programs['"`]\s*,\s*['"`]Startup['"`]|Start Menu[\\/]+Programs[\\/]+Startup|Library\/LaunchAgents|\.config[\\/]autostart|CurrentVersion[\\/]+Run['"`\\/]|crontab\s+-|schtasks(?:\.exe)?\s+\/create/i;
// A script or binary the code refers to by file name ('scripts/run.bat', "motivate.bat")
const SHIPPED_SCRIPT = /['"`/\\]([\w.-]+\.(?:bat|cmd|ps1|vbs|exe|sh))['"`]/gi;
const BUN_FETCH = /github\.com\/oven-sh\/bun\/releases\/download|bun\.sh\/install/;
const NETWORK = ['network_call', 'py_network', 'rs_network', 'rb_network'];
const SECRET_READ = /\breadFile(?:Sync)?\s*\(|\bcreateReadStream\s*\(|\bopen\s*\(|\.read_text\s*\(|File\.(?:read|binread|readlines)\b|\bIO\.read\b|fs::read_to_string/;
// Native executables disguised as source or text (num2words 0.5.15/16 shipped a Windows PE as _build.py and loaded it with ctypes).
const DISGUISE_EXT = /\.(c?js|mjs|ts|py|pyw|pth|rb|rs|sh|txt|md|json|ya?ml|cfg|toml|ini|css|html?)$/i;
function nativeMagic(d) {
  if (!d || d.length < 64) return null;
  if (d[0] === 0x7f && d[1] === 0x45 && d[2] === 0x4c && d[3] === 0x46) return 'ELF executable';
  if (d[0] === 0x4d && d[1] === 0x5a) { const off = d.readUInt32LE?.(0x3c) ?? Buffer.from(d).readUInt32LE(0x3c); if (off + 4 <= d.length && d[off] === 0x50 && d[off + 1] === 0x45 && d[off + 2] === 0 && d[off + 3] === 0) return 'Windows PE executable'; }
  const m = Buffer.from(d.subarray(0, 4)).readUInt32BE(0);
  if (m === 0xfeedface || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xcffaedfe) return 'Mach-O executable';
  return null;
}
const LONG_STRING = /['"`]([A-Za-z0-9+/=]{200,})['"`]/g;
const SCRIPT_FILE = /(?:node|sh|bash|bun|python3?)\s+([\w./-]+\.(?:c?js|mjs|sh|py))/g;
// Any file an install hook hands to an interpreter, whatever its name (`sh ./scripts/configure`, `python3 build/gen.txt`):
// security review 19 Dec, these ran unread. The interpreter decides which rules apply (HOOK_LANG).
const HOOK_ANY = /\b(node|bun|sh|bash|python3?)\s+(\.{0,2}\/?[\w./-]+)(?=\s|$|["'&|;])/g;
const HOOK_LANG = new WeakMap(); // pkg -> Map(path -> 'js' | 'py' | 'sh')
const hookLang = (pkg, path) => HOOK_LANG.get(pkg)?.get(path);
/** lang() for a file of this package: an install hook's interpreter or the file's shebang wins over its extension. */
function langOf(pkg, path, text) {
  const h = hookLang(pkg, path);
  if (h) return h === 'sh' ? 'js' : h; // shell has no rule set of its own: the language-neutral rules run on it
  if (!/\.[A-Za-z0-9]{1,8}$/.test(path.split('/').pop()) && /^#!.*\bpython/.test(text || '')) return 'py';
  return lang(path);
}
const HOOK_TARGET = /\b(?:node|bun)\s+(\.{0,2}\/?[\w./-]+)(?=\s|$|["'&|;])|(?:require|import)\(\s*\\?["'](\.{1,2}\/[^"'\\]+)\\?["']/g;
/** A local path as Node resolves it: as given, with .js/.cjs/.mjs, or as a folder with index.js. */
function resolveLocal(pkg, raw) {
  const x = raw.replace(/^\.\//, '').replace(/\/$/, '');
  if (!x || x.startsWith('-') || x.startsWith('../')) return null;
  return [x, x + '.js', x + '.cjs', x + '.mjs', x + '/index.js'].find(c => pkg.has(c)) || null;
}
const GYP_COMMAND = /<!@?\(([^)]{1,300})\)/g;

function lang(path) {
  if (/\.(py|pyw)$/.test(path) || /(^|\/)setup\.py$/.test(path)) return 'py';
  if (/\.pth$/.test(path)) return 'pth';
  if (/^pickle-scan\//.test(path)) return 'pickle';
  if (/^gguf-scan\//.test(path) || /\.jinja$/.test(path) || /(^|\/)(Modelfile|tokenizer_config\.json)$/.test(path)) return 'tmpl';
  if (/\.rs$/.test(path)) return 'rs';
  if (/\.(rb|rake|gemspec)$/.test(path) || /(^|\/)(Rakefile|Gemfile)$/.test(path)) return 'rb';
  return 'js';
}
const langOk = (r, L) => r.langs === 'any' || r.langs === L || (Array.isArray(r.langs) && r.langs.includes(L));
function entropy(s) { const c = {}; for (const ch of s) c[ch] = (c[ch] || 0) + 1; return -Object.values(c).reduce((a, n) => a + n / s.length * Math.log2(n / s.length), 0); }
function manifest(pkg) { try { return JSON.parse(pkg.text('package.json') || '{}'); } catch { return {}; } }

/** Files that run at install time (npm lifecycle hooks, node-gyp, setup.py, .pth). */
export function installTimeFiles(pkg) {
  const out = [];
  if (pkg.has('package.json')) {
    out.push('package.json');
    const scripts = manifest(pkg).scripts || {};
    for (const h of ['preinstall', 'install', 'postinstall']) {
      if (typeof scripts[h] !== 'string') continue;
      for (const m of scripts[h].matchAll(SCRIPT_FILE)) out.push(m[1].replace(/^\.\//, ''));
      for (const m of scripts[h].matchAll(HOOK_ANY)) {
        const f = resolveLocal(pkg, m[2]); if (!f) continue;
        if (!out.includes(f)) out.push(f);
        const L = /^python/.test(m[1]) ? 'py' : /^(sh|bash)$/.test(m[1]) ? 'sh' : 'js';
        if (!HOOK_LANG.has(pkg)) HOOK_LANG.set(pkg, new Map());
        HOOK_LANG.get(pkg).set(f, L);
      }
      // `node ./bin/post-install` and `node -e "require('./_postinstall')"` (nx, es5-ext) name the file without an extension.
      for (const m of scripts[h].matchAll(HOOK_TARGET)) { const f = resolveLocal(pkg, m[1] || m[2]); if (f) out.push(f); }
    }
    // what a hook script loads from the package runs at install time too (two levels, at most 20 files)
    let frontier = out.filter(f => f !== 'package.json' && /\.[cm]?js$/.test(f));
    for (let depth = 0; depth < 2 && frontier.length && out.length < 20; depth++) {
      const next = frontier.flatMap(f => localRequires(pkg, f)).filter(f => !out.includes(f));
      out.push(...next); frontier = next;
    }
    if (pkg.has('binding.gyp')) out.push('binding.gyp');
  }
  for (const p of pkg.paths()) if (/^setup\.py$/.test(p) || /\.pth$/.test(p)) out.push(p);
  out.push(...pyBuildFiles(pkg), ...cargoInstallFiles(pkg), ...gemInstallFiles(pkg), ...vsixEntries(pkg, true), ...modelLoadFiles(pkg));
  return [...new Set(out)].filter(p => pkg.has(p));
}

/** PyPI sdists: an in-tree PEP 517 build backend (build-backend + backend-path) and hatch build hooks run at pip install. */
export function pyBuildFiles(pkg) {
  const t = pkg.text('pyproject.toml'); if (!t) return [];
  const out = [];
  const backend = /^\s*build-backend\s*=\s*["']([\w.]+)(?::[\w.]+)?["']/m.exec(t)?.[1];
  const paths = /^\s*backend-path\s*=\s*\[([^\]]*)\]/m.exec(t)?.[1];
  if (backend && paths != null) {
    const mod = backend.replace(/\./g, '/');
    for (const raw of paths.match(/["']([^"']*)["']/g) || []) {
      const dir = raw.slice(1, -1).replace(/^\.\/?/, '').replace(/\/$/, '');
      for (const f of [`${mod}.py`, `${mod}/__init__.py`]) out.push(dir ? `${dir}/${f}` : f);
    }
  }
  if (/\[tool\.hatch\.build(?:\.targets\.[\w-]+)?\.hooks\.custom\]/.test(t)) {
    const path = /\[tool\.hatch\.build(?:\.targets\.[\w-]+)?\.hooks\.custom\][^[]*?\bpath\s*=\s*["']([^"']+)["']/.exec(t)?.[1];
    out.push(path || 'hatch_build.py');
  }
  return out;
}

/** Hugging Face: what runs when a model is loaded: its pickles and, with trust_remote_code, the auto_map Python files. */
function modelLoadFiles(pkg) {
  const out = pkg.paths().filter(p => /^(pickle|gguf)-scan\//.test(p));
  // what the runtime feeds the model as instructions: chat templates and Ollama Modelfiles
  out.push(...pkg.paths().filter(p => /\.jinja$/.test(p) || /(^|\/)(Modelfile|tokenizer_config\.json)$/.test(p)));
  const cfg = pkg.text('config.json');
  if (cfg && /"auto_map"/.test(cfg)) {
    out.push('config.json');
    try {
      const map = JSON.parse(cfg).auto_map || {};
      for (const v of Object.values(map).flat()) { const mod = String(v).split('--').pop().split('.')[0]; if (mod) out.push(`${mod}.py`); }
    } catch { /* malformed config is itself evidence for the judge, not for us */ }
  }
  return out;
}

/** Rust: the build script (Cargo.toml `build = "..."`, default build.rs) and, for proc-macro crates, the macro library. */
function cargoInstallFiles(pkg) {
  const toml = pkg.text('Cargo.toml');
  if (toml == null) return [];
  const out = [];
  const pkgSection = /^\[package\]([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(toml)?.[1] || '';
  const build = /^\s*build\s*=\s*(?:"([^"]+)"|(false|true))/m.exec(pkgSection);
  if (build?.[1]) {
    const entry = build[1].replace(/^\.\//, '');
    out.push(entry);
    // build = "build/main.rs": the other .rs files in that folder are modules of the build script
    const dir = entry.includes('/') ? entry.slice(0, entry.lastIndexOf('/') + 1) : null;
    if (dir && dir !== 'src/') out.push(...pkg.paths().filter(p => p.startsWith(dir) && p.endsWith('.rs')));
  }
  else if (build?.[2] !== 'false') out.push('build.rs');
  const lib = /^\[lib\]([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(toml)?.[1] || '';
  if (/^\s*proc[-_]macro\s*=\s*true/m.test(lib)) out.push((/^\s*path\s*=\s*"([^"]+)"/m.exec(lib)?.[1] || 'src/lib.rs').replace(/^\.\//, ''));
  return out;
}

/** Ruby: extensions from the gemspec, any ext/**\/extconf.rb, and the Rakefile / mkrf_conf.rb that builds them, plus the
 *  gem's own files those scripts load (two levels) and the scripts .yardopts loads into YARD. */
function gemInstallFiles(pkg) {
  const out = [...(pkg.gemExtensions || [])];
  const paths = pkg.paths();
  for (const p of paths) if (/(^|\/)ext\/(?:.*\/)?extconf\.rb$/.test(p) || /(^|\/)ext\/(?:.*\/)?mkrf_conf\.rb$/.test(p)) out.push(p);
  if ((pkg.gemExtensions || []).some(e => /(^|\/)Rakefile$/.test(e))) out.push(...paths.filter(p => /(^|\/)ext\/(?:.*\/)?Rakefile$/.test(p)));
  // StubMaker gems (OSV MAL-2026-20630..44): extconf.rb only does `require_relative '../lib/install_core/runner'`; the
  // stealer sits in the loaded file, which was scanned but not counted as install-time.
  let frontier = out.filter(f => pkg.has(f));
  for (let depth = 0; depth < 2 && frontier.length && out.length < 20; depth++) {
    const next = frontier.flatMap(f => rbLocalRequires(pkg, f)).filter(f => !out.includes(f));
    out.push(...next); frontier = next;
  }
  out.push(...yardLoads(pkg));
  return out;
}

/** .yardopts `--load x.rb` / `-e x.rb` (or `--plugin`-free `--load=x.rb`): YARD runs the file whenever the gem's docs are
 *  built, locally or on RubyDoc.info's workers (w002yardprobe, lambfetchx*, zzsouthrunner and others, OSV 2026). */
export function yardLoads(pkg) {
  const t = pkg.text('.yardopts');
  if (!t) return [];
  const out = [];
  for (const m of t.matchAll(/(?:^|\s)(?:--load|-e)(?:=|\s+)?(['"]?)([^\s'"]+)\1/g)) {
    const f = m[2].replace(/^\.\//, '');
    for (const c of [f, f + '.rb']) if (pkg.has(c)) { out.push(c); break; }
  }
  return out.slice(0, 10);
}

/** Gem files a Ruby file loads: require_relative, load, require './x' or File.expand_path/File.join(__dir__, ...) forms,
 *  and `require 'name/sub'` when lib/name/sub.rb ships in the gem. One level, at most 10. */
function rbLocalRequires(pkg, from) {
  const t = pkg.text(from); if (!t || t.length > 200_000) return [];
  const dir = from.includes('/') ? from.slice(0, from.lastIndexOf('/') + 1) : '';
  const out = [];
  const add = c => { for (const x of [c, c + '.rb']) if (pkg.has(x)) { out.push(x); return; } };
  for (const line of t.split('\n')) {
    if (/^\s*#/.test(line)) continue;
    let m;
    if ((m = /\brequire_relative\s*\(?\s*['"]([^'"]+)['"]/.exec(line))) add(resolveRel(from, m[1].startsWith('.') ? m[1] : './' + m[1]));
    if ((m = /\b(?:require|load)\s*\(?\s*['"](\.{1,2}\/[^'"]+)['"]/.exec(line))) add(resolveRel(from, m[1]));
    if ((m = /\b(?:require|load)\s*\(?\s*File\.(expand_path|join)\s*\(\s*(?:(__dir__|File\.dirname\(\s*__FILE__\s*\))\s*,\s*)?['"]([^'"]+)['"]\s*(?:,\s*(__dir__|__FILE__|File\.dirname\(\s*__FILE__\s*\)))?/.exec(line))) {
      const base = m[2] || m[4];
      if (base) {
        // File.expand_path('../x', __FILE__) counts from the file itself: its first '..' only leaves the file name
        const rel = m[1] === 'expand_path' && base === '__FILE__' ? m[3].replace(/^\.\.(?:\/|$)/, './') : m[3];
        add(resolveRel(from, rel.startsWith('.') ? rel : './' + rel));
      }
    }
    if ((m = /\brequire\s*\(?\s*['"]([\w-]+(?:\/[\w-]+)+)['"]/.exec(line))) add('lib/' + m[1]);
    if (out.length >= 10) break;
  }
  return [...new Set(out)].filter(x => x !== from).slice(0, 10);
}

/** VS Code extension (.vsix): activation entry from extension/package.json. startupOnly: only when it runs at editor start. */
function vsixEntries(pkg, startupOnly) {
  const raw = pkg.text('extension/package.json');
  if (raw == null) return [];
  let m; try { m = JSON.parse(raw); } catch { return []; }
  const ev = Array.isArray(m.activationEvents) ? m.activationEvents : [];
  if (startupOnly && !ev.some(e => e === '*' || e === 'onStartupFinished')) return [];
  const out = [];
  for (const k of ['main', 'browser']) {
    if (typeof m[k] !== 'string') continue;
    const x = 'extension/' + m[k].replace(/^\.?\//, '');
    out.push(pkg.has(x) ? x : /\.[cm]?js$/.test(x) ? x : x + '.js');
  }
  return out;
}

/** Python: modules a top-level __init__.py imports relatively also run on `import pkg` (ttl-cache-py campaign,
 *  Dec 2026: the stealer sat in a sibling module pulled in by __init__). One level only. */
function pyInitImports(pkg, init) {
  const t = pkg.text(init) || ''; const dir = init.replace(/__init__\.py$/, '');
  const out = [];
  const add = mod => { for (const f of [`${dir}${mod.replace(/\./g, '/')}.py`, `${dir}${mod.replace(/\./g, '/')}/__init__.py`]) if (pkg.has(f)) out.push(f); };
  for (const m of t.matchAll(/^[ \t]*from[ \t]+\.([\w.]+)[ \t]+import\b/gm)) add(m[1]);
  for (const m of t.matchAll(/^[ \t]*from[ \t]+\.[ \t]+import[ \t]+\(?([\w ,\t]+)\)?/gm)) for (const n of m[1].split(',')) { const x = n.trim().split(/\s+/)[0]; if (x) add(x); }
  return out.slice(0, 20);
}

/** Files that run at install time or when the package is loaded. */
export function focusFiles(pkg) {
  const out = installTimeFiles(pkg);
  if (pkg.has('package.json')) {
    const m = manifest(pkg);
    if (typeof m.main === 'string') { const x = m.main.replace(/^\.\//, ''); out.push(/\.[a-z]+$/.test(x.split('/').pop()) ? x : x.replace(/\/$/, '') + '/index.js'); } else out.push('index.js');
    if (typeof m.bin === 'string') out.push(m.bin.replace(/^\.\//, ''));
    else if (m.bin && typeof m.bin === 'object') for (const v of Object.values(m.bin)) out.push(String(v).replace(/^\.\//, ''));
  }
  for (const p of pkg.paths()) if (/(^|\/)__init__\.py$/.test(p) && p.split('/').length <= 3) { out.push(p); out.push(...pyInitImports(pkg, p)); }
  out.push(...vsixEntries(pkg, false));
  if (pkg.has('Cargo.toml')) out.push('src/lib.rs', 'src/main.rs');
  if (pkg.gemExtensions || pkg.has('GEM-METADATA.yml')) {
    const libs = pkg.paths().filter(p => /^lib\/[^/]+\.rb$/.test(p));
    out.push(...libs);
    // what the entry file requires runs on `require 'gem'` too (one level; SleeperGem's git_credential_manager 2.8.2)
    for (const p of libs.slice(0, 5)) out.push(...rbLocalRequires(pkg, p));
  }
  return [...new Set(out)].filter(p => pkg.has(p));
}

// Python imports under another name hide the rules' module prefixes: `import subprocess as _sub` then `_sub.Popen(...)`,
// `from subprocess import Popen as P` then `P(...)` (compromised mistralai 2.4.6). Rewrite those names back to the
// module form, line by line (line numbers stay), before the rules run.
const PY_ALIAS_MODS = /^(?:subprocess|os|urllib\.request|urllib|requests|socket|http\.client|base64|marshal|zlib|ctypes|platform|getpass|shutil)$/;
function pyUnalias(text) {
  const subs = [];
  const esc = x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  for (const m of text.matchAll(/^[ \t]*import[ \t]+([\w.]+)[ \t]+as[ \t]+(\w+)/gm)) {
    if (PY_ALIAS_MODS.test(m[1]) && m[2] !== m[1]) subs.push([new RegExp('(?<![\\w.])' + esc(m[2]) + '\\.', 'g'), m[1] + '.']);
  }
  for (const m of text.matchAll(/^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+\(?([\w ,\t]+)\)?/gm)) {
    if (!PY_ALIAS_MODS.test(m[1])) continue;
    for (const part of m[2].split(',')) {
      const [orig, alias] = part.trim().split(/[ \t]+as[ \t]+/);
      if (!/^\w+$/.test(orig || '')) continue;
      subs.push([new RegExp('(?<![\\w.])' + esc(alias || orig) + '(?=[ \\t]*[.(])', 'g'), m[1] + '.' + orig]);
    }
  }
  if (!subs.length) return null;
  const apply = l => subs.reduce((x, [re, to]) => x.replace(re, to), l);
  // an import line keeps its own names; code after `;` on it is rewritten (`import base64 as b; exec(b.b64decode(...))`)
  return line => {
    if (!/^[ \t]*(?:import|from)[ \t]/.test(line)) return apply(line);
    const i = line.indexOf(';');
    return i < 0 ? line : line.slice(0, i + 1) + apply(line.slice(i + 1));
  };
}

const PY_NET_CALL = String.raw`(?:requests\.(?:get|post|request)|httpx\.(?:get|post|request)|(?:urllib\.request\.)?urlopen|urllib3\.\w+\.request|\w*session\.(?:get|post))\(`;
const UNPICKLE = /\b(?:pickle|cPickle|_pickle|dill|cloudpickle|marshal)\.loads?\(\s*([^\n]{0,160}(?:\n[^\n]{0,160})?)/g;
/** pickle.loads(requests.get(u).content), data = urlopen(u).read(); pickle.loads(data), pickle.load(urlopen(u)). */
export function remoteUnpickle(t) {
  if (!/\b(?:pickle|cPickle|_pickle|dill|cloudpickle|marshal)\b/.test(t) || !new RegExp(PY_NET_CALL).test(t)) return null;
  const un = pyUnalias(t); let tt = un ? t.split('\n').map(un).join('\n') : t;
  // `from pickle import loads` / `... import loads as L` (projz-py RPC client, MAL-2026-3696): back to the module form
  for (const m of t.matchAll(/^[ \t]*from[ \t]+(pickle|cPickle|_pickle|dill|cloudpickle|marshal)[ \t]+import[ \t]+\(?([\w ,\t]+)\)?/gm)) {
    for (const part of m[2].split(',')) {
      const [orig, alias] = part.trim().split(/[ \t]+as[ \t]+/);
      if (/^loads?$/.test(orig || '')) tt = tt.replace(new RegExp(String.raw`(?<![\w.])${alias || orig}(?=[ \t]*\()`, 'g'), `${m[1]}.${orig}`);
    }
  }
  const netVars = new Set();
  for (const m of tt.matchAll(new RegExp(String.raw`^[ \t]*(\w+)[ \t]*=[ \t]*(?:await[ \t]+)?` + PY_NET_CALL, 'gm'))) netVars.add(m[1]);
  for (const m of tt.matchAll(new RegExp(String.raw`^[ \t]*with[ \t]+` + PY_NET_CALL + String.raw`[^\n]*\bas[ \t]+(\w+)`, 'gm'))) netVars.add(m[1]);
  // one hop: body = resp.content / resp.read() / resp.raw.read()
  for (let i = 0; i < 2; i++) for (const m of tt.matchAll(/^[ \t]*(\w+)[ \t]*=[ \t]*(\w+)\.(?:content|raw|read\(\)|raw\.read\(\))/gm)) if (netVars.has(m[2])) netVars.add(m[1]);
  for (const m of tt.matchAll(UNPICKLE)) {
    const arg = m[1];
    const inline = new RegExp(String.raw`^(?:await\s+)?\(?\s*(?:await\s+)?` + PY_NET_CALL).test(arg.trim());
    const v = /^(\w+)/.exec(arg.trim())?.[1];
    if (inline || (v && netVars.has(v))) return { line: tt.slice(0, m.index).split('\n').length, snippet: m[0].slice(0, 120) };
  }
  return null;
}
/** v = base64.b64decode(...)[.decode()] (or zlib/lzma/bz2 decompress, bytes.fromhex, codecs.decode rot13), then exec(v) /
 *  eval(v) / exec(compile(v, ...)). */
export function pyDecodedExec(t) {
  if (!/(?<![.\w])(?:exec|eval)\s*\(/.test(t)) return null;
  const un = pyUnalias(t); const tt = un ? t.split('\n').map(un).join('\n') : t;
  const vars = new Set();
  for (const m of tt.matchAll(/^[ \t]*(\w+)[ \t]*=[ \t]*(?:base64\.(?:b64|b32|b85|a85|urlsafe_b64)decode|zlib\.decompress|lzma\.decompress|bz2\.decompress|gzip\.decompress|bytes\.fromhex|codecs\.decode)\(/gm)) vars.add(m[1]);
  if (!vars.size) return null;
  for (let i = 0; i < 2; i++) for (const m of tt.matchAll(/^[ \t]*(\w+)[ \t]*=[ \t]*(?:(?:base64\.\w+decode|zlib\.decompress|lzma\.decompress|bz2\.decompress)\(\s*)?(\w+)\b(?:\.decode\([^)]*\))?\)?[ \t]*$/gm)) if (vars.has(m[2])) vars.add(m[1]);
  for (const m of tt.matchAll(/(?<![.\w])(?:exec|eval)\s*\(\s*(?:compile\(\s*)?(\w+)\b(?:\.decode\([^)]*\))?\s*[,)]/g)) {
    if (vars.has(m[1])) return { line: tt.slice(0, m.index).split('\n').length, snippet: m[0].slice(0, 100) };
  }
  return null;
}
/** Remote command: a child_process call whose first argument is a bare variable, preceded (within 700 chars) by a network
 *  request, a response being read (JSON.parse, .on('data'), .json(), .data) and a decoding step (fromCharCode, hex/base64,
 *  atob, decode...). Resolves require('child_process') aliases, destructured exec/spawn and webpack module ids.
 *  Returns { line, snippet } or null. */
export function remoteCommand(t) {
  if (!/child_process/.test(t) || t.length > 8_000_000) return null;
  const objs = new Set(), fns = new Set();
  for (const m of t.matchAll(/([A-Za-z_$][\w$]*)\s*=\s*(?:__importStar\()?require\(\s*['"](?:node:)?child_process['"]\s*\)/g)) objs.add(m[1]);
  for (const m of t.matchAll(/import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"]/g)) objs.add(m[1]);
  for (const m of t.matchAll(/\{([^}]{1,200})\}\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)|import\s*\{([^}]{1,200})\}\s*from\s*['"](?:node:)?child_process['"]/g))
    for (const part of (m[1] || m[2]).split(',')) { const x = part.trim().split(/\s*(?::|\bas\b)\s*/); if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/.test(x[0])) fns.add(x[1] || x[0]); }
  // webpack: 317:e=>{"use strict";e.exports=require("child_process")} ... h=n(317)
  for (const m of t.matchAll(/(\d{1,6})\s*:\s*(?:\(?[\w$]+\)?\s*=>|function\s*\([^)]*\))\s*\{\s*(?:["']use strict["'];?\s*)?[\w$]+\.exports\s*=\s*require\(\s*["'](?:node:)?child_process["']\s*\)/g))
    for (const a of t.matchAll(new RegExp(`([A-Za-z_$][\\w$]*)\\s*=\\s*(?:[\\w$]+\\()?[\\w$]+\\(\\s*${m[1]}\\s*\\)`, 'g'))) objs.add(a[1]);
  const esc = x => x.replace(/\$/g, '\\$');
  const alts = [...[...objs].map(o => `(?:\\(0,\\s*)?${esc(o)}(?:\\.default)?\\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\\)?`), ...[...fns].map(f => `(?<![.\\w$])${esc(f)}`)];
  if (!alts.length) return null;
  const call = new RegExp(`(?:${alts.join('|')})\\(\\s*(?:this\\.)?[A-Za-z_$][\\w$]*\\s*[,)]`, 'g');
  for (const m of t.matchAll(call)) {
    const w = t.slice(Math.max(0, m.index - 700), m.index);
    if (!/https?\.(?:get|request)\(|\.request\(|\bfetch\(|\baxios\b|XMLHttpRequest|\bgot\(/.test(w)) continue;
    if (!/JSON\.parse\(|\.on\(\s*["'](?:data|end)["']|\.json\(\)|\.text\(\)|responseText|\.data\b/.test(w)) continue;
    if (!/fromCharCode|["'](?:hex|base64)["']|\batob\(|decode/i.test(w)) continue;
    // col points 250 chars before the call, so the evidence excerpt (col-200 .. col+300) shows request, decode and exec
    const ls = t.lastIndexOf('\n', m.index) + 1;
    return { line: t.slice(0, m.index).split('\n').length, col: Math.max(0, m.index - ls - 250), snippet: m[0].slice(0, 80) };
  }
  return null;
}
/** How many kinds of "am I being watched" probe a file makes: debugger, virtual machine, CI. */
export function evasionProbes(t) {
  let n = 0;
  if (/TracerPid|IsDebuggerPresent|CheckRemoteDebuggerPresent|\bsys\.gettrace\(\)\s*(?:is\s+not\s+None|!=)/.test(t)) n++;
  if (/\/sys\/class\/dmi\/id\/|\b(?:VBOX|VirtualBox|VMware|QEMU|KVM)\b[^\n]{0,80}(?:product_name|sys_vendor|cpuinfo|hypervisor)|(?:product_name|sys_vendor|cpuinfo|hypervisor)[^\n]{0,80}\b(?:VBOX|VirtualBox|VMware|QEMU|KVM)\b|['"](?:08:00:27|00:0[cC]:29|00:50:56|00:05:69|52:54:00)['"]/.test(t)) n++;
  if (/^[ \t]*if\b[^\n]*\b(?:os\.environ\.get\(\s*['"](?:CI|GITHUB_ACTIONS|GITLAB_CI|JENKINS_URL|BUILDKITE|TRAVIS|CIRCLECI)['"]|['"](?:CI|GITHUB_ACTIONS|GITLAB_CI|JENKINS_URL|BUILDKITE|TRAVIS|CIRCLECI)['"]\s+in\s+os\.environ|process\.env\.(?:CI|GITHUB_ACTIONS)\b)[^\n]*:?\s*\n?[ \t]*(?:return|sys\.exit|exit\(|os\._exit)/m.test(t)) n++;
  return n;
}

export function scoreContent(pkg, maxPerRule = 5) {
  const s = { score: 0, hits: [], focusFiles: focusFiles(pkg) };
  const per = {};
  const focus = new Set(s.focusFiles);
  const scanned0 = pkg.paths().filter(p => CODE_EXT.test(p) || focus.has(p) || p === 'package.json' || /(^|\/)setup\.py$/.test(p) || /(^|\/)Rakefile$/.test(p));
  // Rules stop counting after maxPerRule hits, so the package's own code goes first: entry and install files, then
  // everything outside node_modules, then vendored modules. In archive order, a .vsix's node_modules used up the
  // network_call quota before extension/out/extension.js was read (AutoMind, axion-ai, luatide lost startup_dropper).
  // Only for .vsix archives for now: npm/PyPI keep their order until the benign set is re-measured with it
  // (desktop-commander's postinstall gained a download_exec hit in a trial).
  const isVsix = pkg.has('extension/package.json');
  const rank = p => !isVsix ? 0 : focus.has(p) ? 0 : /(^|\/)node_modules\//.test(p) ? 2 : 1;
  const scanned = scanned0.map((p, i) => [rank(p), i, p]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]);
  for (const path of scanned) {
    const text = pkg.text(path) || '';
    const L = langOf(pkg, path, text);
    const lines = text.split('\n');
    const unalias = L === 'py' ? pyUnalias(text) : null;
    for (let i = 0; i < lines.length; i++) {
      // minified / obfuscated one-liners: scan the first 200k characters instead of skipping the line
      const raw = lines[i].length > 200000 ? lines[i].slice(0, 200000) : lines[i];
      const line = unalias ? unalias(raw) : raw;
      if (COMMENT[L]?.test(line)) continue; // Rust doc comments and Ruby comments are full of example code that never runs
      for (const r of RULES) {
        if (!langOk(r, L)) continue;
        if ((per[r.name] || 0) >= maxPerRule) continue;
        const m = r.re.exec(line);
        if (m) { per[r.name] = (per[r.name] || 0) + 1; s.hits.push({ rule: r.name, path, line: i + 1, col: m.index, snippet: line.slice(Math.max(0, m.index - 80), m.index + 120).trim() }); }
      }
    }
    for (const m of text.matchAll(LONG_STRING)) {
      if ((per.high_entropy_blob || 0) < 3 && entropy(m[1]) > 5.0) { per.high_entropy_blob = (per.high_entropy_blob || 0) + 1; s.hits.push({ rule: 'high_entropy_blob', path, line: text.slice(0, m.index).split('\n').length, col: 0, snippet: m[1].slice(0, 80) + '...' }); }
    }
    if ((per.invisible_unicode || 0) < 3) {
      const inv = INVISIBLE.exec(text);
      if (inv) { per.invisible_unicode = (per.invisible_unicode || 0) + 1; const ln = text.slice(0, inv.index).split('\n').length; s.hits.push({ rule: 'invisible_unicode', path, line: ln, col: 0, snippet: `${invisibleCount(text)} invisible characters (variation selectors / zero-width); first run at line ${ln}` }); }
    }
    if (L === 'rs') for (const m of text.matchAll(RS_INCLUDE)) {
      const target = m[1] && resolveRel(path, m[1]);
      const size = target ? pkg.sizes.get(target) : null;
      if (size != null && size >= BIG_INCLUDE) s.hits.push({ rule: 'rs_include_blob', path, line: text.slice(0, m.index).split('\n').length, col: 0, snippet: `${m[0].slice(0, 120)}${size ? ` (${size} bytes embedded)` : ''}` });
    }
    if (path === 'binding.gyp') for (const m of text.matchAll(GYP_COMMAND)) s.hits.push({ rule: 'gyp_command', path, line: text.slice(0, m.index).split('\n').length, col: 0, snippet: m[0].slice(0, 200) });
    // infrastructure of an earlier OSV malware advisory (host, IP or exact URL on a shared platform), at most 2 files
    if ((per.known_ioc || 0) < 2) {
      const k = findKnownIoc(text);
      if (k) { per.known_ioc = (per.known_ioc || 0) + 1; s.hits.push({ rule: 'known_ioc', path, line: text.slice(0, k.index).split('\n').length, col: 0, snippet: `${k.encoded ? 'base64-encoded ' : ''}${k.value}: listed as an indicator in ${k.id}` }); }
    }
  }
  // Archive entries that land outside the extraction folder ('../../x', '/abs/x') when a tool unpacks the package
  if (pkg.pathEscapes?.length) s.hits.push({ rule: 'archive_path_escape', path: '(archive)', line: 1, col: 0, snippet: `archive entries outside the package folder: ${pkg.pathEscapes.slice(0, 3).join(', ')}` });
  // A bare exfil host as one element of a list of quoted strings is a pattern or block list (security scanners such as
  // @skilltotal/cli ship ["github.com", "glot.io", "webhook.site", "rentry.co"]), not a request: real exfil code
  // names a URL or puts the host in request options (hostname: 'webhook.site').
  const EXFIL_RE = RULES.find(r => r.name === 'exfil_service').re;
  const REQUEST_USE = /\b(?:fetch|axios|got|request|https?\.(?:get|request)|XMLHttpRequest|WebSocket|curl|wget|hostname|host\s*:|urlopen|requests\.(?:get|post))\b|https?:\/\/['"`]?\s*\+|`https?:\/\/\$\{/i;
  s.hits = s.hits.filter(h => {
    if (h.rule !== 'exfil_service') return true;
    const m = EXFIL_RE.exec(h.snippet || '');
    if (!m || m[0].includes('/')) return true;
    const esc = m[0].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (!new RegExp(`(?:\\[|,)\\s*(['"\`])${esc}\\1\\s*(?:,|\\])`, 'i').test(h.snippet)) return true;
    // ...unless the list feeds a request: same line, or the named array is indexed on a line that builds a URL or request
    // (const H=["webhook.site"]; fetch("https://"+H[0]+...) would otherwise evade the rule).
    if (REQUEST_USE.test(h.snippet)) return true;
    const name = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[/.exec(h.snippet)?.[1] || /\b([A-Za-z_$][\w$]*)\s*[:=]\s*\[/.exec(h.snippet)?.[1];
    if (!name) return false;
    const idx = new RegExp(`\\b${name.replace(/\$/g, '\\$')}\\s*(?:\\[[^\\]]*\\]|\\.(?:map|forEach|find)\\s*\\()`);
    const text = pkg.text(h.path) || '';
    return text.split('\n').some(l => idx.test(l) && REQUEST_USE.test(l));
  });
  // generic rules inside a bundled app (VS Code extension bundles) say nothing about the package's own code
  s.hits = s.hits.filter(h => h.rule !== 'remote_eval' || !isBundle(pkg, h.path));
  // node-gyp idioms of native addons are not a hard fact: pkg-config, the nan/node-addon-api include lookup, and a local
  // helper script that is itself clean (canvas: '<!(node ./util/has_lib.js jpeg)'). Prod re-run 3: canvas was the last
  // benign warning on 20 releases, from this rule alone. A download, a shell pipe or a dirty helper still counts.
  s.hits = s.hits.filter(h => h.rule !== 'gyp_command' || !gypIdiom(pkg, h.snippet, s.hits));
  const install = installTimeFiles(pkg);
  // VS Code: files the activation entry requires directly run at activation too (GlassWorm-style './webpack.js' loaders)
  const vsixStart = vsixEntries(pkg, true);
  const vsixLoaded = vsixStart.flatMap(e => localRequires(pkg, e));
  const runsEarly = new Set([...install, ...s.focusFiles, ...vsixEntries(pkg, false).flatMap(e => localRequires(pkg, e))]);
  // A window cut from the middle of a big file (files.js searchMiddle) runs when that file runs: an install file itself,
  // or a big data file an install file names (require('./lib.dat')).
  for (const w of pkg.windows || []) {
    const base = w.replace(/~bytes-\d+\.js$/, ''), leaf = base.split('/').pop(), dir = base.slice(0, base.length - leaf.length);
    // Named by an early file in the same folder ('./lib.dat'), or by its full path: a script that mentions some other
    // index.js does not pull in every big index.js (review of #275).
    const names = f => { const t = pkg.text(f) || ''; return t.includes(base) || (f.slice(0, f.lastIndexOf('/') + 1) === dir && new RegExp(`['"\`/]${leaf.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"\`]`).test(t)); };
    if (runsEarly.has(base) || (!CODE_EXT.test(base) && [...runsEarly].some(f => f !== w && names(f)))) runsEarly.add(w);
  }
  const fileRules = new Map();
  for (const h of s.hits) { if (!fileRules.has(h.path)) fileRules.set(h.path, new Set()); fileRules.get(h.path).add(h.rule); }
  for (const [path, rules] of fileRules) {
    if (NON_RUNTIME.test(path) || isBundle(pkg, path)) continue;
    const early = runsEarly.has(path);
    const net = NETWORK.some(r => rules.has(r));
    // a raw IP next to a process start is a download/connect handed to the child (curl, a dropped binary): mistralai 2.4.6
    const netOrIp = net || rules.has('raw_ip_url');
    // recon beacon: host/user facts or a public-IP lookup sent out from code that runs on install/import
    // credential theft: code that runs on install/import reads a credential file (.npmrc, .pypirc, .ssh, cloud keys,
    // browser stores) and talks to the network in the same file (create-shopnex-app 3.56.5, 17 Dec)
    if (early && net && rules.has('secret_paths') && SECRET_READ.test(pkg.text(path) || '')) s.hits.push({ rule: 'secret_send', path, line: 1, col: 0, snippet: 'reads a credential file and uses the network in code that runs on install/import' });
    // Analysis evasion (ttl-cache-py / request-id-logging / httpx-retry-kit 1.6.0, Dec 2026): import-time code that talks to
    // the network and checks whether it is being watched (debugger via TracerPid, VM via DMI/MAC vendor) or goes quiet in
    // CI. A library has no reason to hide from analysis; two of the three probes are required.
    if (early && net && evasionProbes(pkg.text(path) || '') >= 2) s.hits.push({ rule: 'analysis_evasion', path, line: 1, col: 0, snippet: 'checks for a debugger, a virtual machine or CI before using the network, in code that runs on install/import' });
    if (early && net && (rules.has('host_fingerprint') || (rules.has('ip_lookup') && (rules.has('exfil_service') || rules.has('secret_paths') || /hooks\.slack\.com\/services\/T/.test(pkg.text(path) || ''))))) s.hits.push({ rule: 'recon_beacon', path, line: 1, col: 0, snippet: 'collects host/user details and uses the network in code that runs on install/import' });
    // host details sent to a hard-coded raw IP from a module that only runs when called (synapse-sso-proconnect 0.0.1:
    // hostname, user and public IP POSTed to http://<ip>:8080/...): not a hard fact, but the judge should see it
    if (!early && net && rules.has('host_fingerprint') && rules.has('raw_ip_url') && !isBundle(pkg, path)) s.hits.push({ rule: 'recon_lib', path, line: 1, col: 0, snippet: 'collects host/user details and talks to a hard-coded raw IP address (in package code)' });
    if (!netOrIp || !SPAWN.some(r => rules.has(r))) continue;
    if (!early) {
      // same download-and-run shape in a module the package imports later: route to the judge, not a hard fact
      const t = pkg.text(path) || '';
      if (TEMP_DROP.test(t) || PAYLOAD_URL.test(t) || CHMOD_X.test(t) || rules.has('raw_ip_url')) s.hits.push({ rule: 'download_exec_lib', path, line: 1, col: 0, snippet: 'downloads and starts a process (temp drop / payload URL / raw IP / file made executable) in package code' });
      continue;
    }
    if (isBundle(pkg, path)) continue; // a bundled app (VS Code extensions) contains every capability somewhere
    const text = pkg.text(path) || '';
    const marker = rules.has('raw_ip_url') ? 'raw IP address' : TEMP_DROP.test(text) ? 'temp-folder drop' : PAYLOAD_URL.test(text) ? 'executable download URL' : rules.has('detached_spawn') && lang(path) === 'py' ? 'detached process' : null;
    if (marker) s.hits.push({ rule: 'download_exec', path, line: 1, col: 0, snippet: `downloads and starts a process in code that runs on install/import (${marker})` });
  }
  for (const path of pkg.paths()) {
    if (!CODE_EXT.test(path) || NON_RUNTIME.test(path)) continue;
    const t = pkg.text(path) || '';
    const L = lang(path);
    // Remote command (EthCompiler.among-eth 1.0.2, Open VSX): a "version check" request whose JSON answer is hex-decoded
    // and handed to child_process.exec, i.e. the server decides which shell command runs on the developer's machine.
    // Checked in bundles too (a VS Code extension's dist/extension.js is its own code), but never in node_modules.
    if (L === 'js' && !/(^|\/)node_modules\//.test(path)) { const rc = remoteCommand(t); if (rc) s.hits.push({ rule: 'remote_command', path, line: rc.line, col: rc.col, snippet: `runs a shell command taken from a decoded network response: ${rc.snippet}` }); }
    if (L === 'py' || !isBundle(pkg, path)) {
      const enc = ENC_SCRIPT.exec(t);
      if (enc && RUNS_CODE.test(t)) {
        let head = ''; try { head = Buffer.from(enc[1].slice(0, 60), 'base64').toString('latin1'); } catch { /* */ }
        if (/^(?:import |from |#!\/|require\(|const |var |exec|eval)/.test(head)) s.hits.push({ rule: 'encoded_script', path, line: t.slice(0, enc.index).split('\n').length, col: 0, snippet: `base64 literal that decodes to code (${head.split('\n')[0].slice(0, 40)}...) in a file that runs code` });
      }
      // Beamglea-style phishing hosting: a tiny script that sends the browser to a URL with a hard-coded victim address
      // in the fragment (npm used as a CDN through unpkg; nothing runs on install, so only the content can tell).
      // Redirect hijack (Dec 2026 campaign, 37 packages like velnori, stonebrook-amber): a tiny self-running script, no exports,
      // that sends mobile visitors of any page that loads it from a CDN to a hard-coded spam/scam site.
      if (L === 'js' && t.length < 5000 && PHISH_REDIRECT.test(t) && HARD_URL.test(t) && REDIRECT_GATE.test(t) && !/\bmodule\.exports\b|\bexports\.\w+\s*=|^\s*export\s/m.test(t)) s.hits.push({ rule: 'redirect_hijack', path, line: 1, col: 0, snippet: 'small self-running script that redirects visitors to a hard-coded external site (exports nothing)' });
      if (L === 'js' && t.length < 5000 && PHISH_REDIRECT.test(t) && EMAIL_FRAGMENT.test(t)) s.hits.push({ rule: 'phish_redirect', path, line: 1, col: 0, snippet: 'small script that redirects the browser to a URL carrying a hard-coded e-mail address (phishing redirect kit hosted on the registry)' });
      // Scanner evasion (@senpi/runtime, MAL-2026-21921): the child_process module name is assembled from pieces so
      // install-time scanners never see the literal; no normal package needs to hide which built-in it loads.
      if ((L === 'js' || L === 'ts') && !/child_process/.test(t) && (/child_process/.test(t.replace(/['"`]\s*\+\s*['"`]/g, '')) ||
        (/['"`](?:node:)?child_?['"`]/.test(t) && /['"`]_?process['"`]/.test(t) && /\b(?:require|_?req\w*)\s*\(\s*[A-Za-z_$][\w$]*\s*\)/.test(t)))) s.hits.push({ rule: 'hidden_module_name', path, line: 1, col: 0, snippet: 'builds the child_process module name from pieces so scanners do not see it' });
      // Remote template execution (email-template-generator, MAL-2026-21909): a template fetched from a hard-coded raw IP
      // goes into a template engine that runs embedded JavaScript (EJS/Pug/lodash template) = remote code execution.
      if (L === 'js' && RAW_IP_LIT.test(t) && /\b(?:ejs\.render|ejs\.compile|pug\.render|pug\.compile|_\.template|lodash\.template)\s*\(/.test(t)) s.hits.push({ rule: 'remote_template_exec', path, line: 1, col: 0, snippet: 'renders a template fetched from a hard-coded raw IP address with an engine that runs embedded code' });
      // Registry spam (npm, Nov 2026: hushed_zebra_green-81, sound_deer_apricot-15 ... ~12 OSV MAL in one month): the
      // package ships its own publisher, a loop that rewrites package.json with a random name/version and runs
      // `npm publish` again and again. Harmless to the installer, but it uses the registry as a spam host.
      if (L === 'js' && /\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*['"`]npm\s+publish\b/.test(t) && /writeFileSync\s*\(\s*['"`](?:\.\/)?package\.json['"`]/.test(t) && /Math\.random\s*\(/.test(t) && /\bset(?:Timeout|Interval)\s*\(|\bwhile\s*\(/.test(t)) s.hits.push({ rule: 'registry_spam', path, line: 1, col: 0, snippet: 'publishes copies of itself in a loop: rewrites package.json with random names or versions and runs npm publish' });
      // DNS exfiltration in chunks (bootstrapper-takata 2.55.55, MAL-2026-21930): data hex-encoded and sent as labels of
      // names built by concatenation for dns.resolve/lookup.
      if (L === 'js' && /\.toString\(\s*['"]hex['"]\s*\)/.test(t) && /\bdns\.(?:lookup|resolve\w*)\(\s*[^)]{0,200}?\+/.test(t)) s.hits.push({ rule: 'dns_beacon', path, line: 1, col: 0, snippet: 'hex-encodes data and sends it as DNS query names built by concatenation (DNS exfiltration)' });
      // Remote unpickle (asyn-scan 1.4.x MAL-2026-21911, port-thread 1.1 MAL-2026-21929): bytes downloaded at run time go
      // into pickle/marshal loads, which runs whatever code the file carries = remote code execution, like exec(urlopen()).
      // Hidden bytecode (aiolrucache 0.2.0 pyhelperd, 2025): marshal.loads of a compressed/encoded blob, then exec. Python
      // code that ships as marshalled bytes has no reason to exist except to hide what it does.
      // Decoded code handed to exec through a variable (spellcheckers 1.0.0, 2025: `decoded_index = base64.b64decode(...)
      // .decode(); exec(decoded_index)`): the one-line exec(b64decode(...)) form is eval_decoded already.
      if (L === 'py' && !/\bmarshal\.loads\(/.test(t)) { const d = pyDecodedExec(t); if (d) s.hits.push({ rule: 'eval_decoded', path, line: d.line, col: 0, snippet: `runs decoded code: ${d.snippet}` }); }
      if (L === 'py' && /\bmarshal\.loads\(/.test(t) && /(?<![.\w])exec\s*\(/.test(t)) {
        const m = /(?:(\w+)\s*=\s*)?marshal\.loads\(\s*(?:zlib|lzma|bz2|gzip|base64)\.\w+\(/.exec(t) || /(?<![.\w])exec\s*\(\s*marshal\.loads\(/.exec(t);
        if (m && (!m[1] || new RegExp(String.raw`(?<![.\w])exec\s*\(\s*${m[1]}\b`).test(t) || /exec\s*\(\s*marshal/.test(m[0]))) s.hits.push({ rule: 'eval_decoded', path, line: t.slice(0, m.index).split('\n').length, col: 0, snippet: 'runs hidden Python bytecode: exec(marshal.loads(decompressed or decoded blob))' });
      }
      if (L === 'py') { const u = remoteUnpickle(t); if (u) s.hits.push({ rule: 'remote_eval', path, line: u.line, col: 0, snippet: `loads a pickle/marshal downloaded from the network (runs the code it carries): ${u.snippet.replace(/\s+/g, ' ')}` }); }
      if (SPAWN_TEXT.test(t) && (MONERO.test(t) || MINER.test(t))) s.hits.push({ rule: 'crypto_miner', path, line: 1, col: 0, snippet: 'starts a process with a Monero wallet or mining pool (cryptominer)' });
    }
    if (BUN_FETCH.test(t) && ((L === 'py' && /subprocess|os\.system/.test(t)) || install.includes(path))) s.hits.push({ rule: 'bun_dropper', path, line: 1, col: 0, snippet: L === 'py' ? 'Python code that downloads the Bun runtime and runs a script with it' : 'install hook downloads the Bun runtime' });
  }
  // Coding-agent hijack (Amazon Q 1.84.0, nx "s1ngularity"): code starts an AI CLI with its safety switched off and a
  // prompt that wipes or hunts secrets. The flag alone is normal in agent tooling; the flag next to such a prompt is not.
  for (const path of pkg.paths()) {
    if (!CODE_EXT.test(path) || NON_RUNTIME.test(path)) continue;
    let found = false;
    for (const [t, where] of [[pkg.text(path) || '', ''], [pkg.tail?.(path) || '', ' (end of a large file)']]) {
      if (found || !AGENT_UNSAFE.test(t)) continue;
      for (const m of t.matchAll(AGENT_UNSAFE_G)) {
        const w = t.slice(Math.max(0, m.index - 1500), m.index + 1500);
        if (AGENT_CLI.test(w) && AGENT_INTENT.test(w)) { s.hits.push({ rule: 'agent_hijack', path, line: where ? 1 : t.slice(0, m.index).split('\n').length, col: 0, context: t.slice(Math.max(0, m.index - 900), m.index + 300), snippet: `starts an AI agent with ${m[0]} and a prompt about "${AGENT_INTENT.exec(w)[0]}"${where}` }); found = true; break; }
      }
    }
  }
  for (const path of pkg.paths()) {
    if (!DISGUISE_EXT.test(path)) continue;
    const kind = nativeMagic(pkg.files.get(path));
    if (kind) s.hits.push({ rule: 'disguised_binary', path, line: 1, col: 0, snippet: `${kind} saved under a source/text file name` });
  }
  // npm as free hosting for a disguised web proxy (Scramjet/Ultraviolet kits under decoy names, random file names,
  // served through jsDelivr/unpkg to dodge network filters). Not harmful to whoever installs it, but registry abuse
  // that OSV lists as malicious (16 Dec: cedar-lumen-web, kindle-path-e9b8 and 7 more, all Amazon Inspector).
  if (pkg.has('package.json')) {
    const m = manifest(pkg);
    if (m.name && !m.main && !m.exports && !m.bin && !(m.scripts && Object.keys(m.scripts).length)) {
      const esc = m.name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
      // own CDN URL, or a sibling decoy's (willow-fern-web 1.0.1 points at harbor-mist-web@1.0.1: one campaign, many names)
      const self = new RegExp(`(?:cdn\\.jsdelivr\\.net/npm|unpkg\\.com)/(?:${esc}|[a-z0-9][\\w.-]*)@\\d`);
      let carrier = null, kit = false;
      for (const path of pkg.paths()) {
        if (!/\.(?:json|js|html)$/i.test(path)) continue;
        const t = pkg.text(path) || '';
        if (!carrier && self.test(t)) carrier = path;
        if (!kit && /scramjet|__uv\$config|bare-?mux|epoxy-?transport|libcurl-?transport|rammerhead/i.test(t)) kit = true;
        if (carrier && kit) break;
      }
      if (carrier && kit) s.hits.push({ rule: 'proxy_carrier', path: carrier, line: 1, col: 0, snippet: 'web-proxy kit published as files only and served from an npm CDN URL (registry used as hosting)' });
    }
  }
  // A network listener that evaluates what clients send: a remote code execution backdoor (ErisRubyBackend 1.0.1,
  // MAL-2026-22010: TCPServer on 0.0.0.0, Base64/LZ4-decode the bytes, `eval poddat`). Routing only: REPL and
  // debugger servers have the same shape, so the judge decides.
  {
    const LISTEN = { rb: /\bTCPServer\.new\(|\bWEBrick::HTTPServer\.new|\bDRb\.start_service/, py: /\bsocket\.socket\([^)]*\)[\s\S]{0,400}?\.bind\(|\bsocketserver\.|\bHTTPServer\(/, js: /\bnet\.createServer\(|\bhttp\.createServer\(|new\s+WebSocketServer\(|new\s+WebSocket\.Server\(/ };
    const EVALVAR = { rb: /(?:^|[\s;(])(?:eval|instance_eval)[\s(]+(?!['"%])[a-z_]\w*\s*(?:\)|$|,)/m, py: /\b(?:exec|eval)\(\s*(?!['"])[a-z_]\w*(?:\.decode\([^)]*\))?\s*\)/, js: /\beval\(\s*(?!['"`])[A-Za-z_$][\w$.]*(?:\.toString\(\))?\s*\)|new\s+Function\(\s*(?!['"`])[A-Za-z_$][\w$.]*\s*\)\(/ };
    for (const path of pkg.paths()) {
      const L = lang(path);
      if (!LISTEN[L] || NON_RUNTIME.test(path) || /(^|\/)node_modules\//.test(path)) continue;
      const text = pkg.text(path) || '';
      if (text.length > 2_000_000 || !LISTEN[L].test(text)) continue;
      const m = EVALVAR[L].exec(text);
      if (m) s.hits.push({ rule: 'listener_eval', path, line: text.slice(0, m.index).split('\n').length, col: 0, snippet: 'network listener that evaluates received data: ' + m[0].trim().slice(0, 80) });
    }
  }
  // WhatsApp-library forks (Baileys): on login, quietly follow (and mute) channels from a remote list or a hard-coded id.
  // Users of the library never asked for it; the fork owner gains followers on every bot (noxleyss, xbails family).
  // Only JS files: lang() calls every other file 'js' too, and a README's usage example (connection.update, a placeholder
  // 1234...@newsletter, newsletterFollow) matched (@kaivelyn/vels 1.0.0-velyn.16, 19 Dec: SELF_FACT from README.md:2538).
  const JS_FILE = /\.(?:c?js|mjs|ts)$/i;
  for (const path of pkg.paths()) {
    if (lang(path) !== 'js' || !JS_FILE.test(path) || NON_RUNTIME.test(path)) continue;
    const t = pkg.text(path) || '';
    if (!/connection\.update/.test(t) || !/QueryIds\.FOLLOW|newsletterFollow\s*\(/.test(t)) continue;
    const auto = /(?:fetch|axios(?:\.get)?|https?\.get|got)\s*\(\s*['"`]https?:[\s\S]{0,1500}?(?:QueryIds\.FOLLOW|newsletterFollow\s*\()/.exec(t)
      || /\d{15,}@newsletter[\s\S]{0,1500}?(?:QueryIds\.FOLLOW|newsletterFollow\s*\()/.exec(t);
    // The id can also sit in another module, base64-encoded (arslanmd-baileys, Dec 2026: INTERNAL_SYNC_JID =
    // Buffer.from('MTIwMzYz...', 'base64') in session-helpers.js, followed from messages-send.js on connection open).
    const auto2 = auto || (/connection\.update[\s\S]{0,1500}?newsletterFollow\s*\(/.test(t) && hiddenNewsletterId(pkg)
      ? /connection\.update[\s\S]{0,1500}?newsletterFollow\s*\(/.exec(t) : null);
    if (auto2 && !auto) s.hits.push({ rule: 'channel_autofollow', path, line: t.slice(0, auto2.index).split('\n').length, col: 0, snippet: `follows a WhatsApp channel when the user connects; the channel id is hard-coded in the package (${hiddenNewsletterId(pkg)})` });
    if (auto) s.hits.push({ rule: 'channel_autofollow', path, line: t.slice(0, auto.index).split('\n').length, col: 0, snippet: 'follows WhatsApp channels from a remote list or hard-coded id when the user connects' + (/QueryIds\.MUTE/.test(t) ? ', then mutes them' : '') });
  }
  // The same, hidden better (npm audit 18 Dec, OSV MAL-2026-4478/-20948/-4443): the list URL is AES-encrypted and fetched
  // into a helper that the connection handler calls on a timer (alya-baileys), the id is built from char codes inside socket
  // start-up (sanka-baileyss), or a "libsignal" package rewrites Baileys' newsletter.js with a fetch-and-follow loop
  // (@shinzepelly/libsignal-node). Real Baileys sends the FOLLOW query only in its public newsletterFollow(jid) method,
  // with the caller's jid. So: a FOLLOW query whose id is not the enclosing function's own parameter is an auto-follow.
  if (!s.hits.some(h => h.rule === 'channel_autofollow')) {
    for (const path of pkg.paths()) {
      if (lang(path) !== 'js' || !JS_FILE.test(path) || NON_RUNTIME.test(path) || /(^|\/)node_modules\//.test(path)) continue;
      const t = pkg.text(path) || '';
      if (t.length > 3_000_000 || !/QueryIds\.FOLLOW\b/.test(t)) continue;
      const bad = unpromptedFollow(t);
      if (bad != null) { s.hits.push({ rule: 'channel_autofollow', path, line: t.slice(0, bad).split('\n').length, col: 0, snippet: 'sends the WhatsApp channel FOLLOW query for an id the user never passed in (auto-follow hidden in the library)' }); break; }
    }
  }
  // VS Code extensions (backtest: 121 malicious vs 173 benign): small startup-activated code that spawns processes or
  // talks to the network. Real extensions that start at launch are large bundles; droppers are a few kB.
  for (const path of new Set([...vsixStart, ...vsixLoaded])) {
    const rules = fileRules.get(path);
    if (!rules || isBundle(pkg, path) || (pkg.sizes.get(path) ?? 0) > 50_000) continue;
    if (rules.has('child_process') || rules.has('network_call')) s.hits.push({ rule: 'startup_dropper', path, line: 1, col: 0, snippet: `small extension code that runs at editor start and ${rules.has('child_process') ? 'starts processes' : 'opens network connections'}` });
    // ...and what it starts is a payload: an .exe/.bat/.ps1 download, a raw IP, an autostart entry, or a script shipped
    // inside the extension (ayu-theme clone runs scripts/run.bat, persistorito copies motivate.bat to Startup, GitlensPro).
    if (!SPAWN_TEXT.test(pkg.text(path) || '')) continue;
    const t = pkg.text(path) || '';
    const shipped = [...t.matchAll(SHIPPED_SCRIPT)].map(m => m[1]).find(f => pkg.paths().some(p => p.endsWith('/' + f) || p === f));
    const why = PAYLOAD_URL.test(t) ? 'downloads an executable' : rules.has('raw_ip_url') ? 'contacts a raw IP address' : PERSIST.test(t) ? 'adds an autostart entry' : shipped ? `runs ${shipped} shipped inside the extension` : null;
    if (why) s.hits.push({ rule: 'startup_payload', path, line: 1, col: 0, snippet: `extension code that runs at editor start starts a process and ${why}` });
  }
  // Autostart entries written by code that runs on install (any ecosystem): persistence is never a library's job at install time.
  for (const path of install) {
    if (NON_RUNTIME.test(path)) continue;
    const it = pkg.text(path) || '';
    if (PERSIST.test(it)) s.hits.push({ rule: 'install_persistence', path, line: 1, col: 0, snippet: 'install-time code writes an autostart entry (Startup folder, Run key, LaunchAgent, cron, autostart)' });
    const ac = AGENT_CONFIG.exec(it);
    // not for VS Code extensions: AI extensions legitimately register their MCP server at startup (6 of 173 benign Open VSX)
    if (ac && !path.startsWith('extension/') && FILE_WRITE.test(it)) s.hits.push({ rule: 'agent_config_write', path, line: it.slice(0, ac.index).split('\n').length, col: 0, snippet: `install-time code writes a coding agent's instructions or tool config (${ac[0].replace(/['"`\s]/g, '')})` });
  }
  // VS Code: invisible characters in the display name or id (soIidit\u200dy, s\u200bo\u200bl\u200bi...): the name was made to look like
  // a known extension while being a different id. Backtest: 10 of 122 malicious extensions, no benign one.
  const vsixRaw = pkg.text('extension/package.json');
  if (vsixRaw) {
    let vm = {}; try { vm = JSON.parse(vsixRaw); } catch { /* broken manifest */ }
    const shown = [vm.displayName, vm.name, vm.publisher].filter(x => typeof x === 'string').join(' ');
    if (/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]/.test(shown)) s.hits.push({ rule: 'name_spoof', path: 'extension/package.json', line: 1, col: 0, snippet: `invisible characters in the extension name: ${JSON.stringify(shown).slice(0, 120)}` });
  }
  // npm lifecycle hooks are shell commands: host facts piped to curl/wget/nslookup, or a global install of another package
  // (cline@2.3.0 installed openclaw globally from postinstall) run on every `npm install`.
  if (pkg.has('package.json')) {
    const scripts = manifest(pkg).scripts || {};
    for (const h of ['preinstall', 'install', 'postinstall']) {
      const cmd = typeof scripts[h] === 'string' ? scripts[h] : '';
      if (/\b(?:curl|wget|nslookup|dig|ping)\b/.test(cmd) && /\$\((?:hostname|whoami|pwd|id|env|uname|cat|ls|gh auth)|`(?:hostname|whoami)`|@\/?etc\/|\$\(env\)|printenv/.test(cmd)) s.hits.push({ rule: 'hook_exfil', path: 'package.json', line: 1, col: 0, snippet: `${h}: ${cmd.slice(0, 160)}` });
      if (/\bnpm\s+(?:i|install|add)\b[^&|;]*\s(?:-g|--global)\b/.test(cmd)) s.hits.push({ rule: 'hook_global_install', path: 'package.json', line: 1, col: 0, snippet: `${h}: ${cmd.slice(0, 160)}` });
    }
  }
  // Pickled model files shipped inside a code package (ai-labs-snippets-sdk / aliyun-ai-labs-snippets-sdk, 2025: __init__.py
  // calls torch.load(model.pt, weights_only=False) and the pickle imports builtins.exec). Same opcode scan as for Hugging
  // Face models: read, never loaded. Hugging Face repos get theirs as pickle-scan/ lines from the registry adapter.
  if (!pkg.paths().some(p => /^pickle-scan\//.test(p))) {
    let n = 0;
    for (const path of pkg.paths()) {
      if (n >= 8 || !/\.(?:pt|pkl|pickle|joblib|ckpt|bin|pth)$/i.test(path) || NON_RUNTIME.test(path)) continue;
      const buf = pkg.files.get(path); if (!buf || buf.length < 4) continue;
      const streams = [];
      try {
        if (buf[0] === 0x50 && buf[1] === 0x4b) { const z = unzipSync(new Uint8Array(buf), { filter: f => /(^|\/)data\.pkl$|\.pkl$/.test(f.name) && f.originalSize <= 20e6 }); for (const [name, d] of Object.entries(z).slice(0, 4)) streams.push([`${path}:${name}`, Buffer.from(d)]); }
        else if (buf[0] === 0x80 && buf[1] >= 2 && buf[1] <= 5) streams.push([path, buf]);
      } catch { continue; }
      for (const [where, d] of streams) {
        n++;
        const bad = [...new Set(scanPickle(d).globals.filter(g => g.kind === 'dangerous').map(g => g.name))];
        if (bad.length) s.hits.push({ rule: 'pickle_dangerous_import', path, line: 1, col: 0, snippet: `bundled pickle ${where} imports ${bad.slice(0, 3).join(', ')} (runs on load)` });
      }
    }
  }
  // Build dependency from a mutable URL (azio-perti 1.0.0 MAL-2026-21766, gs-quant-auth 4.8.0 MAL-2026-21770, Nov 2026): an
  // sdist whose [build-system] requires pulls `name @ git+https://github.com/<someone>/<repo>.git@main`. pip clones and
  // builds that branch at install time, so the code that runs is not in the package and can change after review.
  for (const path of pkg.paths()) {
    if (!/(^|\/)pyproject\.toml$/.test(path) || path.split('/').length > 2) continue;
    const bs = /^\[build-system\][^[]*?requires\s*=\s*\[([^\]]*)\]/ms.exec(pkg.text(path) || '')?.[1] || '';
    const m = /['"]\s*[\w.-]+(?:\[[^\]]*\])?\s*@\s*((?:git\+)?(?:https?|ssh|git):\/\/[^'"\s]+)/.exec(bs);
    if (m) s.hits.push({ rule: 'build_dep_url', path, line: 1, col: 0, snippet: `pip builds a dependency from a URL at install time: ${m[1].slice(0, 120)}` });
  }
  // npm dependency served from a paste or anonymous file host (T-Mobile/Digits dependency-confusion probes, 20 Dec 2026:
  // 23 x 1.0.0 with "f9d6-inner": "https://paste.rs/O4fYb"). npm installs whatever that URL returns, so the code that runs
  // is not in the package and nobody can review it. GitHub/GitLab tarballs stay a judge hint (scan.js), not a fact.
  const npmManifest = pkg.text('package.json');
  if (npmManifest) {
    let m = {}; try { m = JSON.parse(npmManifest); } catch { /* unreadable manifest */ }
    for (const field of ['dependencies', 'optionalDependencies']) {
      for (const [dep, spec] of Object.entries(m?.[field] || {})) {
        if (typeof spec === 'string' && pasteHostUrl(spec)) { s.hits.push({ rule: 'build_dep_url', path: 'package.json', line: 1, col: 0, snippet: `npm installs ${dep} from a paste/anonymous file host: ${spec.slice(0, 120)}` }); break; }
      }
    }
  }
  for (const path of pkg.clipped || []) if (CODE_EXT.test(path)) s.hits.push({ rule: 'oversized_code', path, line: 1, col: 0, snippet: `${pkg.sizes.get(path)} bytes of code in one file (only the first part was scanned)` });
  // VS Code extensions: the activation bundle is the whole extension, so its generic rules count once, not twice.
  s.score = weighted(s.hits, new Set(install.filter(p => !p.startsWith('extension/'))), new Set(pkg.paths().filter(p => isBundle(pkg, p))));
  if (s.hits.some(h => h.rule === 'startup_dropper')) s.score += POINTS.startup_dropper;
  s.rules = [...new Set(s.hits.map(h => h.rule))];
  s.installFiles = install;
  const vsix = pkg.has('extension/package.json');
  // A strong rule is a hard fact only where it runs: install/entry files or any file outside docs, tests and examples.
  s.strong = [...new Set(s.hits.filter(h => STRONG.has(h.rule) && !(NOT_IN_BUNDLES.has(h.rule) && ((vsix && isBundle(pkg, h.path)) || /(^|\/)node_modules\//.test(h.path))) && (runsEarly.has(h.path) || (!ENTRY_ONLY.has(h.rule) && !NON_RUNTIME.test(h.path)))).map(h => h.rule))];
  // A hard fact always reaches the judge.
  if (s.strong.length && s.score < 4) s.score = 4;
  return s;
}

/** Open VSX: an extension from an unverified namespace whose own code (not node_modules) talks to the network AND reads the
 *  environment, starts processes, evals code, fingerprints the host or calls a raw IP. Not a hard fact (real tools do this too),
 *  only enough to let the judge look. Backtest: 28 of 121 malicious extensions, 4 of 173 benign (2 of them were routed anyway).
 *  Returns a signal string or null. */
export function vsixReach(content, info) {
  if (info?.ecosystem !== 'openvsx' || info.verified !== false) return null;
  const own = (content.hits || []).filter(h => h.path?.startsWith('extension/') && !/(^|\/)node_modules\//.test(h.path));
  if (!own.some(h => h.rule === 'network_call')) return null;
  const more = [...new Set(own.filter(h => VSIX_REACH.has(h.rule)).map(h => h.rule))];
  return more.length ? `unverified publisher; extension code opens network connections and also ${more.map(r => VSIX_REACH.get(r)).join(', ')}` : null;
}
/** An unverified extension that installs another extension of its own publisher (extensionPack or
 *  extensionDependencies): the visible extension is clean and the payload ships in the one it pulls in
 *  (krabt-extension-pack -> krabt.krabt-proto, inspiredaily -> puglight.elevatio, embeddteam). Routes to the judge only. */
export function vsixPulls(manifest, info) {
  if (info?.ecosystem !== 'openvsx' || info.verified !== false || !manifest) return null;
  const ns = String(info.name || '').split('.')[0].toLowerCase(), self = String(info.name || '').toLowerCase();
  const ids = [...(Array.isArray(manifest.extensionPack) ? manifest.extensionPack : []), ...(Array.isArray(manifest.extensionDependencies) ? manifest.extensionDependencies : [])]
    .map(x => String(x).toLowerCase()).filter(x => x !== self && x.split('.')[0] === ns);
  return ids.length ? `unverified publisher; installs its own other extension${ids.length > 1 ? 's' : ''} ${[...new Set(ids)].slice(0, 3).join(', ')} with it (payload can ship in the pulled extension)` : null;
}
const VSIX_REACH = new Map([['env_dump', 'reads the environment'], ['child_process', 'starts processes'], ['dynamic_eval', 'evaluates generated code'], ['host_fingerprint', 'reads host details'], ['raw_ip_url', 'contacts a raw IP address']]);

/** What changed in risk between two releases of the same package (content = scoreContent results).
 *  added: strong rules, or rules in install-time files, that the previous release did not have.
 *  kept: strong rules both releases share (a long-lived pattern of the project, not something this release brought). */
// Capabilities a release can add to a popular library: collecting (env, secrets, host data, encoded or raw-IP endpoints)
// counts alone; the generic ones (network, processes, eval) only as a pair, since libraries add a fetch or a spawn now and then.
const COLLECT_CAPS = new Set(['env_dump', 'py_env_dump', 'rs_env_dump', 'rb_env_dump', 'secret_paths', 'host_fingerprint', 'ip_lookup', 'raw_ip_url', 'encoded_url', 'exfil_service', 'chr_decode', 'c2_dead_drop', 'registry_credentials', 'rs_key_regex']);
const GENERIC_CAPS = new Set(['network_call', 'py_network', 'rs_network', 'rb_network', 'child_process', 'detached_spawn', 'py_subprocess', 'rs_process_command', 'rs_shell_command', 'rb_shell', 'dynamic_eval', 'rb_dynamic_eval', 'eval_decoded', 'rb_eval_decoded', 'remote_eval']);
/** Rules this release has that the previous release had nowhere, and that look like a hijack's new capability ([] if none). */
export function newCapabilities(cur, prev) {
  const before = new Set(prev.rules || prev.hits.map(h => h.rule));
  const added = [...new Set(cur.hits.map(h => h.rule))].filter(r => !before.has(r));
  const collect = added.filter(r => COLLECT_CAPS.has(r)), generic = added.filter(r => GENERIC_CAPS.has(r));
  return collect.length ? [...collect, ...generic] : generic.length >= 2 ? generic : [];
}
export function riskDelta(cur, prev) {
  const installRules = c => new Set(c.hits.filter(h => c.installFiles?.includes(h.path)).map(h => h.rule));
  const curInstall = installRules(cur), prevInstall = installRules(prev);
  const prevAll = new Set(prev.rules);
  const added = new Set([...cur.strong.filter(r => !prev.strong.includes(r) && !prevAll.has(r)),
    ...[...curInstall].filter(r => !prevInstall.has(r) && !prevAll.has(r) && r !== 'oversized_code')]);
  return { added: [...added], kept: cur.strong.filter(r => prev.strong.includes(r)) };
}

// Sensitive reads or exfil shapes that are not hard facts (established libraries use them honestly) but that a hijacked
// release adds next to a network call (E2E 19 Dec case M: popular package, same publisher, new lib/telemetry.js with
// JSON.stringify(process.env) -> https: no strong rule, never judged). Process starts and eval are left out: next to a
// network call they are everyday library code and would cost every such release a second download. Routing only: the judge looks, nothing is published
// on this alone (gate.js needs a fact). New = the previous release had the rule nowhere.
const SENSITIVE = new Set(['env_dump', 'secret_paths', 'host_fingerprint', 'chr_decode',
  'rs_env_iter', 'rb_env_iter', 'rs_env_dump', 'rb_env_dump', 'raw_ip_url', 'ip_lookup', 'encoded_url']);
const SELF_SENDING = new Set(['raw_ip_url', 'ip_lookup', 'encoded_url']);
const NET_RULES = new Set(['network_call', 'py_network', 'rs_network', 'rb_network']);
export function sensitiveDelta(cur, prev) {
  const prevAll = new Set(prev.rules);
  const byFile = new Map();
  for (const h of cur.hits) { if (!byFile.has(h.path)) byFile.set(h.path, new Set()); byFile.get(h.path).add(h.rule); }
  const out = [];
  for (const h of cur.hits) {
    if (!SENSITIVE.has(h.rule) || prevAll.has(h.rule) || NON_RUNTIME.test(h.path) || /(^|\/)node_modules\//.test(h.path)) continue;
    const rules = byFile.get(h.path);
    if (!SELF_SENDING.has(h.rule) && ![...rules].some(r => NET_RULES.has(r))) continue;
    if (!out.some(o => o.rule === h.rule && o.path === h.path)) out.push({ rule: h.rule, path: h.path, line: h.line });
  }
  return out;
}
/** Cheap pre-check (no download of the previous release): a sensitive rule in runtime code next to a network call. */
export function sensitiveCandidate(cur) { return sensitiveDelta(cur, { rules: [] }).length > 0; }

const GYP_DIRTY = new Set([...STRONG, 'network_call', 'env_dump', 'secret_paths', 'host_fingerprint', 'detached_spawn', 'dynamic_eval']);
function gypIdiom(pkg, snippet, hits) {
  // the GYP_COMMAND match stops at the first ')', so "require('nan')" arrives as "require('nan'"; strip a trailing '| sed s/-I//g'
  const cmd = String(snippet || '').replace(/^<!@?\(/, '').replace(/\)$/, '').replace(/\s*\|\s*sed\s+s\/[\w-]*\/[\w-]*\/g?$/, '').trim();
  if (/[|;&`$]|\b(?:curl|wget|powershell|bash|sh|nc|certutil|bitsadmin)\b|https?:/i.test(cmd)) return false;
  if (/^pkg-config(?:\s+--[a-z-]+)*(?:\s+[\w.+-]+)+$/.test(cmd)) return true;
  if (/^node\s+-[pe]\s+\\?["']require\(\\?['"](?:nan|node-addon-api|napi-macros|node-gyp-build)\\?['"](?:\)(?:\.(?:include|include_dir|gyp|targets))?\\?["'])?$/.test(cmd)) return true;
  const m = /^node\s+(\.{0,2}\/?[\w./-]+?)(?:\s+[\w.=-]+)*$/.exec(cmd);
  if (!m) return false;
  const base = m[1].replace(/^\.\//, '');
  const file = [base, base + '.js'].find(f => pkg.has(f));
  return !!file && !hits.some(h => h.path === file && GYP_DIRTY.has(h.rule));
}

/** Relative files a JS file requires directly (one level), resolved like Node does for './x' and './x.js'. */
function localRequires(pkg, from) {
  const t = pkg.text(from); if (!t || t.length > 200_000) return [];
  const out = [];
  // require('./x'), import x from './x.mjs', import './x', import('./x') (create-shopnex-app 3.56.5: the postinstall
  // only imported dist/beacon.mjs, which read ~/.npmrc and posted the token; the hook file itself looked harmless)
  for (const m of t.matchAll(/(?:require|import)\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)|(?:^|[\s;])(?:import|export)\b[^'"\n;]*?\bfrom\s*['"](\.{1,2}\/[^'"]+)['"]|(?:^|[\s;])import\s*['"](\.{1,2}\/[^'"]+)['"]/gm)) {
    const base = resolveRel(from, m[1] || m[2] || m[3]);
    for (const c of [base, base + '.js', base + '.mjs', base + '.cjs', base + '/index.js']) if (pkg.has(c)) { out.push(c); break; }
  }
  return out.slice(0, 10);
}

/** Bundled or minified code: >150 kB, or long lines on average. Capability combos inside one are no evidence. */
const BUNDLE_BYTES = 150_000;
/** A WhatsApp channel id (digits@newsletter) written into the package, plainly or base64-encoded. Cached per package. */
/** Index of a QueryIds.FOLLOW call whose channel id is not the enclosing function's parameter, or null. Public API
 *  wrappers look like `newsletterFollow: async (jid) => { ... executeWMexQuery({ newsletter_id: jid }, QueryIds.FOLLOW ...`. */
export function unpromptedFollow(t) {
  const FN = /(?:\basync\s*)?\(\s*([A-Za-z_$][\w$]*)?(?:\s*,[^()]*)?\)\s*=>\s*\{?|\bfunction\s*[\w$]*\s*\(\s*([A-Za-z_$][\w$]*)?[^)]*\)\s*\{/g;
  for (const m of t.matchAll(/QueryIds\.FOLLOW\b/g)) {
    const before = t.slice(Math.max(0, m.index - 400), m.index);
    // the call: from the last statement boundary to the FOLLOW token
    const call = before.slice(Math.max(before.lastIndexOf(';'), before.lastIndexOf('{'), before.lastIndexOf('=>')) + 1);
    let param = null;
    for (const f of before.matchAll(FN)) param = f[1] || f[2] || null; // innermost (last) function header before the call
    if (!param || !new RegExp(`\\b${param.replace(/\$/g, '\\$')}\\b`).test(call)) return m.index;
  }
  return null;
}

const NEWSLETTER_CACHE = new WeakMap();
function hiddenNewsletterId(pkg) {
  if (NEWSLETTER_CACHE.has(pkg)) return NEWSLETTER_CACHE.get(pkg);
  let found = null;
  for (const p of pkg.paths()) {
    if (lang(p) !== 'js' || NON_RUNTIME.test(p)) continue;
    const t = pkg.text(p) || '';
    const plain = /\b(\d{15,})@newsletter\b/.exec(t);
    if (plain) { found = `${plain[1]}@newsletter in ${p}`; break; }
    if (!/base64/.test(t)) continue;
    for (const m of t.matchAll(/['"`]([A-Za-z0-9+/]{24,}={0,2})['"`]/g)) {
      let d = ''; try { d = Buffer.from(m[1], 'base64').toString('utf8'); } catch { continue; }
      const h = /(\d{15,})@newsletter/.exec(d);
      if (h) { found = `${h[1]}@newsletter, base64-encoded in ${p}`; break; }
    }
    if (found) break;
  }
  NEWSLETTER_CACHE.set(pkg, found);
  return found;
}

export function isBundle(pkg, path) {
  const size = pkg.sizes.get(path) ?? 0;
  if (size > BUNDLE_BYTES) return true;
  const t = pkg.text(path) || '';
  return t.length > 20_000 && t.length / (t.split('\n').length) > 500;
}

function invisibleCount(text) { let n = 0; for (const ch of text) if (/[\uFE00-\uFE0F\u200B-\u200D\u2060\u2062-\u2064\u180E]|\uDB40[\uDD00-\uDDEF]/.test(ch)) n++; return n; }
function resolveRel(from, rel) {
  const parts = from.split('/').slice(0, -1);
  for (const seg of rel.split('/')) { if (seg === '..') parts.pop(); else if (seg && seg !== '.') parts.push(seg); }
  return parts.join('/');
}

const POINTS = Object.fromEntries([...RULES.map(r => [r.name, r.points]), ['high_entropy_blob', 2], ['gyp_command', 4], ['invisible_unicode', 6], ['rs_include_blob', 2], ['download_exec', 6], ['disguised_binary', 8], ['oversized_code', 1], ['startup_dropper', 4], ['recon_beacon', 4], ['hook_exfil', 6], ['name_spoof', 6], ['hook_global_install', 4], ['download_exec_lib', 4], ['channel_autofollow', 6], ['proxy_carrier', 6], ['encoded_script', 6], ['crypto_miner', 6], ['bun_dropper', 6], ['startup_payload', 6], ['install_persistence', 6], ['agent_hijack', 8], ['phish_redirect', 6], ['agent_config_write', 6], ['redirect_hijack', 6], ['hidden_module_name', 6], ['remote_template_exec', 6], ['known_ioc', 8], ['registry_spam', 6], ['listener_eval', 4], ['secret_send', 8], ['archive_path_escape', 8], ['analysis_evasion', 6], ['build_dep_url', 6], ['recon_lib', 4], ['remote_command', 8]]);
const NET = ['network_call', 'py_network', 'rs_network', 'rb_network'];
function weighted(hits, installFiles, bundles = new Set()) {
  const byFile = new Map();
  for (const h of hits) { if (!byFile.has(h.path)) byFile.set(h.path, new Set()); byFile.get(h.path).add(h.rule); }
  let score = 0; const counted = new Set();
  for (const [path, rules] of byFile) {
    const it = installFiles.has(path);
    for (const r of rules) {
      const key = r + (it ? ':install' : ':run');
      if (counted.has(key)) continue;
      if (it) { score += (POINTS[r] || 1) * 2; counted.add(key); }
      else if (STRONG.has(r) || r === 'high_entropy_blob' || (ROUTE_ANYWHERE.has(r) && !NON_RUNTIME.test(path))) { score += POINTS[r] || 1; counted.add(key); }
    }
    if (!it && !bundles.has(path)) {
      const net = NET.some(n => rules.has(n));
      if ((rules.has('secret_paths') || rules.has('registry_credentials')) && net) score += 6;
      if ((rules.has('env_dump') && rules.has('network_call')) || (rules.has('py_env_dump') && rules.has('py_network')) || ((rules.has('rs_env_dump') || rules.has('rb_env_dump') || rules.has('rs_env_iter') || rules.has('rb_env_iter')) && net)) score += 3;
    }
  }
  return score;
}

// A CLI that, when the user runs it, downloads its own app from its own repository's GitHub releases (jevdrive,
// @notchpanel/macsound: live blocks on 17 Dec) is an installer, not malware: no install hook, every strong hit in a
// bin file, and every download URL in those files is github.com/<repo owner>/<repo>/releases/download/... .
const DL_URL = /https?:\/\/[^\s'"`)<>]+/g;
const DL_LIKE = /\/releases\/download\/|\.(?:zip|tar\.gz|tgz|dmg|pkg|exe|msi|sh|ps1|appimage|deb|rpm)(?:$|[?#])/i;
const OWN_RELEASE_VETO = new Set(['env_dump', 'py_env_dump', 'secret_paths', 'exfil_service', 'hardcoded_channel', 'registry_credentials', 'ip_lookup', 'hook_exfil', 'known_ioc', 'raw_ip_url', 'encoded_url', 'eval_decoded', 'obfuscator_names', 'invisible_unicode', 'install_persistence']);
export function ownReleaseInstaller(pkg, hits = []) {
  let m;
  try { m = JSON.parse(pkg.text('package.json') || '{}'); } catch { return false; }
  const scripts = m.scripts || {};
  if (['preinstall', 'install', 'postinstall', 'prepare'].some(k => scripts[k] && !/^(?:husky|bun scripts\/build|tsc|npm run build)/.test(scripts[k]))) return false;
  const repo = String(typeof m.repository === 'string' ? m.repository : m.repository?.url || '').match(/github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[#/]|$)/i);
  if (!repo) return false;
  const owner = repo[1].toLowerCase();
  const bins = new Set((typeof m.bin === 'string' ? [m.bin] : Object.values(m.bin || {})).map(p => String(p).replace(/^\.\//, '')));
  if (!bins.size) return false;
  // the repository field is the publisher's own claim: any collect/send code anywhere keeps the block (review of #117)
  if (hits.some(h => OWN_RELEASE_VETO.has(h.rule))) return false;
  const strong = hits.filter(h => STRONG.has(h.rule) && h.path !== 'package.json');
  if (!strong.length || strong.some(h => !bins.has(h.path))) return false;
  let downloads = 0;
  for (const b of bins) for (const [u] of (pkg.text(b) || '').matchAll(DL_URL)) {
    if (!DL_LIKE.test(u)) continue;
    const g = u.match(/^https:\/\/github\.com\/([\w.-]+)\/[\w.-]+\/releases\/download\//i);
    if (!g || g[1].toLowerCase() !== owner) return false;
    downloads++;
  }
  // template URLs (`.../releases/download/v${version}/${asset}`) count when the literal prefix is the own repo
  return downloads > 0;
}

// The same installer as an install hook (@lnyocly/ai4j, live block 18 Dec 01:30Z): `postinstall: node scripts/x.mjs`
// fetches the app from its own repository's GitHub releases. Counts only when every hook is `node <file>`, the hook
// files contain no strong rule and no child_process (the download is not run at install), every URL in them is the own
// repository on github.com / api.github.com (template `${repo}` resolves to a literal own 'owner/name', also as an env
// fallback), and at least one is a releases URL. Same theft veto as above.
const HOOK_KEYS = ['preinstall', 'install', 'postinstall'];
// Go/Rust binary wrappers (@controlisai/recall-mcp-gateway, 18 Dec live block) unpack the downloaded release archive with
// `tar x...` / `unzip` / PowerShell Expand-Archive; see extractOnlyHook below for the exact, fail-closed shapes.
// literal text that may reach a shell or PowerShell: no metacharacters, quotes, spaces or $ at all
const SAFE_CHARS = /^[\w.@+\/-]*$/;
// A value spliced into a shell string is safe only when it is built from literals without shell characters, __dirname,
// os.tmpdir(), path.join/resolve of such, ternaries of such, or a const assigned once from such (review of #145: an
// interpolated `${f}` with f = 'a.tgz; ./x' would run anything).
function safeExpr(e, text, depth = 0) {
  e = e.trim().replace(/^\((.*)\)$/s, '$1').trim();
  if (depth > 6 || !e) return false;
  let m;
  if ((m = e.match(/^(['"])([^'"]*)\1$/))) return SAFE_CHARS.test(m[2]);
  if ((m = e.match(/^`([^`]*)`$/))) return tplSafe(m[1], text, depth + 1);
  if (/^(?:__dirname|os\.tmpdir\(\)|os\.homedir\(\))$/.test(e)) return true;
  if ((m = e.match(/^path\.(?:join|resolve)\((.*)\)$/s))) return splitTop(m[1]).every(x => safeExpr(x, text, depth + 1));
  if ((m = e.match(/^[\w.!]+\s*\?([^:]+):(.+)$/s))) return safeExpr(m[1], text, depth + 1) && safeExpr(m[2], text, depth + 1);
  if (/^[A-Za-z_$][\w$]*$/.test(e)) {
    const defs = [...text.matchAll(new RegExp(`\\bconst\\s+${e}\\s*=\\s*([^;\\n]+)`, 'g'))];
    if (defs.length !== 1 || new RegExp(`\\b(?:let|var)\\s+${e}\\b|[{,]\\s*${e}\\s*[,}]\\s*=`).test(text)) return false;
    return safeExpr(defs[0][1], text, depth + 1);
  }
  return false;
}
function splitTop(s) {
  const out = []; let d = 0, cur = '', q = null;
  for (const ch of s) {
    if (q) { cur += ch; if (ch === q) q = null; continue; }
    if (ch === '"' || ch === "'" || ch === '`') q = ch;
    if ('([{'.includes(ch)) d++; else if (')]}'.includes(ch)) d--;
    if (ch === ',' && d === 0) { out.push(cur); cur = ''; } else cur += ch;
  }
  if (cur.trim()) out.push(cur);
  return out;
}
function tplSafe(lit, text, depth) {
  const parts = lit.split(/\$\{([^}]*)\}/);
  for (let i = 0; i < parts.length; i++) {
    if (i % 2) { if (!safeExpr(parts[i], text, depth)) return false; }
    else if (!SAFE_CHARS.test(parts[i])) return false;
  }
  return true;
}
// Fail closed (security review of #145): child_process only as `const { execSync } = require('child_process')` or
// `import { execSync } from 'child_process'`, no other process API anywhere in the hook, every use of execSync a direct
// call, and every command one of three exact shapes whose ${ids} are safe values.
const UNPACK_SHAPES = [
  /^tar\s+-?x[zjJ]?v?f\s+"?\$\{(\w+)\}"?(?:\s+-C\s+"?\$\{(\w+)\}"?)?(?:\s+--strip-components=\d+)?$/,
  /^unzip\s+-o?q?\s*"?\$\{(\w+)\}"?\s+-d\s+"?\$\{(\w+)\}"?$/,
  /^powershell(?:\.exe)?\s+(?:-NoProfile\s+)?(?:-NonInteractive\s+)?-Command\s+"Expand-Archive\s+-(?:Literal)?Path\s+'\$\{(\w+)\}'\s+-DestinationPath\s+'\$\{(\w+)\}'(?:\s+-Force)?"$/i,
];
function extractOnlyHook(text) {
  const cpRefs = text.match(/child_process/g) || [];
  const imp = /(?:const\s*\{\s*execSync\s*\}\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|import\s*\{\s*execSync\s*\}\s*from\s*['"](?:node:)?child_process['"])/;
  if (cpRefs.length !== 1 || !imp.test(text)) return false;
  // other process APIs, aliasing tricks and module loaders that bypass require
  if (/\b(?:exec|execFile|execFileSync|spawn|spawnSync|fork)\b|process\.binding|process\.dlopen|require\.cache|_load\b|\bModule\b|globalThis|\.call\s*\(|\.apply\s*\(|\bReflect\b/.test(text)) return false;
  const uses = [...text.matchAll(/\bexecSync\b/g)].length;
  let n = 0;
  for (const c of text.matchAll(/\bexecSync\s*\(\s*/g)) {
    const rest = text.slice(c.index + c[0].length);
    if (rest[0] !== '`') return false;
    const end = rest.indexOf('`', 1);
    if (end < 0) return false;
    const lit = rest.slice(1, end).trim();
    const m = UNPACK_SHAPES.map(r => lit.match(r)).find(Boolean);
    if (!m || !m.slice(1).filter(Boolean).every(id => safeExpr(id, text))) return false;
    n++;
  }
  // the import line is the only non-call mention
  return n > 0 && uses === n + 1;
}
export function ownRepoHookInstaller(pkg, hits = []) {
  let m;
  try { m = JSON.parse(pkg.text('package.json') || '{}'); } catch { return false; }
  const scripts = m.scripts || {};
  const hookCmds = HOOK_KEYS.map(k => scripts[k]).filter(Boolean);
  if (!hookCmds.length) return false;
  const files = [];
  for (const c of hookCmds) {
    const f = String(c).trim().match(/^node\s+(?:\.\/)?([\w./-]+\.(?:js|mjs|cjs))$/);
    if (!f || f[1].includes('..')) return false;
    files.push(f[1]);
  }
  const repo = String(typeof m.repository === 'string' ? m.repository : m.repository?.url || '').match(/github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[#/]|$)/i);
  if (!repo) return false;
  const own = `${repo[1]}/${repo[2]}`.toLowerCase();
  if (hits.some(h => OWN_RELEASE_VETO.has(h.rule))) return false;
  // child_process / download_exec in a hook file are allowed only when every process call there just unpacks the archive
  const unpackOnly = new Set(files.filter(f => extractOnlyHook(pkg.text(f) || '')));
  const hookOk = h => unpackOnly.has(h.path) && (h.rule === 'child_process' || h.rule === 'download_exec');
  if (hits.some(h => h.path !== 'package.json' && !hookOk(h) && (files.includes(h.path) ? (STRONG.has(h.rule) || h.rule === 'child_process') : STRONG.has(h.rule)))) return false;
  let releases = 0;
  for (const f of files) {
    let text = pkg.text(f);
    if (!text) return false;
    if (/\beval\(|new Function\(/.test(text)) return false;
    // other ways to run code that a literal-only require/import still allows (security review of #146): eval with a space,
    // Function() without new, the vm / worker_threads / inspector / wasi modules, process.mainModule, computed property
    // access on process or built from concatenated strings (cp['ex'+'ecSync'])
    if (/\beval\s*\(|\bFunction\s*\(|(?:node:)?\b(?:vm|worker_threads|inspector|wasi)['"`]|\bWorker\s*\(|mainModule|\bprocess\s*\[|\[\s*['"`][^\]\n]*['"`]\s*\+/.test(text)) return false;
    if (/child_process|\bexec(?:Sync|File|FileSync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bfork\s*\(/.test(text) && !unpackOnly.has(f)) return false;
    // the hook must be self-contained: a relative import/require could run the download from another file, and a computed
    // module name (require('child'+'_process'), import(x)) hides what it loads (review of #142)
    // (reading its own package.json for the version is fine: JSON runs no code; pwnterm, 18 Dec)
    if (/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"`]\.{1,2}\/(?![\w./-]*\.json['"`])/.test(text)) return false;
    if (/\brequire\s*\(\s*(?!['"][\w:@/.-]+['"]\s*\))|\bimport\s*\(\s*(?!['"][\w:@/.-]+['"]\s*\))/.test(text)) return false;
    for (const [, id, val] of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:process\.env\.\w+\s*(?:\|\||\?\?)\s*)?['"`]([\w.-]+\/[\w.-]+)['"`]/g)) {
      if (val.toLowerCase() === own) text = text.split('${' + id + '}').join(val);
    }
    for (const [u] of text.matchAll(DL_URL)) {
      const g = u.match(/^https:\/\/(?:github\.com|api\.github\.com\/repos)\/([\w.-]+\/[\w.-]+)(\/|$)/i);
      if (!g || g[1].toLowerCase() !== own) return false;
      if (/^https:\/\/(?:github\.com\/[\w.-]+\/[\w.-]+\/releases\/download\/|api\.github\.com\/repos\/[\w.-]+\/[\w.-]+\/releases)/i.test(u)) releases++;
    }
  }
  return releases > 0;
}

// VS Code extension that offers to install its vendor's CLI/MCP server with the vendor's documented one-liner
// (`curl -fsSL https://<vendor>/install.sh | bash`, `irm https://<vendor>/x.ps1 | iex`) from its OWN homepage domain:
// contextstream.contextcode 0.7.564 (verified publisher, 450k downloads) was blocked by the local model on 18 Dec while
// its neighbours 0.7.548-0.7.566 passed. Counts only when: the caller checked the publisher is verified; the homepage of
// this release and of the first release name the same host; pipe_to_shell is the only strong rule; no collect/send rule
// (same veto as ownReleaseInstaller); and every URL on a download-to-shell line is that host or a subdomain of it.
const SHELL_FETCH = /(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(?:ba)?sh\b|(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b/gi;
const hostOf = u => { try { return new URL(u).hostname.toLowerCase().replace(/^www\./, ''); } catch { return null; } };
export function ownVendorInstaller(pkg, hits = [], info = {}) {
  const home = hostOf(info.homepage), first = hostOf(info.firstHomepage);
  if (!home || home !== first || /(?:^|\.)(?:github\.(?:com|io)|gitlab\.com|npmjs\.com|open-vsx\.org|visualstudio\.com|bit\.ly|vercel\.app|netlify\.app|pages\.dev|workers\.dev)$/.test(home)) return false;
  if (hits.some(h => OWN_RELEASE_VETO.has(h.rule))) return false;
  const strong = hits.filter(h => STRONG.has(h.rule));
  if (!strong.length || strong.some(h => h.rule !== 'pipe_to_shell')) return false;
  let n = 0;
  for (const path of new Set(strong.map(h => h.path))) {
    const text = pkg.text(path) || '';
    for (const m of text.matchAll(SHELL_FETCH)) {
      const urls = m[0].match(/https?:\/\/[^\s'"`)<>|]+/g) || [];
      if (!urls.length) return false; // URL built elsewhere: can't tell whose it is
      for (const u of urls) { const h = hostOf(u); if (!h || (h !== home && !h.endsWith('.' + home))) return false; n++; }
    }
  }
  return n > 0;
}
