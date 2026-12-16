# Secure code review: PHP -- date the file, then predict its bugs

PHP is the only mainstream language where the file inclusion primitive alone carries you from a path bug to code execution, and that fact shapes every PHP review. Most applications hold several generations of idioms side by side -- raw `mysqli_query` next to Eloquent next to a legacy include-based router -- and the dangerous code is almost always the oldest layer, because it is the layer nobody rewrites. Reviewing PHP well is archaeology: date the file, predict its bugs, verify.

The mental model making the archaeology systematic is generation debt: every PHP codebase is a stack of generations, each carrying its era's bug classes plus the maintenance neglect of its age. The 2008 layer carries `mysql_query` injection and fifteen years of nobody reading it; the 2015 layer carries mass-assignment defaults and partial modernization; the current layer carries the newest idioms and the least battle-testing. Debt compounds in one direction only, and the router does not care about the generations: a 2026 framework route can still include, autoload, or chain into a 2008 file. Reviewing per generation, oldest first, is not nostalgia -- it is following the debt to where it concentrates.

## Dating the codebase

The first skill nobody teaches is recognizing which decade a file was written in. Extract-then-include architectures with a functions.php glob, register_globals-era input handling habits that survived into `$_REQUEST` usage, and CMS plugin code built against a decade-old hook API all carry predictable bug classes. When I open a PHP repository, I check the framework and the composer.lock first, because the framework version is a timestamp: a Laravel app pinned to a release with known mass-assignment defaults is telling me the team updated dependencies reactively, not deliberately. Then I sample files across the tree and read their idioms. Mixed idioms in one codebase means the security posture is not one posture -- it is the minimum of every generation that ever touched the code. That changes the review plan: each generation gets its own sink list, because the dangerous sinks of 2008 are still reachable if the router still includes them. Run the review per generation and cite the generation in the report; "this finding is 2015-era code still routed live" is a sentence that gets legacy directories deleted.

## The parameterization gaps that survive modernization

Modern PHP teams parameterized their queries, and the surviving injections live in the gaps parameterization cannot cover. ORDER BY and LIMIT clauses cannot be bound, so they are string-interpolated everywhere, and column-name or direction injection through a sort parameter is the finding I pull out of codebases that passed every other check. The modern wrappers carry their own gaps: Laravel's `whereRaw`, `orderByRaw`, `DB::select` with a hand-built string, `DB::raw` in select clauses fed by request input, and PDO queries where the developer interpolated the variable before prepare. The trace I insist on:

```
    // vulnerable: direction arrives from ?sort=age|desc
    $users = DB::table('users')
        ->orderBy($request->input('column'), $request->input('dir'))
        ->get();

    // grep that finds this class of gap across the tree
    grep -rnE "(orderByRaw|whereRaw|DB::raw|->raw\()" app/ --include="*.php"
```

WordPress plugin review is its own discipline here: `$wpdb->prepare` misuse, unescaped `$_GET` and `$_POST` flowing into queries, and plugin code that trusts the shortcode layer as if it were not user-reachable. The gap: automated scanners report "parameterized queries: pass" and the gap-class injections sail through, because the check tests for the API, not the data flow. The reviewer's job is exactly the data flow the checklist cannot see.

## The operator's decision path

Fork one: start in the oldest generation or the newest. The tempting option is the newest code, because it is what ships tomorrow and reads comfortably. Wrong turn for yield -- the newest code had the framework's protections most recently reviewed, while the oldest layer survived precisely because nobody looks at it. My generation-map pass decides the order: oldest reachable layer first, newest last. The client sometimes pushes back ("that legacy dir is being deleted anyway") and my answer is the same: it is being deleted after it is exploited, or it is being deleted now.

Fork two, on finding an LFI: report as low or chase the ceiling. The tempting option is reporting the include bug as a medium "local file disclosure" finding, because that is what the primitive looks like. Wrong turn in PHP -- the wrapper layer means the ceiling is usually RCE, and a finding labeled below its true ceiling gets the wrong priority and the wrong owner. The right move: one `php://filter` base64 probe to confirm source disclosure, then the filter-chain escalation if the version allows, then report the *ceiling*, not the entry primitive.

Fork three, on the upload chain: test the blocklist or read the server config first. The tempting option is the payload matrix -- upload twenty file variants and see what sticks. That is the loud and lazy version, and against a decent WAF it burns your attempts teaching it your payloads. The right order is reading the web server config first: Apache's extension mapping, nginx `location` blocks and `path_info` handling, and where uploads land relative to the docroot. The config tells you which single extension, if any, executes -- one targeted upload beats twenty blind ones, for noise and for the report's clarity.

## The arithmetic of wrappers and uploads

Numbers sharpen the ceiling claims. Filter-chain RCE: chains encoding filters (each roughly doubling or trebling output length) until the output begins with a valid PHP payload prefix; typical chains run 10-15 filter stages against `php://filter`, needing a version before per-wrapper hardening and an include of attacker-influenced input -- the whole exploit is one request with a ~1,500-character wrapper string. Session upload progress poisoning: with `session.upload_progress.enabled=1` (the default) and a known session file path, an attacker seeds content into a session file via a multipart upload and includes it -- default `session.save_path` makes the file guessable in standard layouts. Phar deserialization: a 2 KB phar archive carries metadata that `is_file()` and friends unserialize -- a file-existence check on an attacker-influenced path is a gadget trigger with zero upload requirements. Upload blocklist math: a denylist of 20 extensions versus the dozens Apache maps to handlers (config-dependent) means the blocklist covers a fraction of executable space; the attacker needs one unmapped overlap. These are the numbers that turn "theoretical" into "demonstrated on Tuesday."

## Includes, wrappers, and the filter-chain ceiling

Variable `include` and `require` remain the finding machine unique to PHP, and the wrapper layer is what turns them critical. `php://filter` converts a plain LFI into source disclosure (`read=convert.base64-encode/resource=config.php`), and the filter chain -- conversion filters until the output is a valid payload -- converts it into code execution with no upload path at all. I have used filter-chain RCE against applications whose only flaw was including a user-controllable path, and the client's mental model ("it only reads local files") was years stale. Session and upload handling compound it: `session.upload_progress` tricks, phar deserialization through file existence checks (`is_file()` on an attacker-controlled path), and log-poisoning routes. The review question is never "can the user include a file" but "what is the ceiling of every stream wrapper and file-adjacent API this include can reach." In PHP the ceiling is usually RCE, so LFI findings get exploited to proof, not reported as low. The first escalation step is trivially cheap, which is why the ceiling claim needs to be tested rather than assumed:

```
    curl "https://target/include.php?page=php://filter/convert.base64-encode/resource=config"
    # base64 source disclosure; chain more conversion filters and the same
    # primitive becomes code execution with no upload path at all
```

## Upload handling: the blocklist is a to-do list for the attacker

PHP's upload review is a study in what blocklists promise and never deliver. Extension checks against a deny list die to double extensions, case variants, and the interpreter's own ambiguity -- Apache multiext mapping and nginx path-info misconfiguration decide which uploaded extensions execute, which means the web server configuration is part of the attack surface the code review must read. MIME checks against client-supplied Content-Type headers validate nothing. Content checks can be beaten with valid file headers prepended to payloads where the execution path allows it. The reliable pattern I look for: where the file lands (inside the webroot is the default sin), what the filename becomes (original name with sanitization or without), and whether anything re-validates on read. `.htaccess` upload is the quiet critical -- a text file that changes execution semantics for a whole directory. The point: upload defense is a chain of independent controls (location, name, permissions, server config), and finding which single link the code skipped is the review's actual output. Every upload finding I have exploited came down to one skipped link, not a naive implementation overall.

## What each technique costs in noise

Cost accounting matters in PHP more than most languages, because the exploitation probes are distinctive on the wire. `php://filter` probes are the cheapest: one request, and against unlogged applications invisible -- but wrapper strings in access logs are also the single most signature-rich artifact in PHP testing, so a logged environment means your probe is a stored detection event. Upload testing is the loud tier: repeated POSTs with varied extensions trip upload-anomaly metrics and WAF learning modes; one config-informed attempt is quiet, twenty blind ones are a pattern. Filter-chain RCE is the loudest of all -- the payload-generating request is large, distinctive, and executes code, so it belongs at the end of the chain, after every quieter proof, and only where the SOW buys exploitation. Log-poisoning variants carry a special cost: they require making the application log attacker-controlled content first (usually a bad User-Agent), then including the log -- two artifacts in sequence, both signature-rich. When a client's monitoring is live, I say plainly: the PHP exploitation chain is the loudest web-test sequence there is, and sequencing it is part of the craft.

## Framework escape hatches and config as the real attack surface

The last pass is the framework's escape hatches, because that is where developers go when the safe API is inconvenient. `unserialize()` on outside data, with a gadget chain from whatever composer.lock pulls in, is the standing critical -- PHP object injection from plugin code is among the oldest still-paying bug classes in the ecosystem. Mass assignment through permissive `$fillable`, CSRF exemptions added "temporarily" and never removed, `APP_DEBUG=true` leaking environment and stack traces, and `.env` files reachable through a misconfigured webroot round out the class. Reading configuration early calibrates everything: an application running with protections disabled changes which idioms are dangerous, and a review that ignores config reviews a different application than the one deployed.

## Failure modes of the review

PHP review fails in specific, instructive ways. The framework-assumption failure: the reviewer sees `DB::table(...)->orderBy($col)` and reports injection -- but many Laravel versions whitelist or quote the column argument, and the actual injection lives in the `orderByRaw` three files over. Wrong recovery: argue the finding; right recovery: verify against the pinned framework version's source before writing. The include that is not one: `include $page . '.php'` with a route whitelist upstream looks exploitable and is not -- wrong recovery: report it critical on the pattern alone; right: enumerate what `$page` can be and prove the ceiling live. The upload that does not execute: the shell lands, the GET returns 200, nothing runs -- usually the upload directory sits outside any handler mapping, which the config read in fork three would have predicted. Wrong recovery: escalating the payload zoo; right: reporting the storage-location finding for what it is -- unvalidated content storage, still a finding, different severity. And the generation blindspot, my own origin story: reviewing only the modern layer because it is most of the code by volume, while the 200-file legacy directory carries the live session-sharing flaw. The tell is a report with no finding older than three years in a codebase older than ten; the recovery is the generation map, always.

## What remains observable when the PHP bug class lands

| Bug class | Runtime artifact | Detection anchor | Noise |
|---|---|---|---|
| LFI / filter chain | `php://filter` strings, `data://`, odd wrappers in access logs | request-line and query anomalies | medium |
| ORDER BY injection | 500s on sort params, delayed responses | error-rate + latency by parameter | medium |
| phar deserialization | `phar://` in any path reaching file functions | stream-wrapper audit, PHP error log | low |
| Upload chain gap | POST to upload endpoint followed by GET of odd extension | access-log sequence on upload+exec pairs | low |
| Debug mode leak | stack traces / `APP_DEBUG` output in responses | response-body monitoring on error paths | low |

The honest limitation to state in any PHP report: access-log detection for these classes is retroactive, not preventive -- the include already executed by the time the wrapper string is in the log. Deploy-time guards (`open_basedir`, `disable_functions`, allowlisted wrappers via `php.ini` and `allow_url_include=Off`) are what shrink the ceiling; detection is what shortens the stay.

The archaeology habit has an origin story: on one review the client's modern Laravel codebase was genuinely clean, and initial access came through a `legacy/` directory of PHP 5-era scripts still routed by a .htaccess rewrite nobody remembered writing -- a `mysql_query` include-chain relic sharing the session cookie domain with the main application. Every modern control applied to a layer the attacker never touched. Since then, my first hour in any PHP repo builds the generation map, because a review that skips the oldest layer reviews the wrong application.

## The discipline worth defending

In PHP, the oldest layer of the codebase is the live attack surface, and the wrapper layer is its force multiplier. Find the oldest code, date it, and walk its sinks with the modern ceiling in mind -- that walk finds more than any scanner pass I have ever run.

## The dialectic: the strongest defense is modern PHP plus a hardened runtime -- and it holds until the old layer loads

Modern PHP with modern defaults -- parameterized queries, no remote includes, open_basedir on, disable_functions populated -- closes most of the classes here at the language level. The failure comes when the old layer loads: the legacy include, the eval in a five-year-old plugin, the file manager passing user input to a stream wrapper. The estate's security is the security of its oldest running code, not its average version -- which is why the review dates the codebase first and reads the oldest stratum hardest. Can the old layer be quarantined instead of rewritten? Sometimes: separate runtime, separate hostname, no shared writable paths, and the modern tier's blast radius stops growing. Quarantine nobody re-verifies decays back into shared infrastructure within a couple of release cycles. The honest position: version floor + runtime hardening + a load inventory actually kept current. What breaks first is the inventory -- the old layer gets loaded by an import nobody tracked, and the hardened runtime applies to a hostname that no longer matters. The detection artifact (wrapper in the request line) is one of the few signals that survives that decay, watching the protocol surface, not the deployment chart.

## End-to-end trace: one include parameter from probe to code execution

Follow the attack and each defensive layer it meets. (1) Fingerprint -- the attacker identifies PHP and its version from headers and error strings; the estate's floor version tells them which wrappers and filter chains are available. (2) Probe -- a wrapper canary (`php://filter/convert.base64-encode/resource=index`) is injected into the include parameter; a base64 blob in the response confirms user-controlled stream resolution, and the wrapper telemetry rule fires if deployed. (3) Escalate -- with LFI confirmed, the attacker walks the ladder: filter-chain RCE if the version's prefix tolerance allows it, log poisoning if writable logs are includable, session-file inclusion if the session path is known; each rung is a different defensive story. (7) Aftermath -- the fix is not the include; it is removing user input from the resolution path and adding the wrapper rule permanently. The trace shows why version floors matter: every rung of the ladder exists at a specific version boundary, and dating the codebase predicts which rungs exist.

## Actor tiers on the same weakness

An opportunistic scanner runs wrapper canaries against every PHP site it finds and escalates whatever validates; they are fast, loud, and defeated by a version floor alone. A targeted operator fingerprints first, dates the estate, and brings a filter-chain or log-poisoning chain pre-built for the exact version; they are defeated only by removing the include, because their toolkit expects the hardening and routes around it. A patient intrusion set ignores the include until they hold adjacent access, then uses the read primitive for reconnaissance and waits -- the tier pattern says the include's worst use is as a second-stage amplifier, which is why the wrapper telemetry belongs in prod, not just in the assessment.

## Detection artifact: stream wrapper in the request line

```text
# detection_rule: stream wrapper / filter canary in request
# intent: catch include-chain probing at its first, loudest moment
DATA:      web access logs + WAF request bodies
MATCH:     php:// (filter, input, expect), data://, zip://, phar://
           percent- and double-encoded variants, split across parameters
ENRICH:    response size vs normal for the route (base64 blobs are larger)
           200s to otherwise-404 routes with wrapper strings
ALERT-A:   wrapper string + 200 response -> P2 (probable LFI confirmation)
ALERT-B:   wrapper string + 4xx, repeated from one source -> P3 (probing)
SUPPRESS:  documented file-manager endpoints; admin download features
HUNT:      monthly scan of 200s containing "php://" that alerts missed
```

ALERT-A's response-size enrichment matters because the blocklist-era habit of matching only 4xx misses the case where the include actually worked.

## What I would hunt next

Two threads. First: version-boundary ladder mapping -- a maintained table of which escalation rungs (filter-chain RCE, wrapper prefixes, session behaviors) exist at each PHP version floor would make "date the codebase" a lookup instead of expertise, and would let defenders compute their exposure ladder in minutes. Both are boring, and both close the gap this file's dialectic keeps pointing at.

## Proof of concept

v5-poc/secure-code-review-php-poc.py is the dating pass in stdlib: it classifies each fixture file by API vintage (pre-5.5 `mysql_*`, transitional wrappers and uploads, modern PDO), prints the era's expected bug list before a line is read, and flags the include/upload sinks that decide severity. The core:

```python
for era, rx, note in ERAS:
    if rx.search(text):
        return era, note
```

Expected output: `[era ]` lines dating all three fixture files -- `db.php` to pre-5.5 with "expect SQLi by concatenation", `upload.php` to transitional with "check the extension blocklist", `user.php` to modern -- plus `[sink ]` lines for the variable include and the blocklist check, and a `[summary]` line: read legacy first. The era prediction and the sink map agree, which is the method working.

## The lab

v5-lab/secure-code-review-php-lab.yml runs the triage in a stock python container against v5-lab/secure-code-review-php-fixture/ (three eras, three files). Nothing executes the reviewed code; the filter-chain path from the notes is what these findings arm a defender to close.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Where mid-level stops

### Where it breaks at scale
The classic PHP sink catalog is largely public; the senior surface is *the type-juggling and include-chain classes that survive in modern estates* — loose comparison in authorization logic (`==` against user input), variable includes in legacy routers, `unserialize` reaching a magic-method gadget, and the file-upload checks that validate extension while the config executes by path. At scale you are reviewing the application's *framework archaeology*: which decade's idiom each module still speaks.

### The harder version
Two disciplines past the catalog: *type-juggling as an authorization bypass discipline* (hash collisions, `0e` magic hashes, JSON-vs-PHP type coercion at the comparison boundary — demonstrated against the actual authorization check, not in theory), and *the include/config-path review* (where the application builds paths from user state, and what the include path resolution actually does with it — LFI-to-RCE via filter chains when the sink permits). The advanced report reads as developer-credible: each finding names the exact line, the exact coercion, and the exact fix that does not break the framework.

### Related notes
The methodology frame is `secure-code-review-methodology`; the upload-path depth is `file-upload-attack-surface`; the deserialization gadgets pair with `deserialization-attack-notes`; WordPress-specific surface is `wordpress-security-audit`.
