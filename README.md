# Secure code review: PHP -- date the file, then predict its bugs

PHP is the only mainstream language where the file inclusion primitive alone can carry you from a path bug to code execution, and that single fact shapes how I review every PHP codebase. The language's history means most applications contain several generations of idioms side by side -- raw `mysqli_query` next to Eloquent next to a legacy include-based router -- and the dangerous code is almost always the oldest layer, because it is the layer nobody rewrites. Reviewing PHP well is therefore an exercise in archaeology: date the file, then predict its bugs, then verify.

## Dating the codebase

The first skill nobody teaches is recognizing which decade a file was written in. Extract-then-include architectures with a functions.php glob, register_globals-era input handling habits that survived into `$_REQUEST` usage, and CMS plugin code built against a decade-old hook API all carry predictable bug classes. When I open a PHP repository, I check the framework and the composer.lock first, because the framework version is a timestamp: a Laravel app pinned to a release with known mass-assignment defaults is telling me the team updated dependencies reactively, not deliberately. Then I sample files across the tree and read their idioms. Mixed idioms in one codebase means the security posture is not one posture -- it is the minimum of every generation that ever touched the code. That changes the review plan: each generation gets its own sink list, because the dangerous sinks of 2008 are still reachable if the router still includes them. Run the review per generation and cite the generation in the report; "this finding is 2015-era code still routed live" is a sentence that gets legacy directories deleted.

## The parameterization gaps that survive modernization

Modern PHP teams parameterized their queries, and the surviving injections live in the gaps parameterization cannot cover. ORDER BY and LIMIT clauses cannot be bound parameters, so they are handled with string interpolation everywhere, and column-name or direction injection through a sort parameter is the finding I pull out of codebases that passed every other check. The modern wrappers carry their own gaps: Laravel's `whereRaw`, `orderByRaw`, and `DB::select` with a hand-built string, `DB::raw` in select clauses fed by request input, and PDO "parameterized" queries where the developer interpolated the variable into the SQL string before prepare. The trace I insist on before calling any of it a finding:

```
    // vulnerable: direction arrives from ?sort=age|desc
    $users = DB::table('users')
        ->orderBy($request->input('column'), $request->input('dir'))
        ->get();

    // grep that finds this class of gap across the tree
    grep -rnE "(orderByRaw|whereRaw|DB::raw|->raw\()" app/ --include="*.php"
```

WordPress plugin review is its own discipline inside this: `$wpdb->prepare` misuse, unescaped `$_GET` and `$_POST` flowing into queries, and plugin code that trusts the shortcode layer as if it were not user-reachable. The gap: automated scanners report "parameterized queries: pass" and the gap-class injections sail through, because the check tests for the API, not the data flow. The reviewer's job is exactly the data flow the checklist cannot see.

## Includes, wrappers, and the filter-chain ceiling

Variable `include` and `require` remain the finding machine unique to PHP, and the wrapper layer is what turns them critical. `php://filter` converts a plain local file inclusion into source disclosure (`read=convert.base64-encode/resource=config.php`), and the filter-chain technique -- chaining conversion filters until the output is a valid payload -- converts it into code execution with no upload path at all. I have used filter-chain RCE against applications whose only flaw was including a user-controllable path, and the client's mental model ("it only reads local files") was years out of date. Session and upload handling compound it: `session.upload_progress` tricks, phar deserialization through file existence checks (`is_file()` on an attacker-controlled path triggers phar metadata unserialization on stream wrappers, before PHP's per-wrapper phar restriction), and log-poisoning routes. The review question is never "can the user include a file" but "what is the full ceiling of every stream wrapper and file-adjacent API this include can reach." In PHP the ceiling is usually RCE, so LFI findings here get exploited to proof, not reported as low. The first escalation step is trivially cheap, which is why the ceiling claim needs to be tested rather than assumed:

```
    curl "https://target/include.php?page=php://filter/convert.base64-encode/resource=config"
    # base64 source disclosure; chain more conversion filters and the same
    # primitive becomes code execution with no upload path at all
```

## Upload handling: the blocklist is a to-do list for the attacker

PHP's upload review is a study in what blocklists promise and never deliver. Extension checks against a deny list die to double extensions, case variants, and the interpreter's own ambiguity -- Apache multiext mapping and nginx path-info misconfiguration decide which uploaded extensions execute, which means the web server configuration is part of the attack surface the code review must read. MIME checks against client-supplied Content-Type headers validate nothing. Content checks can be beaten with valid file headers prepended to payloads where the execution path allows it. The reliable pattern I look for: where the file lands (inside the webroot is the default sin), what the filename becomes (original name with sanitization or without), and whether anything re-validates on read. `.htaccess` upload is the quiet critical -- a text file that changes execution semantics for a whole directory. The point: upload defense is a chain of independent controls (location, name, permissions, server config), and finding which single link the code skipped is the review's actual output. Every upload finding I have exploited came down to one skipped link, not a naive implementation overall.

## Framework escape hatches and config as the real attack surface

The last pass is the framework's documented escape hatches, because they are where developers go when the safe API is inconvenient. `unserialize()` on any data that arrives from outside the application, with a gadget chain from whatever packages composer.lock pulls in, is the standing critical -- PHP object injection from plugin code is among the oldest and still-paying bug classes in the ecosystem. Mass assignment through Eloquent where `$fillable` was left permissive to make a feature work, CSRF exemptions added "temporarily" and never removed, debug mode (`APP_DEBUG=true`) leaking environment and stack traces, and `.env` files reachable through a misconfigured webroot round out the class. Reading configuration early calibrates everything: an application running with framework protections disabled changes which idioms are dangerous, and a review that ignores config reviews a different application than the one deployed.

## What remains observable when the PHP bug class lands

| Bug class | Runtime artifact | Detection anchor | Noise |
|---|---|---|---|
| LFI / filter chain | `php://filter` strings, `data://`, odd wrappers in access logs | request-line and query anomalies | medium |
| ORDER BY injection | 500s on sort params, delayed responses | error-rate + latency by parameter | medium |
| phar deserialization | `phar://` in any path reaching file functions | stream-wrapper audit, PHP error log | low |
| Upload chain gap | POST to upload endpoint followed by GET of odd extension | access-log sequence on upload+exec pairs | low |
| Debug mode leak | stack traces / `APP_DEBUG` output in responses | response-body monitoring on error paths | low |

The honest limitation to state in any PHP report: access-log detection for these classes is retroactive, not preventive -- the include already executed by the time the wrapper string is in the log. Deploy-time guards (`open_basedir`, `disable_functions`, allowlisted wrappers via `php.ini` and `allow_url_include=Off`) are what shrink the ceiling; detection is what shortens the stay.

The archaeology habit has an origin story: on one review, the client's modern Laravel codebase was genuinely clean, and initial access had come through a `legacy/` directory of PHP 5-era scripts still routed by a .htaccess rewrite nobody remembered writing -- a `mysql_query` include-chain relic that shared the session cookie domain with the main application. Every modern control applied to a layer the attacker never touched. Since then, my first hour in any PHP repo is spent building the generation map, because the review that skips the oldest layer is a review of the wrong application.

## The discipline worth defending

In PHP, the oldest layer of the codebase is the live attack surface, and the wrapper layer is its force multiplier. Find the oldest code, date it, and walk its sinks with the modern ceiling in mind -- that walk finds more than any scanner pass I have ever run.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
