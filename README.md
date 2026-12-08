# Secure Code Review: PHP

PHP-specific review patterns from engagements spanning legacy WordPress plugins to modern Laravel services. PHP's long history means most codebases contain several generations of idioms side by side, and the dangerous ones are usually the oldest, so recognizing which decade a file was written in is a genuine review skill.

## Injection sinks and

the parameterization gaps The classic sinks are still where findings live. Raw `mysqli_query` with concatenation dies slowly, but the modern equivalents persist: PDO used with interpolated strings (owning PDO is not the same as parameterizing), Laravel's `whereRaw`, `orderByRaw`, and `DB::select` with bindings misused, and - the one almost everyone misses
- injection through ORDER BY and LIMIT clauses, which cannot be parameterized and get handled with string interpolation everywhere. When I open a PHP codebase, `->query(`, `whereRaw`, `DB::raw`, and concatenated ORDER BY fragments are my first passes, and order-by injection has produced findings in codebases that passed every other check. CMS ecosystems multiply the surface: WordPress plugin review is its own discipline, with `$wpdb->prepare` misuse and unescaped `$_GET`/`$_POST`/`$_REQUEST` flowing into queries as the reliable openers.

## File handling, includes, and upload paths Variable

`include`/`require` remains a finding machine, and modern PHP turns local file inclusion into RCE more readily than most languages: `php://filter` chains convert an LFI into source disclosure or, with the filter-chain technique, into code execution without any upload path at all. I have used filter-chain RCE against applications whose only flaw was including a user-controllable path. Upload handling is the adjacent class: extension checks against a blocklist (double extensions and case variants beat them), MIME checks against client-supplied headers, and files written inside the webroot with executable extensions. The review question is always the same: what does the server execute, and can uploaded content get there.

## Deserialization, type juggling, and phar

`unserialize` on user input is critical whenever a gadget chain exists in the loaded libraries, and the PHPGGC catalog makes finding one mechanical once you know the library set. The quieter sibling is phar deserialization: file functions (`file_exists`, `is_dir`, `fopen`) accepting user input accept `phar://` streams, which turns a trivial file-path bug into object injection. Type juggling belongs in every PHP review: loose comparison `==` in authentication and hash checks, and the `"0e..."` magic-hash pattern against `md5()` comparisons, have produced real auth bypasses in production code I have tested; `in_array` without the strict flag does the same work in subtler places.

## Framework and

ecosystem review Laravel: check `APP_DEBUG`, `.env` exposure, Ignition- related exposure, signed URL handling, and mass assignment through unguarded Eloquent models. WordPress: plugin hooks, nonce misuse (nonces that verify but do not gate capability checks), and AJAX endpoints registered without capability checks - `wp_ajax_` actions reachable by any subscriber are a standing finding class. Custom routers layered over frameworks get special attention because they routinely bypass the framework's request filtering. Verify everything dynamically before reporting; PHP findings rarely survive triage on static evidence alone, and dynamic confirmation is usually fast because the paths are shallow.

## Session and auth plumbing

PHP session handling has its own review surface that sink-hunting misses. Session fixation through accept-any-ID behavior, `session_regenerate_id` missing after privilege changes, and session data stored in files with predictable paths all appear in older codebases. Custom auth code deserves the same treatment: password hashing with `md5` or unsalted `sha1`, "remember me" tokens that are the username plus a constant, and password reset tokens stored unhashed in the database (a database read then becomes an account takeover). None of these are framework bugs; they are all decisions someone made in a file nobody has opened since.

Scope and authorization. Review requires authorized access to the codebase, and dynamic verification is limited to environments covered by the engagement. PHP findings often include working exploits; keep payload evidence minimal and redacted.