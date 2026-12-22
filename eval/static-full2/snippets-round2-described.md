# Round 2: what the unrouted samples do (descriptions only, x-full2, main 21cf49f)

Everything here was read statically from `first-seen-backtest/x-full2` and the DataDog sample zips (zipfile, password "infected"). Nothing was executed.
For (c), the layers were decoded with base64/b85 and searched for strings only. The marshalled code object was never loaded or run.
URLs, IPs, hosts and e-mails are masked.

## (a) npm mergify-browser-extension 2.0.3

- `package/package.json:1-11` is the **only file** in the tarball (fileCount 1, 221 bytes). It has `main: index.js`, but `index.js` is missing. Its only script is the default `test` echo. There are no dependencies and no install script.
- The attack is in the **earlier versions** of the same series, published the same day (2025-05-24 13:20 to 14:27) by the same new account:
  - 2.0.0–2.0.2 each have a **`preinstall`** with `/usr/bin/curl --data-urlencode` that sends `hostname`, `whoami`, `pwd` and `id` to a different random subdomain each time (`<host>`, OAST/interactsh-style callback).
  - 2.0.2 also depends on itself (`^2.0.1`).
- 2.0.3 is the cleaned-up "cover" version. Statically there is nothing to find in 2.0.3 itself. The signal is the **version history**: a previous version less than 1 h old had an install-time recon beacon.

## (b) npm scenes-ml-app 1.0.0

- `package/package.json:1-12` is again the **only file**. It has `main: index.js` (missing), the default `test` echo, empty keywords, and no install script or dependencies.
- It is a single version, created 2025-07-03 by a new account, with no README.
- No payload is present in the artifact. It is a **name-squat / dependency-confusion placeholder**, flagged by name/account, not by code.
- No static or `--deps` signal is possible without risking false alarms on empty packages. Treat as a "not detectable from content" case in the eval.

## (c) pypi xoloeduccelifz 0.0.0 (`high_entropy_blob`)

- `xoloeduccelifz/__init__.py:1` is one line of 79 KB. It imports `base64`, then `exec`s `b64decode(<79,268-char blob>)`, **on import** of the package (wheel, no setup.py hooks).
- **Layer 1** (59 KB, 5 lines) is a "PyObfuscate"-style stub:
  - a `lambda` replaces `__PYO__NNNN` tokens with single letters;
  - `exec` of the de-tokenized `import marshal as m, base64 as b`;
  - `exec(m.loads(b.b85decode(<58 KB>)))`;
  - everything is inside `try/except` that prints a fake "[PYO] Error in source script".
- **Layer 2** is a 46.7 KB **marshalled Python code object** (first byte 0xe3, CPython bytecode). Its readable strings are only `eval`, `compile`, `exec`, `b64decode`, `str.encode`, `isinstance`, `range`, `__PYO__obfuscated` and underscore-only identifiers. So it is another **runtime decryptor**: a byte loop, then base64, then `compile` and `exec` of a further encrypted stage.
- No URLs, hosts or stealer strings are visible at that depth. The real payload is only revealed at run time.
- The static signals available are: `exec` of decoded data at module level, a 79 KB single-line `__init__.py`, the marshal + b85 + exec chain, and `0.0.0` as the only version.
- Suggested hard fact: **`exec`/`eval` whose argument is `b64decode`/`b85decode`/`marshal.loads` of a blob over 10 KB, at module level in `__init__.py`**. Today only `high_entropy_blob` fires; `eval_decoded` apparently doesn't match the `import base64 as b` + `b.b64decode` alias form.

## (d) npm redirect-thzyis 1.0.0 (Beamglea redirect kit)

- `beamglea.js:1-7`: the function `processAndRedirect()` sets:
  - `email` to a hardcoded victim address (line 2, `<email>`);
  - `urlPath` to a hardcoded **attacker domain** URL (line 3, `<url>`, .com);
  - `finalUrl = urlPath + "#" + email` (line 4), so the victim's e-mail goes into the **URL fragment (hash)**, which is never sent to the server in the request but is readable by the phishing page's JS;
  - **`window.location.href = finalUrl`** (line 5).

  It is called at top level (line 7). There are no URL params, no `atob`, and no reading of the current location.
- `beamglea_template.js` is the same code with placeholder strings.
- `redirect_generator.py` (165 lines, functions `run_cmd`, `npm_logged_in`, `generate_random_package_name`, `load_template`, `bump_version`):
  - fills the template with an e-mail and a redirect URL (line 82);
  - gives the package a random 6-character name suffix (line 56);
  - bumps the version (lines 68–70);
  - checks the npm login and runs `npm publish` via `subprocess.run` (lines 25, 42);
  - writes `output/<COMPANY> PROJECT nnnnn.html` (line 161).
- The two `output/*.html` files (368 bytes each) only load the published script from **unpkg** (line 141 builds the unpkg URL).
- `install.bat` only installs Node.js and Python from the official sites (nodejs.org / python.org) and sets PATH.
- So **npm/unpkg is used as free hosting** for a phishing redirect. Nothing runs on `npm install`.
- Possible signal: a top-level `window.location.href =` an external URL plus an `@`-address constant, in a package with no repository. This is browser-only code, so it's a low-severity warn rather than a hard fact.

## (e) ui-styles-pkg (dependency of typescript-vue-apollo-smart-ops 3.0.1)

- It is **not in the dataset**: no entry in `cases.json` / `cases-full2.json`, and no path or file containing `ui-styles` anywhere in the DataDog samples tree.
- `npm view ui-styles-pkg` returns **E404** (removed from the registry), and OSV has no record.
- So static-full2 cannot route it, and `--deps` cannot inspect it today, because the registry no longer serves it.
- In a live run at publish time, `--deps`/youngAdditions would have seen a newly added young dependency. In the backtest the carrier `typescript-vue-apollo-smart-ops` itself stays undetectable: its `index.js` is 3 lines with one `console.log`.
- Possible signal: "only dependency was unpublished/404" (a dependency the registry no longer serves usually means security removal). That is cheap, and safe for benign packages because they rarely have a missing dependency.
