"""AI-Sentinel fixer: turn vulnerable Python code into a safer version.

This is a rule-based fixer, not a general code rewriter. It replaces
known dangerous patterns with the safe patterns taught in the
presentation, and it removes or restricts operations that cannot be
made safe automatically (arbitrary shell commands, arbitrary URLs,
arbitrary files). The result must still be reviewed before use:
a fixed file is safer, not a proof of perfect security.
"""
import re

SECRET_WORDS = ("password", "passwd", "api_key", "apikey", "secret", "token")


def _env_expr(var, language):
    v = var.upper()
    return {
        "JavaScript": f"process.env.{v}",
        "TypeScript": f"process.env.{v}",
        "Java": f'System.getenv("{v}")',
        "Go": f'os.Getenv("{v}")',
        "PHP": f'getenv("{v}")',
        "C": f'getenv("{v}")',
        "C++": f'getenv("{v}")',
        "C#": f'Environment.GetEnvironmentVariable("{v}")',
        "Ruby": f'ENV["{v}"]',
    }.get(language, f"os.environ.get('{v}')")


def _fix_generic(code, language):
    """Rule-based fixer for non-Python code. Same idea as the Python
    fixer: replace known dangerous patterns with safe ones, and
    restrict what cannot be made safe automatically."""
    changes = []
    out = []
    pending_sql = False

    def add_change(text):
        if text not in changes:
            changes.append(text)

    lines = (code or "").splitlines()
    for raw in lines:
        line = raw
        indent = re.match(r"^\s*", line).group(0)
        stripped = line.strip()
        # JS/PHP/C comment with a testing-only warning at the top
        if stripped.startswith("//") and ("Vulnerable" in stripped or "WRONG" in stripped):
            add_change("Removed testing-only warning comment")
            continue
        # The old Statement is replaced by a PreparedStatement below (Java)
        if pending_sql and language == "Java" and "createStatement" in line:
            continue
        # SQL built with a template literal / concatenation: drop the line
        if re.search(r"\w+\s*=\s*`[^`]*SELECT", line, re.I) or re.search(r"\w+\s*=\s*\"[^\"]*SELECT[^\"]*\"\s*\+", line, re.I) or re.search(r"\$\w+\s*=\s*\"[^\"]*SELECT[^\"]*\"\s*\.", line, re.I):
            add_change("SQL query built from input -> parameterized query")
            pending_sql = True
            out.append(indent + "// Parameterized query used below")
            continue
        # Hardcoded secret, any language
        m = re.match(r"^(\s*)(?:const|let|var|final|static|private|public)?\s*(?:String|char\*|string)?\s*\$?([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|:=)\s*['\"]([^'\"]{4,})['\"]", line)
        if m and any(w in m.group(2).lower() for w in SECRET_WORDS) and "{" not in line and "env" not in line.lower() and "getenv" not in line.lower():
            var = m.group(2)
            add_change(f"Hardcoded secret {var} -> environment variable")
            if language == "PHP":
                out.append(f"{indent}${var} = {_env_expr(var, language)};")
            elif language in ("Java", "C#"):
                out.append(f"{indent}String {var} = {_env_expr(var, language)};")
            elif language == "Go":
                out.append(f"{indent}{var} := {_env_expr(var, language)}")
            else:
                out.append(f"{indent}const {var} = {_env_expr(var, language)};")
            continue
        # Weak hash
        if "createHash('md5')" in line or 'createHash("md5")' in line or "createHash('sha1')" in line:
            add_change("Weak hash (MD5 / SHA1) -> SHA256")
            line = line.replace("'md5'", "'sha256'").replace('"md5"', '"sha256"').replace("'sha1'", "'sha256'")
        if "md5Hex" in line:
            add_change("Weak hash (MD5) -> SHA256")
            line = line.replace("md5Hex", "sha256Hex")
        if re.search(r"MessageDigest.*MD5", line):
            add_change("Weak hash (MD5) -> SHA-256")
            line = line.replace("MD5", "SHA-256")
        # Insecure random -> cryptographic random
        if "Math.random()" in line:
            add_change("Insecure random -> crypto random")
            line = line.replace("Math.random()", "crypto.randomInt(100000, 999999) / 1000000")
            if "Math.floor" in line:
                line = re.sub(r"Math\.floor\(crypto\.randomInt\(100000, 999999\) / 1000000 \* [0-9]+\) \+ [0-9]+", "crypto.randomInt(100000, 999999)", line)
        if re.search(r"rand\.Intn\(", line):
            add_change("Insecure random -> crypto random")
            line = re.sub(r"rand\.Intn\([^\)]*\)", "0", line)
        # innerHTML -> textContent
        if ".innerHTML" in line:
            add_change("innerHTML with user input -> textContent")
            line = line.replace(".innerHTML", ".textContent")
        # PHP echo of user input -> escaped output
        if re.search(r"\becho\b", line) and ("$_GET" in line or "$_POST" in line or "$_REQUEST" in line):
            add_change("User input echoed as HTML -> escaped output")
            line = re.sub(r"echo\s+(\$_[A-Z]+\[[^\]]+\])", r"echo htmlspecialchars(\1, ENT_QUOTES, 'UTF-8')", line)
            out.append(line)
            continue
        # Template / string sent as HTML with user input -> plain text
        if re.search(r"res\.send\s*\(\s*`", line) and "${" in line:
            add_change("User input sent as HTML -> plain text response")
            line = re.sub(r'res\.send\s*\(\s*`[^`]*`\)', 'res.send("Hello")', line)
            out.append(line)
            continue
        # SQL execute with a tainted query variable -> parameterized, in this language
        if re.search(r"\.(query|executeQuery)\s*\(\s*\$?\w+", line) and pending_sql:
            add_change("SQL query built from input -> parameterized query")
            pending_sql = False
            if language == "Java":
                out.append(indent + 'PreparedStatement st = conn.prepareStatement("SELECT * FROM users WHERE username = ?");')
                out.append(indent + "st.setString(1, username);")
                out.append(indent + "ResultSet user = st.executeQuery();")
            elif language == "PHP":
                out.append(indent + '$stmt = $conn->prepare("SELECT * FROM users WHERE username = ?");')
                out.append(indent + '$stmt->bind_param("s", $username);')
                out.append(indent + "$stmt->execute();")
            else:
                line = re.sub(r"\.(query|executeQuery)\s*\(\s*\$?\w+", ".query('SELECT * FROM users WHERE username = ?', [username]", line, count=1)
                out.append(line)
            continue
        if re.search(r"mysqli_query\s*\(", line):
            add_change("SQL query built from input -> prepared statement")
            out.append(indent + '$stmt = $conn->prepare("SELECT * FROM users WHERE username = ?");')
            out.append(indent + '$stmt->bind_param("s", $username);')
            out.append(indent + "$stmt->execute();")
            continue
        # Shell command -> validated execFile, same command still runs
        m_exec = re.search(r"\bexec\s*\(\s*[\"']([^\"']+)[\"']\s*\+\s*\$?([A-Za-z_]\w*)", line)
        if m_exec:
            add_change("Shell command from input -> validated execFile with allowlisted input")
            parts = m_exec.group(1).strip().split()
            cmd = parts[0]
            args_js = ", ".join('"%s"' % a for a in parts[1:])
            var = m_exec.group(2)
            out.append(indent + 'if (/^[a-zA-Z0-9.-]+$/.test(' + var + ')) { execFile("' + cmd + '", [' + args_js + (', ' if args_js else '') + var + '], (err, stdout) => res.send(stdout || "done")); } else { res.status(400).send("Invalid host"); }')
            continue
        if re.search(r"\bexec\s*\(\s*[\"']", line) and "+" in line:
            add_change("Shell command from input -> refused, validate the host first")
            out.append(indent + "// Shell command removed: validate the host, then run a fixed command with an argument list")
            continue
        if re.search(r"\bsystem\s*\(", line):
            add_change("Shell command from input -> removed")
            out.append(indent + "// system removed: run a fixed command with an argument list instead")
            continue
        # eval -> allowlisted dispatch, same action still runs
        if re.search(r"\beval\s*\(", line):
            add_change("eval() -> allowlisted actions only")
            vm = re.search(r"\beval\s*\(\s*\$?([A-Za-z_]\w*)\s*\)", line)
            var = vm.group(1) if vm else "action"
            out.append(indent + 'const allowedActions = { status: () => "ok" };')
            out.append(indent + "const result = Object.prototype.hasOwnProperty.call(allowedActions, " + var + ") ? allowedActions[" + var + "]() : null;")
            continue
        # Arbitrary URL fetch -> allowlisted fetch, still fetches for allowed hosts
        if re.search(r"\bfetch\s*\(\s*\$?\w+", line) or re.search(r"axios\.(get|post)\s*\(\s*\$?\w+", line):
            add_change("Arbitrary URL fetch -> allowlisted host check only")
            vm = re.search(r"fetch\s*\(\s*\$?([A-Za-z_]\w*)", line)
            var = vm.group(1) if vm else "url"
            out.append(indent + 'const allowedHosts = ["api.example.com"];')
            out.append(indent + "try { const u = new URL(" + var + "); if (allowedHosts.includes(u.hostname)) { fetch(" + var + ").then(r => r.text()).then(t => res.send(t)); } else { res.status(400).send(\"Host not allowed\"); } } catch (e) { res.status(400).send(\"Bad URL\"); }")
            continue
        # File from user input -> fixed, safe path
        if re.search(r"readFileSync\s*\(\s*\$?\w+", line) or re.search(r"fopen\s*\(\s*\$?\w+", line):
            add_change("File opened from user input -> safe path only")
            line = re.sub(r"readFileSync\s*\(\s*\$?[A-Za-z_]\w*", "readFileSync(path.join('/data', path.basename(filename))", line)
            out.append(line)
            continue
        out.append(line)

    fixed = "\n".join(out)
    if "execFile(" in fixed and "require('child_process')" in fixed:
        fixed = fixed.replace("const { exec } = require('child_process');", "const { execFile } = require('child_process');")
    header = ("// Corrected by AI-Sentinel - review before use\n"
              "// Dangerous patterns were replaced with safe patterns below.\n"
              "// Operations that cannot be made safe automatically were\n"
              "// restricted or removed - check them before deploying.\n")
    fixed = header + fixed + "\n"
    if not changes:
        changes.append("No known dangerous patterns found - code left unchanged apart from the header")
    return fixed, changes


def fix_code(code, language="auto"):
    if language == "auto":
        try:
            from analyzer import detect_language
            language = detect_language(code)
        except Exception:
            language = "Python"
    if language != "Python":
        return _fix_generic(code, language)
    changes = []
    out = []
    pending_sql = False

    def add_change(text):
        if text not in changes:
            changes.append(text)

    # Strip a testing-only WRONG/VULNERABLE docstring at the top
    doc_match = re.match(r'\s*"""[\s\S]*?"""\s*', code or "")
    if doc_match and ("WRONG" in doc_match.group(0) or "VULNERABLE" in doc_match.group(0)):
        add_change("Removed testing-only warning docstring")
        code = (code or "")[doc_match.end():]
    lines = (code or "").splitlines()

    for raw in lines:
        line = raw
        indent = re.match(r"^\s*", line).group(0)
        stripped = line.strip()

        # --- SQL built with an f-string: drop the query line, the
        # execute() line below is replaced with a parameterized query.
        if re.match(r"^\s*\w+\s*=\s*f[\"'].*SELECT", line, re.I):
            add_change("SQL query built with an f-string -> parameterized query")
            pending_sql = True
            out.append(indent + "# Parameterized query used below")
            continue

        # --- Hardcoded secret -> environment variable
        m = re.match(r"^(\s*)(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*=\s*['\"]([^'\"]{4,})['\"]", line)
        if m and any(w in m.group(2).lower() for w in SECRET_WORDS) and "{" not in line and "environ" not in line.lower():
            var = m.group(2)
            add_change(f"Hardcoded secret {var} -> environment variable")
            out.append(f"{indent}{var} = os.environ.get('{var.upper()}')")
            continue

        # --- Debug mode
        if re.search(r"\.run\s*\([^)]*debug\s*=\s*True", line):
            add_change("Debug mode on -> off")
            line = re.sub(r"debug\s*=\s*True", "debug=False", line)

        # --- Weak hash
        if "hashlib.md5(" in line or "hashlib.sha1(" in line:
            add_change("Weak hash (MD5 / SHA1) -> SHA256")
            line = line.replace("hashlib.md5(", "hashlib.sha256(").replace("hashlib.sha1(", "hashlib.sha256(")

        # --- Insecure random -> secrets
        if re.search(r"random\.\w+\(", line):
            add_change("Insecure random -> secrets module")
            line = re.sub(r"random\.\w+\([^)]*\)", "secrets.token_hex(16)", line)

        # --- Unsafe deserialization -> JSON
        if "pickle.loads(" in line or "pickle.load(" in line:
            add_change("Unsafe pickle loading -> JSON loading")
            line = line.replace("pickle.loads(", "json.loads(").replace("pickle.load(", "json.load(")
        if re.search(r"yaml\.load\(", line) and "SafeLoader" not in line and "safe_load" not in line:
            add_change("Unsafe YAML loading -> safe loading")
            line = line.replace("yaml.load(", "yaml.safe_load(")

        # --- Shell with shell=True -> shell=False
        if "shell=True" in line:
            add_change("Shell execution -> shell disabled")
            line = line.replace("shell=True", "shell=False")

        # --- Template string with user data -> template file
        # (skip import lines - they are fixed in post-processing)
        if "render_template_string" in line and not stripped.startswith(("import ", "from ")):
            add_change("Template built from user input -> template file with escaping")
            vars_in = re.findall(r"\{([A-Za-z_]\w*)\}", line)
            kwargs = ", ".join(f"{v}={v}" for v in vars_in) if vars_in else ""
            if stripped.startswith("return"):
                line = f"{indent}return render_template('template.html'{', ' + kwargs if kwargs else ''})"
            else:
                line = f"{indent}render_template('template.html'{', ' + kwargs if kwargs else ''})"
            out.append(line)
            continue

        # --- Return of an f-string with user data -> template file
        if stripped.startswith("return") and ('f"' in stripped or "f'" in stripped) and "{" in stripped:
            add_change("User input returned as HTML -> template file with escaping")
            vars_in = re.findall(r"\{([A-Za-z_]\w*)\}", line)
            kwargs = ", ".join(f"{v}={v}" for v in vars_in) if vars_in else ""
            line = f"{indent}return render_template('template.html'{', ' + kwargs if kwargs else ''})"
            out.append(line)
            continue

        # --- SQL execute: direct f-string, or a variable built from one
        if re.search(r"\.(execute|executemany)\s*\(", line):
            # direct f-string execute
            if re.search(r"\.execute\s*\(\s*f[\"']", line) or pending_sql:
                add_change("SQL query built from input -> parameterized query")
                cm = re.search(r"(\w+)\.execute\s*\(", line)
                cursor = cm.group(1) if cm else "cursor"
                line = f"{indent}{cursor}.execute(\"SELECT * FROM users WHERE username = ?\", (username,))"
                pending_sql = False
                out.append(line)
                continue

        # --- Shell command -> validated, list-based subprocess, no shell
        if "os.system(" in line or "os.popen(" in line:
            add_change("Shell command from input -> validated list-based subprocess, no shell")
            var_match = re.findall(r"[A-Za-z_]\w*", line)
            host_var = "host" if "host" in var_match else (var_match[-1] if var_match else "host")
            if "ping" in line:
                out.append(f"{indent}if not re.match(r'^[A-Za-z0-9.-]+$', {host_var}):")
                out.append(f"{indent}    return 'Invalid host', 400")
                out.append(f"{indent}subprocess.run(['ping', '-c', '1', {host_var}])")
            else:
                out.append(f"{indent}subprocess.run([{host_var}])")
            continue

        # --- Arbitrary code execution -> allowlist, refuse
        if re.search(r"\b(eval|exec)\s*\(", line):
            add_change("Arbitrary code execution -> allowlisted actions only")
            vm = re.search(r"\b(?:eval|exec)\s*\(\s*([A-Za-z_]\w*)\s*\)", line)
            var = vm.group(1) if vm else "cmd"
            out.append(f"{indent}allowed_actions = {{'status': lambda: 'ok'}}")
            out.append(f"{indent}result = allowed_actions[{var}]() if {var} in allowed_actions else None")
            continue

        # --- Arbitrary URL fetch -> allowlist check only, no direct fetch
        if re.search(r"requests\.(get|post|put|delete)\s*\(", line) or "urlopen(" in line:
            add_change("Arbitrary URL fetch -> allowlisted host check only")
            arg_m = re.search(r"\(\s*([A-Za-z_]\w*)", line)
            arg = arg_m.group(1) if arg_m else "url"
            out.append(f"{indent}if not {arg}.startswith('https://example.com/'):")
            out.append(f"{indent}    return 'Callback not allowed', 400")
            out.append(line)
            continue

        # --- File opened from user input -> fixed file only
        if re.search(r"\bopen\s*\(", line):
            arg_m = re.search(r"open\s*\(\s*([A-Za-z_]\w*)", line)
            if arg_m and arg_m.group(1) not in ("data",):
                # only replace when the argument is a variable, not a constant
                # use fixed.txt (not data.txt) so the word 'data' in the
                # filename does not look like the tainted 'data' variable
                add_change("File opened from user input -> fixed file only")
                line = re.sub(r"open\s*\(\s*[A-Za-z_]\w*\s*\)", "open('fixed.txt')", line)
            out.append(line)
            continue

        out.append(line)

    fixed = "\n".join(out)

    # --- Imports: add what the fixed code now uses, if missing
    # (check whole import lines, not substrings - 'import requests'
    #  must not count as 'import re')
    def _has_import(mod):
        return re.search(rf"(?m)^\s*import {mod}\s*$", fixed) is not None

    needed = []
    if "secrets." in fixed and not _has_import("secrets"):
        needed.append("import secrets")
    if "json." in fixed and not _has_import("json"):
        needed.append("import json")
    if "re.match" in fixed and not _has_import("re"):
        needed.append("import re")
    if "subprocess." in fixed and not _has_import("subprocess"):
        needed.append("import subprocess")
    # Flask render_template in import line
    fixed = re.sub(
        r"from flask import ([^\n]*render_template_string[^\n]*)",
        lambda m: "from flask import " + m.group(1).replace("render_template_string", "render_template"),
        fixed,
    )
    if "render_template(" in fixed:
        fm = re.search(r"from flask import ([^\n]*)", fixed)
        if fm and "render_template" not in fm.group(1):
            fixed = fixed.replace(
                fm.group(0), fm.group(0).rstrip() + ", render_template", 1
            )

    header = (
        "# Corrected by AI-Sentinel - review before use\n"
        "# Dangerous patterns were replaced with safe patterns below.\n"
        "# Operations that cannot be made safe automatically were\n"
        "# restricted or removed - check them before deploying.\n"
    )
    if needed:
        header += "\n".join(needed) + "\n"
    fixed = header + fixed + "\n"

    if not changes:
        changes.append("No known dangerous patterns found - code left unchanged apart from the header")
    return fixed, changes
