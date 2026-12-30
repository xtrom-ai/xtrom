// Inline Python (`python3 -c …`, `python3 - <<'EOF'`) that only computes, and reads or edits files. A list of what is
// allowed: anything else waits for a person. Mirrors xtrom_sdk/local/inline_python.py and
// xtrom-sdk-ts/src/local/inline-python.ts, except that a script with characters that Python could read as other ones
// is never on the list here.
package main

import (
	"regexp"
	"strings"
)

const (
	pyModules = `(?:json|re|collections|math|datetime|itertools|statistics|csv|textwrap|random|string|decimal|fractions|html` +
		`|unicodedata|pathlib|difflib|hashlib|base64|time|io|glob)`
	pyName  = `[A-Za-z][A-Za-z0-9_]*`
	pyMod   = `(?:` + pyModules + `|sys)(?:[ \t]+as[ \t]+` + pyName + `)?`
	pyThing = pyName + `(?:[ \t]+as[ \t]+` + pyName + `)?`
)

var (
	pyImportRx = regexp.MustCompile(`^[ \t]*(?:import[ \t]+` + pyMod + `(?:[ \t]*,[ \t]*` + pyMod + `)*` +
		`|from[ \t]+(?:` + pyModules + `|collections\.abc)[ \t]+import[ \t]+(` + pyThing + `(?:[ \t]*,[ \t]*` + pyThing + `)*))[ \t]*(?:([;#])|$)`)
	pyJoinRx    = regexp.MustCompile(`\\\r?\n`)
	pySysAsRx   = regexp.MustCompile(`\bsys[ \t]+as\b`)
	pySysOkRx   = regexp.MustCompile(`\bsys\.(?:argv|stdin|stdout|stderr|exit|version|version_info|maxsize)\b`)
	pyMainRx    = regexp.MustCompile(`\b__name__\b`)
	pyCompileRx = regexp.MustCompile(`\bcompile\b`)
	pyReDotRx   = regexp.MustCompile(`\bre\.$`)
	pyReachesRx = regexp.MustCompile(
		// Python's internals, private names, frames and code objects.
		`__|\.[ \t\n\f\v]*_|\.[ \t\n\f\v]*(?:f|tb|gi|cr|ag|co)_|\bmro\b|\bFormatter\b|coding[ \t]*[:=]` +
			// Modules that reach the system, however they are got at (`pathlib.os`, `from glob import os`).
			`|\b(?:os|sys|import|posix|nt|posixpath|ntpath|subprocess|shutil|socket|ctypes|importlib|builtins|types|inspect` +
			`|pickle|marshal|operator|codecs|runpy|pkgutil|zipimport|multiprocessing|asyncio|pty|webbrowser|tempfile` +
			`|gc|copyreg|linecache|bltns)\b` +
			// Code made at run time, or reflection.
			`|\b(?:exec|eval|getattr|setattr|delattr|globals|locals|vars|breakpoint|help)\b` +
			`|\b(?:Function|Method|Code|Module)Type\b` +
			`|\b(?:unlink|rmdir|rmtree|chmod|lchmod|symlink_to|hardlink_to|link_to)\b`)
	// What a shell would replace before Python sees it.
	pyShellRx = regexp.MustCompile("`|\\$[A-Za-z0-9_{(@*#?!$-]")
)

// plainRune: a character Python never reads as another one (it reads ﹍ or 𝐨 as the plain letters).
func plainRune(r rune) bool {
	return r < 0x80 || (r >= 0xC0 && r <= 0xFF) || strings.ContainsRune("—–‘’“”→←✓✗•·≥≤°€£", r)
}

// onlyEditsFiles: whether the script only computes and works on files. verbatim: the shell passes it on unchanged.
func onlyEditsFiles(source string, verbatim bool) bool {
	if !verbatim && pyShellRx.MatchString(source) {
		return false
	}
	for _, r := range source {
		if !plainRune(r) {
			return false
		}
	}
	code := strings.ReplaceAll(pyJoinRx.ReplaceAllString(source, ""), "\r", "\n")
	if pySysAsRx.MatchString(code) {
		return false
	}
	lines := strings.Split(code, "\n")
	for i, line := range lines {
		m := pyImportRx.FindStringSubmatchIndex(line)
		if m == nil {
			continue
		}
		names, rest := "", ""
		if m[2] >= 0 {
			names = line[m[2]:m[3]]
		}
		if m[4] >= 0 {
			rest = line[m[4]:]
		}
		lines[i] = names + rest
	}
	code = pySysOkRx.ReplaceAllString(strings.Join(lines, "\n"), "name")
	code = pyMainRx.ReplaceAllString(code, "name")
	if pyReachesRx.MatchString(code) {
		return false
	}
	for _, m := range pyCompileRx.FindAllStringIndex(code, -1) {
		if !pyReDotRx.MatchString(code[max(0, m[0]-4):m[0]]) {
			return false
		}
	}
	return true
}
