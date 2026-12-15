package hook

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// commandSpec defines the allowlist policy, argument validator, and optional
// rewriter for a single command.
type commandSpec struct {
	filter   bool
	flags    *flagSpec
	validate func(call *syntax.CallExpr, words []string, env map[string]string) Decision
	rawCall  bool
	rewrite  func(
		call *syntax.CallExpr,
		env map[string]string,
		insert func(syntax.Pos, string),
	)
}

var (
	radixCheck    = oneOf("d", "o", "x")
	demangleCheck = oneOf(
		"none", "auto", "gnu-v3", "java", "gnat", "dlang", "rust",
	)
	nmFormatCheck = oneOf("bsd", "sysv", "posix", "just-symbols")
	getMethod     = oneOf("GET")
)

var (
	disallowedFindFlags = flagSet(
		"-exec -execdir -ok -okdir -delete -fprint -fprint0 -fprintf -fls",
	)
	allowedGitSubcommands = flagSet(
		"diff grep ls-files ls-remote remote show status log",
	)
	disallowedGitGrepFlags = flagSet("--textconv")
	disallowedGitLogFlags  = flagSet("--ext-diff --textconv")
)

var (
	statFlags = &flagSpec{
		boolFlags: flagSet(
			"-L --dereference -f --file-system -t --terse",
		),
		valueFlags: map[string]valueFlag{
			"-c":       {separate: true, check: nonEmpty},
			"-Lc":      {separate: true, check: nonEmpty},
			"--format": {separate: true, equals: true, check: nonEmpty},
			"--printf": {separate: true, equals: true, check: nonEmpty},
		},
		flagsFirst: true,
		operands:   validFileOperands,
	}

	stringsFlags = &flagSpec{
		boolFlags: flagSet("-a --all"),
		valueFlags: map[string]valueFlag{
			"-t": {separate: true, check: radixCheck},
			"-n": {separate: true, check: uint16NonZero},
		},
		flagsFirst:   true,
		rejectAtFile: true,
		operands:     validFileOperands,
	}

	readelfFlags = &flagSpec{
		boolFlags: flagSet("-wN -W --wide"),
		modeFlags: flagSet(
			"-Ws -sW -s --syms --symbols --dyn-syms -d --dynamic",
		),
		flagsFirst:   true,
		rejectAtFile: true,
		operands:     validFileOperands,
	}

	manFlags = &flagSpec{
		boolFlags: flagSet(
			"-a --all -d --debug -D --default -f --whatis " +
				"-k --apropos -K --global-apropos -w --where " +
				"--path --location -W --where-cat --location-cat " +
				"-i --ignore-case -I --match-case -u --update " +
				"--regex --wildcard --names-only --no-subpages " +
				"--no-hyphenation --nh --no-justification --nj " +
				"-7 --ascii -? --help --usage -V --version",
		),
		operands: validManOperands,
	}

	nmFlags = &flagSpec{
		boolFlags: flagSet(
			"-a --debug-syms -A --print-file-name -B -C " +
				"--demangle --no-demangle --recurse-limit " +
				"--no-recurse-limit -D --dynamic -g --extern-only " +
				"-j --just-symbols -l --line-numbers -n --numeric-sort " +
				"-o -p --no-sort -P --portability -r --reverse-sort " +
				"-S --print-size -s --print-armap --quiet --size-sort " +
				"--special-syms --synthetic -u --undefined-only " +
				"-U --defined-only -W --no-weak " +
				"--without-symbol-versions -h --help -V --version",
		),
		valueFlags: map[string]valueFlag{
			"-f":         {separate: true, check: nmFormatCheck},
			"--format":   {equals: true, check: nmFormatCheck},
			"-t":         {separate: true, check: radixCheck},
			"--radix":    {equals: true, check: radixCheck},
			"--demangle": {equals: true, check: demangleCheck},
		},
		rejectAtFile: true,
		operands:     validFileOperands,
	}

	objdumpFlags = &flagSpec{
		boolFlags: flagSet(
			"-a --archive-headers -f --file-headers " +
				"-p --private-headers -h --section-headers --headers " +
				"-x --all-headers -d --disassemble " +
				"-D --disassemble-all -S --source -s --full-contents " +
				"-g --debugging -e --debugging-tags -G --stabs " +
				"-t --syms -T --dynamic-syms -r --reloc " +
				"-R --dynamic-reloc -v --version -i --info " +
				"-H --help -l --line-numbers -F --file-offsets " +
				"-C --demangle --recurse-limit --no-recurse-limit " +
				"-w --wide -z --disassemble-zeroes --no-addresses " +
				"--prefix-addresses --show-raw-insn " +
				"--no-show-raw-insn --show-all-symbols " +
				"--special-syms --inlines",
		),
		valueFlags: map[string]valueFlag{
			"-j": {separate: true, attached: true, check: nonEmpty},
			"--section": {
				separate: true, equals: true, check: nonEmpty,
			},
			"-M": {separate: true, attached: true, check: nonEmpty},
			"--disassembler-options": {
				separate: true, equals: true, check: nonEmpty,
			},
			"--disassemble":   {equals: true, check: nonEmpty},
			"--demangle":      {equals: true, check: demangleCheck},
			"--insn-width":    {equals: true, check: nonEmpty},
			"--start-address": {equals: true, check: nonEmpty},
			"--stop-address":  {equals: true, check: nonEmpty},
			"--adjust-vma":    {equals: true, check: nonEmpty},
		},
		rejectAtFile: true,
		operands:     validFileOperands,
	}

	ghAPIFlags = &flagSpec{
		boolFlags: flagSet(
			"-i --include --paginate --slurp --silent --verbose",
		),
		valueFlags: map[string]valueFlag{
			"-q":       {separate: true, attached: true, check: nonEmpty},
			"--jq":     {separate: true, equals: true, check: nonEmpty},
			"-X":       {separate: true, attached: true, check: getMethod},
			"--method": {separate: true, equals: true, check: getMethod},
			"-H":       {separate: true, attached: true, check: nonEmpty},
			"--header": {separate: true, equals: true, check: nonEmpty},
			"--cache":  {separate: true, equals: true, check: nonEmpty},
		},
		operands: validGhAPIEndpoints,
	}
)

// commandSpecs is the single source of truth for allowed commands, pipeline
// filters, argument validators, and command rewriters.
var commandSpecs = map[string]commandSpec{
	"cat":           {filter: true},
	"cd":            {},
	"command":       {validate: validateCommandLookup},
	"cut":           {filter: true},
	"diff":          {filter: true},
	"echo":          {},
	"false":         {},
	"find":          {validate: validateFind},
	"gh":            {validate: validateGh},
	"git":           {validate: validateGit, rewrite: rewriteGit},
	"go":            {},
	"gofmt":         {},
	"golangci-lint": {},
	"govulncheck":   {},
	"grep":          {filter: true},
	"head":          {filter: true},
	"jq":            {filter: true},
	"ls":            {},
	"man":           {validate: validateMan},
	"meson":         {},
	"ninja":         {},
	"nl":            {filter: true},
	"nm":            {flags: nmFlags},
	"objdump":       {flags: objdumpFlags},
	"printf":        {validate: validatePrintf},
	"pwd":           {},
	"readelf":       {flags: readelfFlags, rewrite: rewriteReadelf},
	"rg":            {filter: true, validate: validateRg},
	"sed":           {filter: true, validate: validateSed, rewrite: rewriteSed},
	"set":           {validate: validateSet},
	"sha1sum":       {},
	"sort":          {filter: true},
	"stat":          {flags: statFlags},
	"strings":       {flags: stringsFlags, rewrite: rewriteStrings},
	"tail":          {filter: true},
	"tar":           {validate: validateTar, rewrite: rewriteTar},
	"tee":           {filter: true},
	"test":          {validate: validateTestCall, rawCall: true},
	"true":          {},
	"uniq":          {filter: true},
	"wc":            {filter: true},
}

func rewriteGit(
	call *syntax.CallExpr,
	env map[string]string,
	insert func(syntax.Pos, string),
) {
	words, ok := extractStaticWords(call.Args, env)
	if !ok {
		return
	}
	index, ok := gitSubcommandIndex(words)
	if !ok {
		return
	}
	insert(call.Args[index].Pos(), "-c core.fsmonitor=false ")
	arg := index + 1
	if words[index] == "ls-files" && arg < len(words) && words[arg] != "--" {
		insert(call.Args[arg].Pos(), "-- ")
	}
}

func rewriteTar(
	call *syntax.CallExpr,
	_ map[string]string,
	insert func(syntax.Pos, string),
) {
	if len(call.Args) == 0 {
		return
	}
	insert(call.Args[0].Pos(), "TAR_OPTIONS='' ")
}

func rewriteStrings(
	call *syntax.CallExpr,
	env map[string]string,
	insert func(syntax.Pos, string),
) {
	if len(call.Args) < 2 {
		return
	}
	first, _ := extractStaticWord(call.Args[1], env)
	if first != "-a" && first != "--all" {
		insert(call.Args[1].Pos(), "-a ")
	}
}

func rewriteReadelf(
	call *syntax.CallExpr,
	env map[string]string,
	insert func(syntax.Pos, string),
) {
	if len(call.Args) < 2 {
		return
	}
	first, _ := extractStaticWord(call.Args[1], env)
	if first != "-wN" {
		insert(call.Args[1].Pos(), "-wN ")
	}
}

func rewriteSed(
	call *syntax.CallExpr,
	env map[string]string,
	insert func(syntax.Pos, string),
) {
	if len(call.Args) < 2 {
		return
	}
	words, ok := extractStaticWords(call.Args, env)
	if !ok || hasSedSandbox(words[1:]) {
		return
	}
	insert(call.Args[1].Pos(), "--sandbox ")
}

// validateCommandLookup allows `command -v <name>` and `command -V <name>`
// with a single safe command name.
func validateCommandLookup(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	if len(words) != 3 || (words[1] != "-v" && words[1] != "-V") {
		return Prompt("")
	}
	name := words[2]
	if name == "" || strings.HasPrefix(name, "-") ||
		strings.ContainsAny(name, " *?[{~\t\r\n") {
		return Prompt("")
	}
	return Allow()
}

// validateFind verifies that find invocations do not include execution,
// deletion, or file-writing predicates.
func validateFind(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	for _, word := range words[1:] {
		if disallowedFindFlags[word] {
			return Prompt("")
		}
	}
	return Allow()
}

// validateGh allows read-only `gh api` GET requests against relative GitHub
// REST API paths.
func validateGh(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	if len(words) < 3 || words[1] != "api" {
		return Prompt("")
	}
	return ghAPIFlags.validate(words[2:])
}

// validGhAPIEndpoints verifies that `gh api` targets a single relative REST
// API endpoint without scheme, host override, graphql, or path traversal.
func validGhAPIEndpoints(operands []string) bool {
	if len(operands) != 1 {
		return false
	}
	endpoint := operands[0]
	if endpoint == "" ||
		strings.Contains(endpoint, "://") ||
		strings.HasPrefix(endpoint, "//") ||
		strings.ContainsAny(endpoint, " \t\r\n\\") {
		return false
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" ||
		parsed.User != nil {
		return false
	}
	cleanPath := strings.TrimPrefix(parsed.Path, "/")
	if cleanPath == "" || cleanPath == "graphql" ||
		strings.HasPrefix(cleanPath, "graphql/") {
		return false
	}
	for segment := range strings.SplitSeq(cleanPath, "/") {
		if segment == ".." {
			return false
		}
	}
	return true
}

// validateRg ensures ripgrep invocations do not execute preprocessors via
// --pre flags.
func validateRg(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	for _, word := range words[1:] {
		if word == "--pre" || strings.HasPrefix(word, "--pre=") {
			return Prompt("")
		}
	}
	return Allow()
}

// hasSedSandbox reports whether --sandbox appears as an option before -- or
// the first positional argument.
func hasSedSandbox(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			return false
		}
		if arg == "--sandbox" {
			return true
		}
		switch arg {
		case "-e", "--expression", "-f", "--file", "-l", "--line-length":
			i++
		}
	}
	return false
}

// validateSed rejects in-place editing flags (-i / --in-place) while allowing
// read-only sed invocations (which rewriteSed ensures run with --sandbox).
func validateSed(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	args := words[1:]
	if len(args) == 0 {
		return Prompt("")
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") {
			break
		}
		if arg == "--in-place" || strings.HasPrefix(arg, "--in-place=") {
			return Prompt("")
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") &&
			len(arg) >= 2 && hasSedInPlaceShortFlag(arg[1:]) {
			return Prompt("")
		}
		switch arg {
		case "-e", "--expression", "-f", "--file", "-l", "--line-length":
			i++
		}
	}
	return Allow()
}

// hasSedInPlaceShortFlag reports whether a clustered short-option string
// invokes sed's -i flag before any option that consumes the remainder of the
// token as its argument (-e, -f, -l).
func hasSedInPlaceShortFlag(cluster string) bool {
	for i := 0; i < len(cluster); i++ {
		switch cluster[i] {
		case 'i':
			return true
		case 'e', 'f', 'l':
			return false
		}
	}
	return false
}

func gitSubcommandIndex(words []string) (int, bool) {
	index := 1
	for index < len(words) && words[index] == "-C" {
		if index+1 >= len(words) || words[index+1] == "" ||
			strings.ContainsAny(words[index+1], "*?[]{}~") {
			return 0, false
		}
		index += 2
	}
	return index, index < len(words)
}

// validateGit ensures git invocations only run permitted read-only subcommands.
func validateGit(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	index, ok := gitSubcommandIndex(words)
	if !ok {
		return Prompt("")
	}
	subcmd := words[index]
	args := words[index+1:]
	if !allowedGitSubcommands[subcmd] {
		return Prompt("")
	}
	switch subcmd {
	case "grep":
		return validateGitGrep(args)
	case "log":
		return validateGitLog(args)
	case "ls-remote":
		return validateGitLsRemote(args)
	case "remote":
		if len(args) != 0 &&
			!slices.Equal(args, []string{"-v"}) &&
			!slices.Equal(args, []string{"--verbose"}) {
			return Prompt("")
		}
	case "ls-files":
		if len(args) > 0 && args[0] != "--" {
			for _, pathspec := range args {
				if strings.HasPrefix(pathspec, "-") {
					return Prompt("")
				}
			}
		}
	}
	return Allow()
}

func validateGitLsRemote(args []string) Decision {
	if len(args) == 0 || !strings.HasPrefix(args[0], "https://") ||
		strings.ContainsAny(args[0], "*?[]{} \t\r\n") {
		return Prompt("")
	}
	remote, err := url.Parse(args[0])
	if err != nil || remote.Hostname() == "" || remote.User != nil {
		return Prompt("")
	}
	for _, ref := range args[1:] {
		if ref == "" || strings.HasPrefix(ref, "-") ||
			strings.ContainsAny(ref, "*?[]{}~ \t\r\n") {
			return Prompt("")
		}
	}
	return Allow()
}

// validateGitLog verifies git log invocations do not execute external diff or
// text conversion drivers.
func validateGitLog(words []string) Decision {
	for _, word := range words {
		if disallowedGitLogFlags[word] {
			return Prompt("")
		}
	}
	return Allow()
}

// validateGitGrep verifies git grep invocations do not launch pagers or
// external converters.
func validateGitGrep(words []string) Decision {
	for _, word := range words {
		if disallowedGitGrepFlags[word] ||
			word == "-O" ||
			word == "--open-files-in-pager" ||
			strings.HasPrefix(word, "-O") ||
			strings.HasPrefix(word, "--open-files-in-pager=") {
			return Prompt("")
		}
	}
	return Allow()
}

// validatePrintf allows printf with a literal format string containing only %%
// and %s specifiers.
func validatePrintf(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	if len(words) < 2 {
		return Prompt("")
	}
	format := words[1]
	if strings.HasPrefix(format, "-") || strings.ContainsAny(format, "*?[{~") {
		return Prompt("")
	}
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		if i == len(format) || (format[i] != '%' && format[i] != 's') {
			return Prompt("")
		}
	}
	return Allow()
}

// validateSet allows only `set -- ...` positional parameter assignment.
func validateSet(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	if len(words) < 2 || words[1] != "--" {
		return Prompt("")
	}
	return Allow()
}

// validateTar allows read-only gzip archive listing and stdout extraction.
func validateTar(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	switch {
	case len(words) == 3 && words[1] == "-tzf":
	case len(words) == 4 && words[1] == "-xOzf":
	default:
		return Prompt("")
	}
	if !validFileOperands(words[2:]) {
		return Prompt("")
	}
	return Allow()
}

// validateTestCall handles both `test $? <op> <n>` exit-status comparisons and
// static unary file predicate tests.
func validateTestCall(
	call *syntax.CallExpr,
	_ []string,
	env map[string]string,
) Decision {
	if checkTestExitStatus(call.Args[1:], env).IsAllowed() {
		return Allow()
	}
	words, ok := extractStaticWords(call.Args, env)
	if !ok {
		return Prompt("")
	}
	args := words[1:]
	if len(args) == 3 && args[0] == "!" && validFileOperands(args[2:]) {
		args = args[1:]
	}
	if len(args) != 2 {
		return Prompt("")
	}
	switch args[0] {
	case "-d", "-e", "-f", "-L", "-r", "-s", "-w", "-x":
		return Allow()
	default:
		return Prompt("")
	}
}

// checkTestExitStatus validates `test $? <op> <n>` (and `test ! $? <op> <n>`)
// integer exit status comparisons.
func checkTestExitStatus(args []*syntax.Word, env map[string]string) Decision {
	if len(args) == 4 {
		op, ok := extractStaticWord(args[0], env)
		if !ok || op != "!" {
			return Prompt("")
		}
		args = args[1:]
	}
	if len(args) != 3 || !isExitStatusParam(args[0]) {
		return Prompt("")
	}
	op, ok := extractStaticWord(args[1], env)
	if !ok {
		return Prompt("")
	}
	switch op {
	case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
	default:
		return Prompt("")
	}
	rhs, ok := extractStaticWord(args[2], env)
	if !ok {
		return Prompt("")
	}
	if _, err := strconv.ParseUint(rhs, 10, 8); err != nil {
		return Prompt("")
	}
	return Allow()
}

// isSectionArg verifies if an argument matches a standard man section.
func isSectionArg(arg string) bool {
	if len(arg) == 0 || len(arg) > 3 {
		return false
	}
	first := arg[0]
	if first < '1' || first > '9' {
		return false
	}
	for i := 1; i < len(arg); i++ {
		ch := arg[i]
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') {
			return false
		}
	}
	return true
}

// validManOperands verifies that man positional arguments include at least one
// non-section page name without path separators.
func validManOperands(operands []string) bool {
	hasTarget := false
	for _, word := range operands {
		if isSectionArg(word) {
			continue
		}
		if strings.Contains(word, "/") || strings.Contains(word, `\`) {
			return false
		}
		hasTarget = true
	}
	return hasTarget
}

// validateMan verifies man arguments against an allowlist of flags, sections,
// and safe page names, including the `man -P cat [section] <page>` form.
func validateMan(
	_ *syntax.CallExpr,
	words []string,
	_ map[string]string,
) Decision {
	args := words[1:]
	if len(args) >= 2 && args[0] == "-P" && args[1] == "cat" {
		pages := args[2:]
		if len(pages) == 2 && isSectionArg(pages[0]) {
			pages = pages[1:]
		}
		if len(pages) != 1 || !validFileOperands(pages) ||
			strings.Contains(pages[0], "/") || isSectionArg(pages[0]) {
			return Prompt("")
		}
		return Allow()
	}
	return manFlags.validate(args)
}
