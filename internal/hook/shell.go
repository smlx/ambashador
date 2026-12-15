package hook

import (
	"maps"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Validate inspects a shell command string and determines if auto-approval is
// permissible based on command structure, AST composition, and allowlists.
func Validate(cmd string) Decision {
	if strings.TrimSpace(cmd) == "" {
		return Prompt("")
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		return Prompt("")
	}
	if len(file.Stmts) == 0 {
		return Prompt("")
	}
	for _, stmt := range file.Stmts {
		dec := checkStmt(stmt, nil)
		if !dec.IsAllowed() {
			return dec
		}
	}
	dec := Allow()
	if updated := rewriteCommand(cmd, file); updated != cmd {
		dec.UpdatedInput = map[string]string{"command": updated}
	}
	return dec
}

// rewriteCommand applies per-command rewriters across all CallExpr nodes in
// source order using byte-offset splicing to preserve surrounding formatting.
func rewriteCommand(cmd string, file *syntax.File) string {
	var result strings.Builder
	var previous uint
	insert := func(pos syntax.Pos, text string) {
		offset := pos.Offset()
		result.WriteString(cmd[previous:offset])
		result.WriteString(text)
		previous = offset
	}
	var walk func(node syntax.Node, env map[string]string)
	walk = func(node syntax.Node, env map[string]string) {
		syntax.Walk(node, func(n syntax.Node) bool {
			switch cur := n.(type) {
			case *syntax.ForClause:
				if cur == node {
					return true
				}
				iter, ok := cur.Loop.(*syntax.WordIter)
				if !ok || iter.Name == nil || len(iter.Items) == 0 {
					return false
				}
				val, ok := extractStaticWord(iter.Items[0], env)
				if !ok {
					return false
				}
				nextEnv := maps.Clone(env)
				if nextEnv == nil {
					nextEnv = map[string]string{}
				}
				nextEnv[iter.Name.Value] = val
				for _, stmt := range cur.Do {
					walk(stmt, nextEnv)
				}
				return false
			case *syntax.CallExpr:
				if len(cur.Args) == 0 {
					return false
				}
				name, _ := extractStaticWord(cur.Args[0], nil)
				if spec, ok := commandSpecs[name]; ok && spec.rewrite != nil {
					spec.rewrite(cur, env, insert)
				}
				return false
			default:
				return true
			}
		})
	}
	walk(file, nil)
	if result.Len() == 0 {
		return cmd
	}
	result.WriteString(cmd[previous:])
	return result.String()
}

// checkStmt validates a top-level shell statement and delegates execution
// inspection to command handlers.
func checkStmt(stmt *syntax.Stmt, env map[string]string) Decision {
	if !isStmtValid(stmt, env) || stmt.Cmd == nil {
		return Prompt("")
	}
	return checkCommand(stmt.Cmd, env)
}

// isStmtValid verifies statement-level constraints such as absence of
// background execution, coprocesses, negation, and invalid redirection
// placement.
func isStmtValid(stmt *syntax.Stmt, env map[string]string) bool {
	if stmt == nil || stmt.Background || stmt.Coprocess || stmt.Negated {
		return false
	}
	if !checkRedirects(stmt.Redirs, env) {
		return false
	}
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		return checkRedirectsAfterCmd(stmt.Redirs, call)
	}
	return true
}

// checkCommand dispatches evaluation based on the AST command node type.
func checkCommand(cmd syntax.Command, env map[string]string) Decision {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return checkCall(c, false, env)
	case *syntax.BinaryCmd:
		return checkBinaryCmd(c, env)
	case *syntax.ForClause:
		return checkForClause(c, env)
	default:
		return Prompt("")
	}
}

// checkForClause validates a static `for <name> in <items>; do ...; done`
// loop by unrolling the loop body against each concrete literal item binding.
func checkForClause(fc *syntax.ForClause, env map[string]string) Decision {
	if fc.Select || fc.Braces || len(fc.Do) == 0 {
		return Prompt("")
	}
	iter, ok := fc.Loop.(*syntax.WordIter)
	if !ok || iter.Name == nil || !iter.InPos.IsValid() || len(iter.Items) == 0 {
		return Prompt("")
	}
	name := iter.Name.Value
	if _, exists := env[name]; exists {
		return Prompt("")
	}
	items := make([]string, 0, len(iter.Items))
	for _, word := range iter.Items {
		val, ok := extractStaticWord(word, env)
		if !ok || !isSafeLoopItem(val) {
			return Prompt("")
		}
		items = append(items, val)
	}
	nextEnv := maps.Clone(env)
	if nextEnv == nil {
		nextEnv = map[string]string{}
	}
	for _, val := range items {
		nextEnv[name] = val
		for _, stmt := range fc.Do {
			dec := checkStmt(stmt, nextEnv)
			if !dec.IsAllowed() {
				return dec
			}
		}
	}
	return Allow()
}

// isSafeLoopItem reports whether a loop item is a non-empty literal without
// whitespace or glob metacharacters that would cause word splitting or pathname
// expansion when referenced unquoted.
func isSafeLoopItem(val string) bool {
	return val != "" && !strings.ContainsAny(val, " \t\r\n*?[]{}~\\")
}

// checkBinaryCmd inspects binary operators, handling conditional chains
// (AND/OR) and pipelines.
func checkBinaryCmd(b *syntax.BinaryCmd, env map[string]string) Decision {
	switch b.Op {
	case syntax.AndStmt, syntax.OrStmt:
		dec := checkStmt(b.X, env)
		if !dec.IsAllowed() {
			return dec
		}
		return checkStmt(b.Y, env)
	case syntax.Pipe:
		calls, ok := flattenPipeline(b)
		if !ok {
			return Prompt("")
		}
		return checkPipeline(calls, env)
	default:
		return Prompt("")
	}
}

// flattenPipeline decomposes nested binary pipe expressions into a sequential
// slice of pipeline stages.
func flattenPipeline(b *syntax.BinaryCmd) ([]*syntax.Stmt, bool) {
	return collectPipeStages(b, nil)
}

// collectPipeStages recursively collects pipeline stages while ensuring each
// intermediate stage contains valid redirection and control flags.
func collectPipeStages(
	b *syntax.BinaryCmd,
	stages []*syntax.Stmt,
) ([]*syntax.Stmt, bool) {
	if b.Op != syntax.Pipe {
		return nil, false
	}
	if leftBin, ok := b.X.Cmd.(*syntax.BinaryCmd); ok &&
		leftBin.Op == syntax.Pipe &&
		len(b.X.Redirs) == 0 &&
		!b.X.Background &&
		!b.X.Coprocess &&
		!b.X.Negated {
		var ok bool
		stages, ok = collectPipeStages(leftBin, stages)
		if !ok {
			return nil, false
		}
	} else {
		stages = append(stages, b.X)
	}
	stages = append(stages, b.Y)
	return stages, true
}

// checkPipeline validates every stage of a pipeline against the appropriate
// initial-command or downstream-filter allowlist.
func checkPipeline(stages []*syntax.Stmt, env map[string]string) Decision {
	if len(stages) == 0 {
		return Allow()
	}
	for i, stage := range stages {
		if !isStmtValid(stage, env) {
			return Prompt("")
		}
		if stage.Cmd == nil {
			if !isDiscardOnlyStage(stage.Redirs, env) {
				return Prompt("")
			}
			continue
		}
		call, ok := stage.Cmd.(*syntax.CallExpr)
		if !ok {
			return Prompt("")
		}
		dec := checkCall(call, i > 0, env)
		if !dec.IsAllowed() {
			return dec
		}
	}
	return Allow()
}

// checkCall inspects an individual command invocation against commandSpecs.
func checkCall(
	call *syntax.CallExpr,
	filterOnly bool,
	env map[string]string,
) Decision {
	if len(call.Assigns) > 0 || len(call.Args) == 0 {
		return Prompt("")
	}
	cmdName, ok := extractStaticWord(call.Args[0], nil)
	if !ok {
		return Prompt("")
	}
	spec, ok := commandSpecs[cmdName]
	if !ok || (filterOnly && !spec.filter) {
		return Prompt("")
	}
	if spec.rawCall && spec.validate != nil {
		return spec.validate(call, nil, env)
	}
	words, ok := extractStaticWords(call.Args, env)
	if !ok {
		return Prompt("")
	}
	if spec.validate != nil {
		return spec.validate(call, words, env)
	}
	if spec.flags != nil {
		return spec.flags.validate(words[1:])
	}
	return Allow()
}

// checkRedirects ensures all file redirections on a statement conform to
// allowed operations and safe static targets.
func checkRedirects(redirs []*syntax.Redirect, env map[string]string) bool {
	for _, r := range redirs {
		if !isAllowedRedirect(r, env) {
			return false
		}
	}
	return true
}

// checkRedirectsAfterCmd confirms redirection operators appear strictly after
// the command expression to prevent argument confusion.
func checkRedirectsAfterCmd(
	redirs []*syntax.Redirect,
	cmd syntax.Command,
) bool {
	for _, r := range redirs {
		if !r.Pos().After(cmd.Pos()) {
			return false
		}
	}
	return true
}

// isDiscardOnlyStage checks if a commandless pipeline stage consists solely of
// standard output/error discard redirections.
func isDiscardOnlyStage(
	redirs []*syntax.Redirect,
	env map[string]string,
) bool {
	if len(redirs) == 0 {
		return false
	}
	for _, r := range redirs {
		if !isAllowedRedirect(r, env) {
			return false
		}
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll:
		default:
			return false
		}
	}
	return true
}

// isSingleDigit verifies whether a string represents a single ASCII decimal
// digit.
func isSingleDigit(s string) bool {
	return len(s) == 1 && s[0] >= '0' && s[0] <= '9'
}

// isAllowedRedirect evaluates whether a redirection operator and its target
// descriptor or path meet security criteria without arbitrary expansions.
func isAllowedRedirect(r *syntax.Redirect, env map[string]string) bool {
	if r == nil {
		return true
	}
	if r.N != nil && !isSingleDigit(r.N.Value) {
		return false
	}
	target, ok := extractStaticWord(r.Word, env)
	if !ok || target == "" {
		return false
	}
	switch r.Op {
	case syntax.DplOut:
		if r.N != nil {
			return isSingleDigit(target)
		}
		allDigits := true
		for i := 0; i < len(target); i++ {
			if target[i] < '0' || target[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits && !isSingleDigit(target) {
			return false
		}
		return true
	case syntax.DplIn:
		return isSingleDigit(target)
	case syntax.RdrOut,
		syntax.AppOut,
		syntax.RdrIn,
		syntax.RdrInOut,
		syntax.RdrClob,
		syntax.RdrAll,
		syntax.AppAll:
		return true
	default:
		return false
	}
}

// extractLit validates that an unquoted literal string contains no escape
// characters.
func extractLit(v string) (string, bool) {
	if strings.Contains(v, `\`) {
		return "", false
	}
	return v, true
}

// unescapeDblQuotedLit unescapes literal content inside double quotes
// according to Bash rules: backslash only escapes $, `, ", \, and newline. For
// other characters, the backslash is preserved literally.
func unescapeDblQuotedLit(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			next := v[i+1]
			switch next {
			case '$', '`', '"', '\\':
				b.WriteByte(next)
				i++
			case '\n':
				// \<newline> is line continuation; omit both.
				i++
			default:
				b.WriteByte('\\')
			}
			continue
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// resolveLoopParam resolves a simple parameter expansion ($name or ${name}
// without modifiers, slicing, indexing, or indirection) against env.
func resolveLoopParam(pe *syntax.ParamExp, env map[string]string) (string, bool) {
	if len(env) == 0 || pe == nil || pe.Param == nil {
		return "", false
	}
	if pe.Flags != nil || pe.Excl || pe.Length || pe.Width || pe.IsSet ||
		pe.Split != 0 || pe.GlobSubst != 0 || pe.RcExpand != 0 ||
		pe.NestedParam != nil || pe.Index != nil || len(pe.Modifiers) > 0 ||
		pe.Slice != nil || pe.Repl != nil || pe.Names != 0 || pe.Exp != nil {
		return "", false
	}
	val, ok := env[pe.Param.Value]
	return val, ok
}

// extractStaticWord extracts literal text from a word node, resolving simple
// parameter expansions bound in env and rejecting all other dynamic shell
// constructs.
func extractStaticWord(w *syntax.Word, env map[string]string) (string, bool) {
	if w == nil {
		return "", true
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			lit, ok := extractLit(p.Value)
			if !ok {
				return "", false
			}
			b.WriteString(lit)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return "", false
			}
			for _, dp := range p.Parts {
				switch d := dp.(type) {
				case *syntax.Lit:
					b.WriteString(unescapeDblQuotedLit(d.Value))
				case *syntax.ParamExp:
					val, ok := resolveLoopParam(d, env)
					if !ok {
						return "", false
					}
					b.WriteString(val)
				default:
					return "", false
				}
			}
		case *syntax.ParamExp:
			val, ok := resolveLoopParam(p, env)
			if !ok {
				return "", false
			}
			b.WriteString(val)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// extractStaticWords converts a slice of AST words into literal strings,
// returning false if any word contains dynamic shell constructs outside env.
func extractStaticWords(
	args []*syntax.Word,
	env map[string]string,
) ([]string, bool) {
	words := make([]string, 0, len(args))
	for _, w := range args {
		lit, ok := extractStaticWord(w, env)
		if !ok {
			return nil, false
		}
		words = append(words, lit)
	}
	return words, true
}

// isExitStatusParam checks whether a word is an exact `$?` (or `"$?"` /
// `${?}`) exit status parameter expansion without modifiers or surrounding
// text.
func isExitStatusParam(w *syntax.Word) bool {
	if w == nil || len(w.Parts) != 1 {
		return false
	}
	part := w.Parts[0]
	if dq, ok := part.(*syntax.DblQuoted); ok {
		if dq.Dollar || len(dq.Parts) != 1 {
			return false
		}
		part = dq.Parts[0]
	}
	pe, ok := part.(*syntax.ParamExp)
	if !ok {
		return false
	}
	var buf strings.Builder
	if err := syntax.NewPrinter().Print(&buf, pe); err != nil {
		return false
	}
	printed := buf.String()
	return printed == "$?" || printed == "${?}"
}
