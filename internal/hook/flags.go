package hook

import (
	"slices"
	"strconv"
	"strings"
)

// valueCheck validates the string value supplied to a flag.
type valueCheck func(string) bool

// valueFlag describes how a flag accepts its argument and how to validate it.
type valueFlag struct {
	separate bool
	equals   bool
	attached bool
	check    valueCheck
}

// flagSpec declaratively describes the permitted flags and operands for a
// command.
type flagSpec struct {
	boolFlags    map[string]bool
	modeFlags    map[string]bool
	valueFlags   map[string]valueFlag
	flagsFirst   bool
	rejectAtFile bool
	operands     func([]string) bool
}

// flagSet builds a boolean lookup map from whitespace-separated flag tokens.
func flagSet(flags string) map[string]bool {
	set := map[string]bool{}
	for flag := range strings.FieldsSeq(flags) {
		set[flag] = true
	}
	return set
}

// nonEmpty reports whether a flag value is non-empty.
func nonEmpty(val string) bool {
	return val != ""
}

// oneOf returns a valueCheck that permits only the listed exact values.
func oneOf(allowed ...string) valueCheck {
	return func(val string) bool {
		return slices.Contains(allowed, val)
	}
}

// uint16NonZero reports whether val is a decimal integer in [1, 65535].
func uint16NonZero(val string) bool {
	size, err := strconv.ParseUint(val, 10, 16)
	return err == nil && size > 0
}

// validate checks command arguments (excluding the command name) against the
// flagSpec.
func (s *flagSpec) validate(args []string) Decision {
	if s.rejectAtFile {
		for _, arg := range args {
			if strings.HasPrefix(arg, "@") {
				return Prompt("")
			}
		}
	}
	var operands []string
	var seenMode bool
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			if s.flagsFirst {
				operands = args[i:]
				break
			}
			operands = append(operands, arg)
			continue
		}
		if s.modeFlags[arg] {
			seenMode = true
			continue
		}
		if s.boolFlags[arg] {
			continue
		}
		if vf, ok := s.valueFlags[arg]; ok && vf.separate {
			if i+1 >= len(args) {
				return Prompt("")
			}
			i++
			if vf.check != nil && !vf.check(args[i]) {
				return Prompt("")
			}
			continue
		}
		if name, val, hasEq := strings.Cut(arg, "="); hasEq {
			if vf, ok := s.valueFlags[name]; ok && vf.equals {
				if vf.check != nil && !vf.check(val) {
					return Prompt("")
				}
				continue
			}
		}
		if len(arg) > 2 && arg[0] == '-' && arg[1] != '-' {
			if vf, ok := s.valueFlags[arg[:2]]; ok && vf.attached {
				if vf.check != nil && !vf.check(arg[2:]) {
					return Prompt("")
				}
				continue
			}
		}
		return Prompt("")
	}
	if len(s.modeFlags) > 0 && !seenMode {
		return Prompt("")
	}
	if s.operands != nil && !s.operands(operands) {
		return Prompt("")
	}
	return Allow()
}

// validFileOperands verifies that paths contains at least one safe file
// operand without leading dashes or shell metacharacters.
func validFileOperands(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for _, path := range paths {
		if path == "" || strings.HasPrefix(path, "-") ||
			strings.ContainsFunc(path, func(char rune) bool {
				switch {
				case char >= 'a' && char <= 'z',
					char >= 'A' && char <= 'Z',
					char >= '0' && char <= '9',
					strings.ContainsRune("./_-", char):
					return false
				default:
					return true
				}
			}) {
			return false
		}
	}
	return true
}
