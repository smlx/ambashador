package hook_test

import (
	"testing"

	"github.com/alecthomas/assert/v2"
	"github.com/smlx/ambashador/internal/hook"
)

func TestFlagSpecValidate(t *testing.T) {
	valueFlags := map[string]hook.ValueFlag{
		"-f":       hook.NewValueFlagForTest(true, false, false, hook.OneOfForTest("a", "b")),
		"--format": hook.NewValueFlagForTest(true, true, false, hook.OneOfForTest("a", "b")),
		"-n":       hook.NewValueFlagForTest(true, false, false, hook.Uint16NonZeroForTest),
		"-j":       hook.NewValueFlagForTest(true, false, true, hook.NonEmptyForTest),
	}

	cases := []struct {
		name         string
		modeFlags    string
		flagsFirst   bool
		rejectAtFile bool
		operands     func([]string) bool
		args         []string
		wantAllowed  bool
	}{
		{
			name:        "boolean and value flags",
			args:        []string{"-a", "-f", "b", "--format=a", "-n", "4", "-j.text", "file.o"},
			wantAllowed: true,
		},
		{
			name:        "separate attached short flag",
			args:        []string{"-j", ".text", "file.o"},
			wantAllowed: true,
		},
		{
			name:        "unknown flag rejected",
			args:        []string{"--unknown", "file.o"},
			wantAllowed: false,
		},
		{
			name:        "missing separate value rejected",
			args:        []string{"-f"},
			wantAllowed: false,
		},
		{
			name:        "invalid enum value rejected",
			args:        []string{"--format=c", "file.o"},
			wantAllowed: false,
		},
		{
			name:        "empty equals value rejected",
			args:        []string{"--format=", "file.o"},
			wantAllowed: false,
		},
		{
			name:        "zero uint16 rejected",
			args:        []string{"-n", "0", "file.o"},
			wantAllowed: false,
		},
		{
			name:        "overflow uint16 rejected",
			args:        []string{"-n", "65536", "file.o"},
			wantAllowed: false,
		},
		{
			name:        "required mode flag present",
			modeFlags:   "-d --dynamic",
			args:        []string{"-d", "file.o"},
			wantAllowed: true,
		},
		{
			name:        "required mode flag absent",
			modeFlags:   "-d --dynamic",
			args:        []string{"-a", "file.o"},
			wantAllowed: false,
		},
		{
			name:         "response file rejected",
			rejectAtFile: true,
			args:         []string{"-a", "@opts.txt"},
			wantAllowed:  false,
		},
		{
			name:         "response file as flag value rejected",
			rejectAtFile: true,
			args:         []string{"-j", "@opts.txt", "file.o"},
			wantAllowed:  false,
		},
		{
			name:        "flagsFirst rejects trailing flags",
			flagsFirst:  true,
			operands:    hook.ValidFileOperandsForTest,
			args:        []string{"-a", "file.o", "-b"},
			wantAllowed: false,
		},
		{
			name:        "operands validator enforces file list",
			operands:    hook.ValidFileOperandsForTest,
			args:        []string{"-a"},
			wantAllowed: false,
		},
		{
			name:        "operands validator rejects metacharacters",
			operands:    hook.ValidFileOperandsForTest,
			args:        []string{"-a", "file*.o"},
			wantAllowed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := hook.ValidateFlagSpecForTest(
				"-a -b",
				tc.modeFlags,
				valueFlags,
				tc.flagsFirst,
				tc.rejectAtFile,
				tc.operands,
				tc.args,
			)
			assert.Equal(t, tc.wantAllowed, dec.IsAllowed())
		})
	}
}
