package hook

// FlagSpecTestHelper exposes internal flagSpec construction for hook_test.
type FlagSpec = flagSpec

// ValueFlagTestHelper exposes internal valueFlag construction for hook_test.
type ValueFlag = valueFlag

// FlagSetForTest exposes flagSet for unit testing.
func FlagSetForTest(flags string) map[string]bool {
	return flagSet(flags)
}

// NonEmptyForTest exposes nonEmpty for unit testing.
func NonEmptyForTest(val string) bool {
	return nonEmpty(val)
}

// OneOfForTest exposes oneOf for unit testing.
func OneOfForTest(allowed ...string) func(string) bool {
	return oneOf(allowed...)
}

// Uint16NonZeroForTest exposes uint16NonZero for unit testing.
func Uint16NonZeroForTest(val string) bool {
	return uint16NonZero(val)
}

// ValidFileOperandsForTest exposes validFileOperands for unit testing.
func ValidFileOperandsForTest(paths []string) bool {
	return validFileOperands(paths)
}

// ValidateFlagSpecForTest runs flagSpec.validate for unit testing.
func ValidateFlagSpecForTest(
	boolFlags string,
	modeFlags string,
	valueFlags map[string]ValueFlag,
	flagsFirst bool,
	rejectAtFile bool,
	operands func([]string) bool,
	args []string,
) Decision {
	spec := &flagSpec{
		boolFlags:    flagSet(boolFlags),
		modeFlags:    flagSet(modeFlags),
		valueFlags:   valueFlags,
		flagsFirst:   flagsFirst,
		rejectAtFile: rejectAtFile,
		operands:     operands,
	}
	return spec.validate(args)
}

// NewValueFlagForTest builds a ValueFlag for unit testing.
func NewValueFlagForTest(
	separate, equals, attached bool,
	check func(string) bool,
) ValueFlag {
	return valueFlag{
		separate: separate,
		equals:   equals,
		attached: attached,
		check:    check,
	}
}
