package sanitize

import "testing"

func TestSanitizeStringDefault(t *testing.T) {

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"plain text unchanged", "hello world", "hello world"},
		{"unicode text unchanged", "café ñ 日本語 🙂", "café ñ 日本語 🙂"},
		{"NUL removed", "a\x00b", "ab"},
		{"C0 controls removed", "a\x01\x08\x0E\x1Fb", "ab"},
		{"DEL removed", "a\x7Fb", "ab"},
		{"C1 controls removed", "a\u0080\u0084\u0086\u009Fb", "ab"},
		{"BOM removed", "\uFEFFabc", "abc"},
		{"deprecated format controls removed", "a\u206A\u206Fb", "ab"},
		{"interlinear annotations removed", "a\uFFF9\uFFFAb", "ab"},
		{"tag characters removed", "a\U000E0001\U000E007Fb", "ab"},
		{"noncharacters removed", "a\uFFFE\uFFFF\uFDD0\uFDEF\U0010FFFFb", "ab"},
		{"letters resembling old byte patterns kept", "\u00EF\u00BF\u00BE \u00C2", "\u00EF\u00BF\u00BE \u00C2"},
		{"bidi controls removed", "a\u202Eb\u2066c\u2069d\u200Ee\u200F", "abcde"},
		{"zero width space and word joiner removed", "a\u200Bb\u2060c", "abc"},
		{"ZWJ and ZWNJ kept", "a\u200Db\u200Cc", "a\u200Db\u200Cc"},
		{"tab becomes space", "a\tb", "a b"},
		{"LF becomes space", "a\nb", "a b"},
		{"CR becomes space", "a\rb", "a b"},
		{"CRLF becomes a single space", "a\r\nb", "a b"},
		{"NEL becomes space", "a\u0085b", "a b"},
		{"line separator becomes space", "a\u2028b", "a b"},
		{"paragraph separator becomes space", "a\u2029b", "a b"},
		{"VT and FF become spaces", "a\vb\fc", "a b c"},
		{"replacement characters become ?", "a\uFFFCb\uFFFDc", "a?b?c"},
	}

	for _, test := range tests {

		t.Run(test.name, func(t *testing.T) {

			got, err := SanitizeString(test.input, DefaultOptions())

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestSanitizeStringNilOptions(t *testing.T) {

	got, err := SanitizeString("a\tb\x00", nil)

	if err != nil {
		t.Fatal(err)
	}

	if got != "a b" {
		t.Errorf("got %q, want %q", got, "a b")
	}
}

func TestSanitizeStringInvalidUTF8(t *testing.T) {

	for _, input := range []string{"\xff", "a\xC2", "\xED\xA0\x80"} {

		got, err := SanitizeString(input, DefaultOptions())

		if err == nil {
			t.Errorf("%q: expected an error", input)
		}

		if got != "" {
			t.Errorf("%q: expected empty output, got %q", input, got)
		}
	}
}

func TestSanitizeStringAllowNewlines(t *testing.T) {

	opts := DefaultOptions()
	opts.AllowNewlines = true

	tests := []struct {
		input string
		want  string
	}{
		{"a\nb", "a\nb"},
		{"a\rb", "a\nb"},
		{"a\r\nb", "a\nb"},
		{"a\u2028b", "a\nb"},
		{"a\u0085b", "a\nb"},
		{"a\u2029b", "a\n\nb"},
		{"a\fb", "a\n\nb"},
		{"a\vb", "a\n\nb"},
		{"a\tb", "a b"},
	}

	for _, test := range tests {

		got, err := SanitizeString(test.input, opts)

		if err != nil {
			t.Fatalf("%q: unexpected error: %v", test.input, err)
		}

		if got != test.want {
			t.Errorf("%q: got %q, want %q", test.input, got, test.want)
		}
	}
}

func TestSanitizeStringStripReserved(t *testing.T) {

	opts := DefaultOptions()

	// Private use (U+E000) is category C but not otherwise sanitized.
	kept, err := SanitizeString("a\uE000b", opts)

	if err != nil {
		t.Fatal(err)
	}

	if kept != "a\uE000b" {
		t.Errorf("private use character should be kept by default, got %q", kept)
	}

	opts.StripReserved = true

	stripped, err := SanitizeString("a\uE000b\U000F0000c\u00ADd", opts)

	if err != nil {
		t.Fatal(err)
	}

	if stripped != "abcd" {
		t.Errorf("got %q, want %q", stripped, "abcd")
	}
}

func TestSanitizeStringDebugOptions(t *testing.T) {

	got, err := SanitizeString("a\x00b\tc\nd\uFFFDe", DebugOptions())

	if err != nil {
		t.Fatal(err)
	}

	want := "a { SANITIZED } b { SANITIZED } c { SANITIZED } d { SANITIZED } e"

	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSanitizeStringCustomReplacements(t *testing.T) {

	opts := DefaultOptions()
	opts.replacementFF = "<FF>"
	opts.replacementLF = "<LF>"
	opts.replacementTab = "<TAB>"

	got, err := SanitizeString("a\fb\nc\td\u2029e", opts)

	if err != nil {
		t.Fatal(err)
	}

	want := "a<FF>b<LF>c<TAB>d<FF>e"

	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSanitizeInt32(t *testing.T) {

	good := map[string]int32{
		"0":           0,
		"42":          42,
		"-42":         -42,
		"2147483647":  2147483647,
		"-2147483648": -2147483648,
	}

	for input, want := range good {

		got, err := SanitizeInt32(input)

		if err != nil || got != want {
			t.Errorf("%q: got (%d, %v), want %d", input, got, err, want)
		}
	}

	for _, input := range []string{"", "abc", "1.5", "2147483648", "-2147483649", " 1"} {

		if _, err := SanitizeInt32(input); err == nil {
			t.Errorf("%q: expected an error", input)
		}
	}
}

func TestSanitizeInt64(t *testing.T) {

	good := map[string]int64{
		"0":                    0,
		"9223372036854775807":  9223372036854775807,
		"-9223372036854775808": -9223372036854775808,
	}

	for input, want := range good {

		got, err := SanitizeInt64(input)

		if err != nil || got != want {
			t.Errorf("%q: got (%d, %v), want %d", input, got, err, want)
		}
	}

	for _, input := range []string{"", "x", "1e3", "9223372036854775808"} {

		if _, err := SanitizeInt64(input); err == nil {
			t.Errorf("%q: expected an error", input)
		}
	}
}

func TestSanitizeFloat64(t *testing.T) {

	good := map[string]float64{
		"0":     0,
		"1.5":   1.5,
		"-2.25": -2.25,
		"1e3":   1000,
	}

	for input, want := range good {

		got, err := SanitizeFloat64(input)

		if err != nil || got != want {
			t.Errorf("%q: got (%v, %v), want %v", input, got, err, want)
		}
	}

	for _, input := range []string{"", "abc", "1.2.3", "1e999", "NaN", "nan", "Inf", "+Inf", "-inf", "infinity"} {

		if _, err := SanitizeFloat64(input); err == nil {
			t.Errorf("%q: expected an error", input)
		}
	}
}
