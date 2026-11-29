package sqltrace

import "unicode/utf16"

// utf16Decode decodes code units, replacing an unpaired surrogate with U+FFFD.
// Go's utf16.Decode already does this; the wrapper exists so the whole package
// has one place where a damaged character is turned into text.
func utf16Decode(u []uint16) string { return string(utf16.Decode(u)) }
