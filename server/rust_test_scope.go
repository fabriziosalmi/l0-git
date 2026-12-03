package main

import (
	"bytes"
	"regexp"
	"unicode/utf8"
)

// cfgTestAttrRe matches an outer `#[cfg(test)]` attribute at the start of the
// slice it is given. Only the plain form: `#[cfg(any(test, feature = "x"))]`
// also compiles outside tests, so it is not test-only code.
var cfgTestAttrRe = regexp.MustCompile(`^#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]`)

// cfgTestInnerAttrRe matches the inner form, `#![cfg(test)]`, which at the top
// of a file makes the whole file (a `tests.rs` module) test-only.
var cfgTestInnerAttrRe = regexp.MustCompile(`^#!\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]`)

// rustTestLines reports, indexed by 1-based line number, which lines of a Rust
// source file belong to an item annotated `#[cfg(test)]`: the attribute line
// through the closing brace of the item it applies to (`mod tests { … }`, an
// `impl` or `fn` block), or through the `;` that ends a brace-less item
// (`#[cfg(test)] use super::*;`). Code after that closing brace is NOT test
// code, so a file is never treated as test code from the first `#[cfg(test)]`
// line to the end.
//
// Braces are counted by a small lexer that skips comments (nested block
// comments included), string literals (raw strings with any number of `#`),
// and character literals, so `format!("{{")` or `'}'` cannot shift the depth.
// When an item's closing brace is never found (the lexer was confused by
// something it does not model), nothing is marked for that item: reporting a
// test address is cheaper than hiding a real one.
func rustTestLines(data []byte) []bool {
	mask := make([]bool, bytes.Count(data, []byte{'\n'})+2)
	markRange := func(from, to int) {
		for l := from; l <= to && l < len(mask); l++ {
			mask[l] = true
		}
	}
	n := len(data)
	line, depth := 1, 0
	pending, pendingLine := false, 0
	inTest, testDepth, testStart := false, 0, 0

	for i := 0; i < n; i++ {
		c := data[i]
		switch {
		case c == '\n':
			line++

		case c == '/' && i+1 < n && data[i+1] == '/':
			for i+1 < n && data[i+1] != '\n' {
				i++
			}

		case c == '/' && i+1 < n && data[i+1] == '*':
			nest := 1
			i += 2
			for ; i < n && nest > 0; i++ {
				switch {
				case data[i] == '\n':
					line++
				case data[i] == '/' && i+1 < n && data[i+1] == '*':
					nest++
					i++
				case data[i] == '*' && i+1 < n && data[i+1] == '/':
					nest--
					i++
				}
			}
			i--

		case c == '"':
			i++
			for ; i < n && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
					if i < n && data[i] == '\n' {
						line++
					}
					continue
				}
				if data[i] == '\n' {
					line++
				}
			}

		case c == 'r' && rawStringStart(data, i):
			j := i + 1
			hashes := 0
			for j < n && data[j] == '#' {
				hashes++
				j++
			}
			// data[j] is the opening quote (rawStringStart checked it).
			j++
			for ; j < n; j++ {
				if data[j] == '\n' {
					line++
					continue
				}
				if data[j] == '"' && closesRaw(data, j+1, hashes) {
					j += hashes
					break
				}
			}
			i = j

		case c == '\'':
			// '\n', '\'', '\u{7f}': an escape runs to the next quote.
			if i+1 < n && data[i+1] == '\\' {
				j := i + 3
				for j < n && data[j] != '\'' && data[j] != '\n' {
					j++
				}
				if j < n && data[j] == '\'' {
					i = j
				}
				continue
			}
			// 'x' or a multi-byte '中'; anything else is a lifetime ('a).
			if i+1 < n {
				_, size := utf8.DecodeRune(data[i+1:])
				if i+1+size < n && data[i+1+size] == '\'' {
					i += 1 + size
				}
			}

		case c == '#' && !inTest:
			end := i + 48
			if end > n {
				end = n
			}
			if depth == 0 && cfgTestInnerAttrRe.Match(data[i:end]) {
				markRange(1, len(mask)-1)
				return mask
			}
			if m := cfgTestAttrRe.Find(data[i:end]); m != nil {
				pending, pendingLine = true, line
				i += len(m) - 1
			}

		case c == '{':
			depth++
			if pending {
				pending = false
				inTest, testDepth, testStart = true, depth, pendingLine
			}

		case c == '}':
			if inTest && depth == testDepth {
				markRange(testStart, line)
				inTest = false
			}
			pending = false
			depth--

		case c == ';':
			if pending {
				markRange(pendingLine, line)
				pending = false
			}
		}
	}
	return mask
}

// rawStringStart reports whether the `r` at i opens a raw string literal
// (`r"…"`, `r#"…"#`, `br"…"`): it is not the tail of an identifier, and is
// followed by zero or more `#` and a quote.
func rawStringStart(data []byte, i int) bool {
	if i > 0 && isRustIdentByte(data[i-1]) {
		if data[i-1] != 'b' || (i > 1 && isRustIdentByte(data[i-2])) {
			return false
		}
	}
	j := i + 1
	for j < len(data) && data[j] == '#' {
		j++
	}
	return j < len(data) && data[j] == '"'
}

// closesRaw reports whether data[from:] starts with `hashes` hash signs.
func closesRaw(data []byte, from, hashes int) bool {
	if from+hashes > len(data) {
		return false
	}
	for k := 0; k < hashes; k++ {
		if data[from+k] != '#' {
			return false
		}
	}
	return true
}

func isRustIdentByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}
