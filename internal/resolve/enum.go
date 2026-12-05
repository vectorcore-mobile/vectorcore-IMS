package resolve

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ENUM translates an E.164 number to a SIP URI (RFC 6116, with the DDDS
// algorithm of RFC 3402 and RFC 3403). number is "+" and digits. It returns
// "" when the number has no usable record.
//
// OPEN: RFC 6116 §3.4.1 — non-terminal NAPTR records (empty flags, a
// replacement to look up next) are skipped, not followed.
func ENUM(ctx context.Context, d DNS, number, suffix string) (string, error) {
	if len(number) < 2 || number[0] != '+' || strings.Trim(number[1:], "0123456789") != "" {
		return "", errors.New("resolve: ENUM needs a number in E.164 form")
	}
	records, err := d.LookupNAPTR(ctx, enumDomain(number, suffix))
	if err != nil {
		return "", err
	}
	// RFC 3403 §4.1 — lowest order first, then lowest preference.
	slices.SortStableFunc(records, func(a, b NAPTR) int {
		if a.Order != b.Order {
			return int(a.Order) - int(b.Order)
		}
		return int(a.Preference) - int(b.Preference)
	})
	for _, r := range records {
		if !strings.EqualFold(r.Flags, "u") || !sipService(r.Service) {
			continue
		}
		// RFC 3402 §3.2 — the substitution is applied to the Application
		// Unique String, the number itself (RFC 6116 §3.2).
		uri, ok := substitute(unescape(r.Regexp), number)
		if ok && (strings.HasPrefix(strings.ToLower(uri), "sip:") || strings.HasPrefix(strings.ToLower(uri), "sips:")) {
			return uri, nil
		}
	}
	return "", nil
}

// enumDomain is RFC 6116 §2.4: the digits, reversed, dot-separated, under the suffix.
func enumDomain(number, suffix string) string {
	digits := number[1:]
	var b strings.Builder
	for i := len(digits) - 1; i >= 0; i-- {
		b.WriteByte(digits[i])
		b.WriteByte('.')
	}
	return b.String() + strings.TrimSuffix(suffix, ".")
}

// sipService reports an Enumservice of type "sip" (RFC 6116 §3.4.3:
// "E2U" 1*("+" enumservice); RFC 3764 — type "sip").
func sipService(s string) bool {
	parts := strings.Split(s, "+")
	if len(parts) < 2 || !strings.EqualFold(parts[0], "E2U") {
		return false
	}
	for _, p := range parts[1:] {
		typ, _, _ := strings.Cut(p, ":")
		if strings.EqualFold(typ, "sip") {
			return true
		}
	}
	return false
}

// substitute applies an RFC 3402 §3.2 substitution expression:
// delim ere delim repl delim [flags]. ere is a POSIX ERE; repl may hold \1 to \9.
func substitute(expr, aus string) (string, bool) {
	if len(expr) < 3 {
		return "", false
	}
	delim := expr[:1]
	if delim == `\` || (delim[0] >= '1' && delim[0] <= '9') {
		return "", false // RFC 3402 §3.2: delim-char is not "\" or a digit 1-9
	}
	parts := strings.Split(expr[1:], delim)
	if len(parts) != 3 || (parts[2] != "" && parts[2] != "i") {
		return "", false
	}
	pattern := parts[0]
	if parts[2] == "i" {
		// The flag only makes the match case-insensitive; Go's POSIX syntax
		// has no flag, so the expression is checked as ERE and compiled with (?i).
		if _, err := regexp.CompilePOSIX(pattern); err != nil {
			return "", false
		}
		pattern = "(?i)" + pattern
	} else if _, err := regexp.CompilePOSIX(pattern); err != nil {
		return "", false
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", false
	}
	m := re.FindStringSubmatch(aus)
	if m == nil {
		return "", false
	}
	var out strings.Builder
	repl := parts[1]
	for i := 0; i < len(repl); i++ {
		c := repl[i]
		if c == '\\' && i+1 < len(repl) {
			i++
			if n := repl[i]; n >= '1' && n <= '9' {
				if k := int(n - '0'); k < len(m) {
					out.WriteString(m[k])
				}
				continue
			}
			out.WriteByte(repl[i])
			continue
		}
		out.WriteByte(c)
	}
	return out.String(), true
}

// unescape undoes the DNS presentation form of a character-string
// (RFC 1035 §5.1): \X is X, \DDD is the byte DDD. A zone's "\\1" arrives as \\1.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			if n, err := strconv.Atoi(s[i+1 : i+4]); err == nil && n < 256 {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		i++
		b.WriteByte(s[i])
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
