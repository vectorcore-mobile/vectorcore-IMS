package rtpengine

import (
	"errors"
	"sort"
	"strconv"
)

// The ng protocol is written in bencode.
// ref: rtpengine 13.2.1.1 docs/ng_control_protocol.md (the protocol's only definition)

type dict map[string]any

var errBencode = errors.New("rtpengine: reply is not readable")

// maxDepth stops a reply from using up the stack. Replies nest less than this.
const maxDepth = 32

func encode(b []byte, v any) []byte {
	switch x := v.(type) {
	case string:
		b = append(strconv.AppendInt(b, int64(len(x)), 10), ':')
		b = append(b, x...)
	case int:
		b = append(strconv.AppendInt(append(b, 'i'), int64(x), 10), 'e')
	case []string:
		b = append(b, 'l')
		for _, s := range x {
			b = encode(b, s)
		}
		b = append(b, 'e')
	case dict:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b = append(b, 'd')
		for _, k := range keys {
			b = encode(encode(b, k), x[k])
		}
		b = append(b, 'e')
	}
	return b
}

func decode(b []byte) (dict, error) {
	v, rest, err := value(b, 0)
	d, ok := v.(dict)
	if err != nil || !ok || len(rest) != 0 {
		return nil, errBencode
	}
	return d, nil
}

// value returns a string, int64, []any or dict, and what follows it.
func value(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 || depth > maxDepth {
		return nil, nil, errBencode
	}
	switch c := b[0]; {
	case c >= '0' && c <= '9':
		return text(b)
	case c == 'i':
		for i := 1; i < len(b); i++ {
			if b[i] == 'e' {
				n, err := strconv.ParseInt(string(b[1:i]), 10, 64)
				if err != nil {
					return nil, nil, errBencode
				}
				return n, b[i+1:], nil
			}
		}
	case c == 'l':
		list := []any{}
		for b = b[1:]; len(b) > 0; {
			if b[0] == 'e' {
				return list, b[1:], nil
			}
			v, rest, err := value(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			list, b = append(list, v), rest
		}
	case c == 'd':
		d := dict{}
		for b = b[1:]; len(b) > 0; {
			if b[0] == 'e' {
				return d, b[1:], nil
			}
			k, rest, err := text(b)
			if err != nil {
				return nil, nil, err
			}
			v, rest, err := value(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			d[k], b = v, rest
		}
	}
	return nil, nil, errBencode
}

func text(b []byte) (string, []byte, error) {
	for i, c := range b {
		if c == ':' {
			n, err := strconv.ParseUint(string(b[:i]), 10, 31)
			if err != nil || n > uint64(len(b)-i-1) {
				return "", nil, errBencode
			}
			end := i + 1 + int(n)
			return string(b[i+1 : end]), b[end:], nil
		}
		if c < '0' || c > '9' {
			break
		}
	}
	return "", nil, errBencode
}
