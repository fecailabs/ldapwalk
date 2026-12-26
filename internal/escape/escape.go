package escape

import "strings"

var hexEscape = map[byte]string{
	'*':  "\\2a",
	'(':  "\\28",
	')':  "\\29",
	'\\': "\\5c",
	0:    "\\00",
}

func Value(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if replacement, ok := hexEscape[s[i]]; ok {
			out.WriteString(replacement)
			continue
		}
		out.WriteByte(s[i])
	}
	return out.String()
}
