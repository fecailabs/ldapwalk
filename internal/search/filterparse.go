package search

import "fmt"

func Parse(s string) (Filter, error) {
	p := &parser{src: s}
	filter, err := p.filter()
	if err != nil {
		return Filter{}, err
	}
	if p.pos != len(p.src) {
		return Filter{}, fmt.Errorf("search: trailing input at offset %d", p.pos)
	}
	return filter, nil
}

type parser struct {
	src string
	pos int
}

func (p *parser) filter() (Filter, error) {
	if !p.eat('(') {
		return Filter{}, fmt.Errorf("search: expected ( at offset %d", p.pos)
	}
	component, err := p.component()
	if err != nil {
		return Filter{}, err
	}
	if !p.eat(')') {
		return Filter{}, fmt.Errorf("search: expected ) at offset %d", p.pos)
	}
	return component, nil
}

func (p *parser) component() (Filter, error) {
	if p.pos >= len(p.src) {
		return Filter{}, fmt.Errorf("search: unexpected end of filter")
	}
	switch p.src[p.pos] {
	case '&':
		p.pos++
		children, err := p.filterList()
		if err != nil {
			return Filter{}, err
		}
		return And(children...), nil
	case '|':
		p.pos++
		children, err := p.filterList()
		if err != nil {
			return Filter{}, err
		}
		return Or(children...), nil
	case '!':
		p.pos++
		child, err := p.filter()
		if err != nil {
			return Filter{}, err
		}
		return Not(child), nil
	default:
		return p.item()
	}
}

func (p *parser) filterList() ([]Filter, error) {
	var children []Filter
	for p.pos < len(p.src) && p.src[p.pos] == '(' {
		child, err := p.filter()
		if err != nil {
			return nil, err
		}
		children = append(children, child)
	}
	if len(children) == 0 {
		return nil, fmt.Errorf("search: & or | needs at least one nested filter")
	}
	return children, nil
}

func (p *parser) item() (Filter, error) {
	start := p.pos
	for p.pos < len(p.src) && isAttrChar(p.src[p.pos]) {
		p.pos++
	}
	attribute := p.src[start:p.pos]
	if attribute == "" {
		return Filter{}, fmt.Errorf("search: missing attribute at offset %d", start)
	}
	if p.pos >= len(p.src) || p.src[p.pos] != '=' {
		return Filter{}, fmt.Errorf("search: unsupported operator after attribute %q", attribute)
	}
	p.pos++
	segments, err := p.value()
	if err != nil {
		return Filter{}, err
	}
	return segmentFilter(attribute, segments)
}

func (p *parser) value() ([]string, error) {
	var segments []string
	var current []byte
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == '\\':
			if p.pos+2 >= len(p.src) {
				return nil, fmt.Errorf("search: truncated escape at offset %d", p.pos)
			}
			decoded, err := unescape(p.src[p.pos+1 : p.pos+3])
			if err != nil {
				return nil, err
			}
			current = append(current, decoded)
			p.pos += 3
		case c == '*':
			segments = append(segments, string(current))
			current = current[:0]
			p.pos++
		case c == ')':
			segments = append(segments, string(current))
			return segments, nil
		default:
			current = append(current, c)
			p.pos++
		}
	}
	return nil, fmt.Errorf("search: unterminated assertion value")
}

func segmentFilter(attribute string, segments []string) (Filter, error) {
	if len(segments) == 1 {
		return Equality(attribute, segments[0]), nil
	}
	if len(segments) == 2 && segments[0] == "" && segments[1] == "" {
		return Present(attribute), nil
	}
	return Substring(attribute, segments[0], segments[1:len(segments)-1], segments[len(segments)-1]), nil
}

func unescape(pair string) (byte, error) {
	high, ok1 := hexValue(pair[0])
	low, ok2 := hexValue(pair[1])
	if !ok1 || !ok2 {
		return 0, fmt.Errorf("search: invalid hex escape \\%s", pair)
	}
	return high<<4 | low, nil
}

func hexValue(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	}
	return 0, false
}

func ValidAttribute(attribute string) bool {
	if attribute == "" {
		return false
	}
	for i := 0; i < len(attribute); i++ {
		if !isAttrChar(attribute[i]) {
			return false
		}
	}
	return true
}

func isAttrChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '-' || c == '.' || c == ';' || c == '_':
		return true
	case c >= 0x80:
		return true
	}
	return false
}

func (p *parser) eat(c byte) bool {
	if p.pos < len(p.src) && p.src[p.pos] == c {
		p.pos++
		return true
	}
	return false
}
