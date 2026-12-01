package appleplist

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

type xmlPlistDecoder struct {
	dec      *xml.Decoder
	objCount int
}

func parseXML(data []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true

	p := &xmlPlistDecoder{dec: dec}

	// Find root <plist> element.
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%w: missing <plist> root element", ErrInvalidFormat)
			}
			return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
		}

		switch t := tok.(type) {
		case xml.ProcInst, xml.Directive, xml.Comment:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, fmt.Errorf("%w: unexpected text before <plist>", ErrInvalidFormat)
			}
		case xml.StartElement:
			if t.Name.Local != "plist" {
				return nil, fmt.Errorf("%w: expected <plist> root element, got <%s>", ErrInvalidFormat, t.Name.Local)
			}
			return p.decodePlistRoot()
		default:
			return nil, fmt.Errorf("%w: unexpected XML token before <plist>", ErrInvalidFormat)
		}
	}
}

func (p *xmlPlistDecoder) decodePlistRoot() (any, error) {
	var rootVal any
	hasValue := false

	for {
		tok, err := p.nextSignificantToken()
		if err != nil {
			return nil, err
		}

		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "plist" {
				return nil, fmt.Errorf("%w: mismatched end tag </%s>", ErrInvalidFormat, t.Name.Local)
			}
			return rootVal, nil
		case xml.StartElement:
			if hasValue {
				return nil, fmt.Errorf("%w: multiple top-level elements inside <plist>", ErrInvalidFormat)
			}
			val, err := p.decodeValue(t, 0)
			if err != nil {
				return nil, err
			}
			rootVal = val
			hasValue = true
		default:
			return nil, fmt.Errorf("%w: unexpected token inside <plist>", ErrInvalidFormat)
		}
	}
}

func (p *xmlPlistDecoder) decodeValue(start xml.StartElement, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("%w: depth %d exceeds %d", ErrMaxDepth, depth, MaxDepth)
	}

	p.objCount++
	if p.objCount > MaxObjects {
		return nil, fmt.Errorf("%w: XML plist exceeds %d objects", ErrMaxObjects, MaxObjects)
	}

	switch start.Name.Local {
	case "dict":
		return p.decodeDict(depth)
	case "array":
		return p.decodeArray(depth)
	case "string":
		return p.readElementText("string")
	case "integer":
		text, err := p.readElementText("integer")
		if err != nil {
			return nil, err
		}
		return parseXMLInteger(strings.TrimSpace(text))
	case "real":
		text, err := p.readElementText("real")
		if err != nil {
			return nil, err
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid <real> %q", ErrInvalidFormat, text)
		}
		return f, nil
	case "true":
		if err := p.consumeEmptyElement("true"); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := p.consumeEmptyElement("false"); err != nil {
			return nil, err
		}
		return false, nil
	case "date":
		text, err := p.readElementText("date")
		if err != nil {
			return nil, err
		}
		return parseISO8601(strings.TrimSpace(text))
	case "data":
		text, err := p.readElementText("data")
		if err != nil {
			return nil, err
		}
		return decodeBase64Data(text)
	default:
		return nil, fmt.Errorf("%w: unsupported plist element <%s>", ErrInvalidFormat, start.Name.Local)
	}
}

func (p *xmlPlistDecoder) decodeDict(depth int) (map[string]any, error) {
	m := make(map[string]any)
	for {
		tok, err := p.nextSignificantToken()
		if err != nil {
			return nil, err
		}

		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "dict" {
				return nil, fmt.Errorf("%w: mismatched end tag </%s> inside <dict>", ErrInvalidFormat, t.Name.Local)
			}
			return m, nil
		case xml.StartElement:
			if t.Name.Local != "key" {
				return nil, fmt.Errorf("%w: expected <key> inside <dict>, got <%s>", ErrInvalidFormat, t.Name.Local)
			}
			key, err := p.readElementText("key")
			if err != nil {
				return nil, err
			}

			valTok, err := p.nextSignificantToken()
			if err != nil {
				return nil, err
			}
			valStart, ok := valTok.(xml.StartElement)
			if !ok {
				return nil, fmt.Errorf("%w: missing value for <dict> key %q", ErrInvalidFormat, key)
			}
			val, err := p.decodeValue(valStart, depth+1)
			if err != nil {
				return nil, err
			}
			m[key] = val
		default:
			return nil, fmt.Errorf("%w: unexpected token inside <dict>", ErrInvalidFormat)
		}
	}
}

func (p *xmlPlistDecoder) decodeArray(depth int) ([]any, error) {
	arr := make([]any, 0)
	for {
		tok, err := p.nextSignificantToken()
		if err != nil {
			return nil, err
		}

		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local != "array" {
				return nil, fmt.Errorf("%w: mismatched end tag </%s> inside <array>", ErrInvalidFormat, t.Name.Local)
			}
			return arr, nil
		case xml.StartElement:
			val, err := p.decodeValue(t, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		default:
			return nil, fmt.Errorf("%w: unexpected token inside <array>", ErrInvalidFormat)
		}
	}
}

func (p *xmlPlistDecoder) nextSignificantToken() (xml.Token, error) {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
		}
		switch t := tok.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 {
				continue
			}
			return nil, fmt.Errorf("%w: unexpected character data %q", ErrInvalidFormat, strings.TrimSpace(string(t)))
		default:
			return tok, nil
		}
	}
}

func (p *xmlPlistDecoder) readElementText(tag string) (string, error) {
	var sb strings.Builder
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return "", fmt.Errorf("%w: unexpected error reading <%s>: %v", ErrInvalidFormat, tag, err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			sb.Write(t)
		case xml.Comment:
			continue
		case xml.EndElement:
			if t.Name.Local != tag {
				return "", fmt.Errorf("%w: mismatched end tag </%s>, expected </%s>", ErrInvalidFormat, t.Name.Local, tag)
			}
			return sb.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("%w: unexpected nested element <%s> inside <%s>", ErrInvalidFormat, t.Name.Local, tag)
		}
	}
}

func (p *xmlPlistDecoder) consumeEmptyElement(tag string) error {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return fmt.Errorf("%w: unexpected error reading <%s/>: %v", ErrInvalidFormat, tag, err)
		}
		switch t := tok.(type) {
		case xml.Comment:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return fmt.Errorf("%w: unexpected text inside <%s/>", ErrInvalidFormat, tag)
			}
		case xml.EndElement:
			if t.Name.Local != tag {
				return fmt.Errorf("%w: mismatched end tag </%s>, expected </%s>", ErrInvalidFormat, t.Name.Local, tag)
			}
			return nil
		default:
			return fmt.Errorf("%w: unexpected content inside <%s/>", ErrInvalidFormat, tag)
		}
	}
}

func parseXMLInteger(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("%w: empty <integer>", ErrInvalidFormat)
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err == nil {
		return v, nil
	}
	if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(s, "-") {
		if _, uerr := strconv.ParseUint(s, 0, 64); uerr == nil {
			return math.MaxInt64, nil
		}
	}
	return 0, fmt.Errorf("%w: invalid <integer> %q", ErrInvalidFormat, s)
}

func decodeBase64Data(raw string) ([]byte, error) {
	var clean strings.Builder
	clean.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if !isASCIIWhitespace(raw[i]) {
			clean.WriteByte(raw[i])
		}
	}
	s := clean.String()
	if s == "" {
		return []byte{}, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err == nil {
		return b, nil
	}
	if len(s)%4 != 0 {
		if b2, err2 := base64.RawStdEncoding.DecodeString(s); err2 == nil {
			return b2, nil
		}
	}
	return nil, fmt.Errorf("%w: invalid base64 in <data>: %v", ErrInvalidFormat, err)
}
