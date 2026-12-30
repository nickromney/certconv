package cert

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Which certificate or key in a PEM file is meant is decided here, and nowhere
// else. pem.Decode and OpenSSL each pass over a block they cannot read and go on
// to the next one, and they do not agree on what they can read. So certconv
// finds the blocks itself, stops at one that is not sound, and gives openssl
// the block it chose and never the file.

type itemKind int

const (
	itemOther      itemKind = iota // a block that is no certificate or key
	itemCert                       //
	itemKey                        // a private key
	itemForeignKey                 // a private key in a format certconv passes over
	itemPublicKey                  //
	itemUnclear                    // a certificate or key, but not which
)

func (k itemKind) String() string {
	switch k {
	case itemCert:
		return "certificate"
	case itemKey, itemForeignKey:
		return "private key"
	case itemPublicKey:
		return "public key"
	}
	return "block"
}

// pemItem is one block in a PEM file, or what is left of one. err says why it
// is not sound, and then block is nil. A block of the kind itemOther need not be
// PEM inside, as with a signed message, and then has neither.
type pemItem struct {
	kind  itemKind
	label string
	line  int
	block *pem.Block
	err   error
}

// pem returns the block alone, as text.
func (it pemItem) pem() []byte { return pem.EncodeToMemory(it.block) }

var itemKinds = map[string]itemKind{
	"CERTIFICATE":           itemCert,
	"X509 CERTIFICATE":      itemCert,
	"TRUSTED CERTIFICATE":   itemCert,
	"PRIVATE KEY":           itemKey,
	"RSA PRIVATE KEY":       itemKey,
	"EC PRIVATE KEY":        itemKey,
	"ENCRYPTED PRIVATE KEY": itemKey,
	"OPENSSH PRIVATE KEY":   itemForeignKey,
	"PUBLIC KEY":            itemPublicKey,
	"RSA PUBLIC KEY":        itemPublicKey,

	"CERTIFICATE REQUEST":        itemOther,
	"NEW CERTIFICATE REQUEST":    itemOther,
	"ATTRIBUTE CERTIFICATE":      itemOther,
	"X509 CRL":                   itemOther,
	"PKCS7":                      itemOther,
	"PKCS #7 SIGNED DATA":        itemOther,
	"CMS":                        itemOther,
	"EC PARAMETERS":              itemOther,
	"DH PARAMETERS":              itemOther,
	"X9.42 DH PARAMETERS":        itemOther,
	"DSA PARAMETERS":             itemOther,
	"SSL SESSION PARAMETERS":     itemOther,
	"SSH2 PUBLIC KEY":            itemOther,
	"OPENVPN STATIC KEY V1":      itemOther,
	"PGP MESSAGE":                itemOther,
	"PGP SIGNATURE":              itemOther,
	"PGP PUBLIC KEY BLOCK":       itemOther,
	"PGP PRIVATE KEY BLOCK":      itemForeignKey,
	"SSH2 ENCRYPTED PRIVATE KEY": itemForeignKey,
}

// kindOf also says whether certconv knows the label, and not only what it
// resembles. Any other label is taken for that of a block made by some other
// tool, unless what is in it says otherwise.
func kindOf(label string) (kind itemKind, known bool) {
	label = strings.ToUpper(strings.TrimSpace(label))
	if kind, ok := itemKinds[label]; ok {
		return kind, true
	}
	switch {
	case strings.Contains(label, "PRIVATE"):
		return itemKey, false
	case strings.Contains(label, "CERTIFICATE"):
		return itemCert, false
	}
	return itemOther, false
}

var (
	exactBeginRE = regexp.MustCompile(`^-----BEGIN ([^-\r]*)-----[ \t\r]*$`)

	// markerRE finds anything that may be meant as a BEGIN or END line, with
	// what stands before it, its dashes and what follows it on the line.
	markerRE = regexp.MustCompile(`(?i)^(.*?)(-*)[ \t]*\b(BEGIN|END)[ \t]+([A-Z][A-Z0-9 .#]*[A-Z0-9])[ \t]*(-*)(.*)$`)

	// quotingRE matches what mail, indentation and the like put before a line.
	quotingRE  = regexp.MustCompile("^[ \\t>|*:\"'`]*$")
	hexRE      = regexp.MustCompile(`^[ \t]*[0-9A-Fa-f]+[ \t]*$`)
	contentsRE = regexp.MustCompile("^[ \\t>|*:\"'`]*[A-Za-z0-9+/=]{40,}[ \\t]*$")
	// payloadRE matches such a line whatever follows, also with "\n" for its ends.
	payloadRE = regexp.MustCompile("^(?:\\\\[nrt]|[ \\t\\r>|*:\"'`])*([A-Za-z0-9+/]{16,})")
)

// derStart reports whether der starts as a certificate or a private key does.
// Rows of "=", digests, paths and the like are Base64 to look at, but do not
// decode to this.
func derStart(der []byte) bool {
	body, ok := insideSequence(der)
	if !ok {
		return false
	}
	// A private key: its version, 0 or 1, then a number, a string or an algorithm.
	if len(body) > 3 && (bytes.HasPrefix(body, []byte{2, 1, 0}) || bytes.HasPrefix(body, []byte{2, 1, 1})) {
		return slices.Contains([]byte{0x02, 0x04, 0x30}, body[3])
	}
	inner, ok := insideSequence(body)
	if !ok {
		return false
	}
	// A certificate: its version, or a serial number. A request has a 0 there.
	if inner[0] == 0xa0 || inner[0] == 2 && !bytes.HasPrefix(inner, []byte{2, 1, 0}) {
		return true
	}
	// An encrypted private key: an algorithm of PKCS #5 or PKCS #12.
	pkcs := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1}
	return len(inner) > 9 && inner[0] == 6 && bytes.HasPrefix(inner[2:], pkcs) && (inner[9] == 5 || inner[9] == 12)
}

// insideSequence returns what follows the tag and length of a DER SEQUENCE.
func insideSequence(der []byte) ([]byte, bool) {
	if len(der) < 2 || der[0] != derSequenceTag || der[1] == 0x80 || der[1] > 0x83 {
		return nil, false
	}
	header := 2
	if der[1]&0x80 != 0 { // the length itself takes this many bytes
		header += int(der[1] & 0x7f)
	}
	return der[min(header, len(der)):], len(der) > header
}

// startsItem reports whether text goes on, after any quoting, with the start of a
// certificate or key in Base64.
func startsItem(text []byte) bool {
	m := payloadRE.FindSubmatch(text)
	if m == nil {
		return false
	}
	start := m[1][:min(len(m[1]), 40)/4*4]
	der, err := base64.StdEncoding.DecodeString(string(start))
	return err == nil && derStart(der)
}

// marker is a line that is, or looks like, the BEGIN or END of a block.
type marker struct {
	end    bool
	exact  bool // a BEGIN line as it should be
	alone  bool // nothing else is on the line
	dashes bool
	label  string
	rest   []byte
}

// markerIn reads a line that contains "BEGIN" or "END". A line that starts with
// "#" is a comment: whoever wrote it took the block out on purpose.
func markerIn(line []byte) (marker, bool) {
	if m := exactBeginRE.FindSubmatch(line); m != nil {
		return marker{exact: true, alone: true, dashes: true, label: string(m[1])}, true
	}
	line = bytes.TrimSpace(line)
	if bytes.HasPrefix(line, []byte("#")) {
		return marker{}, false
	}
	m := markerRE.FindSubmatch(line)
	if m == nil {
		return marker{}, false
	}
	return marker{
		end:    strings.EqualFold(string(m[3]), "END"),
		alone:  quotingRE.Match(m[1]) && len(m[6]) == 0,
		dashes: len(m[2])+len(m[5]) > 0,
		label:  string(m[4]),
		rest:   m[6],
	}, true
}

// starts reports whether m is where a block starts, damaged or not, and not a
// mention of one in the text around the blocks. next is the first line after it
// that is not blank.
func (m marker) starts(next []byte) bool {
	if m.end {
		return false
	}
	if m.exact {
		return true
	}
	payload := payloadRE.Match(m.rest) || payloadRE.Match(next)
	if _, known := kindOf(m.label); !known || !m.dashes {
		return payload
	}
	// A heading above an intact block has nothing of its own.
	return m.alone && !exactBeginRE.Match(next) || payload
}

// looseLines are lines outside any block that look like the inside of one.
type looseLines struct {
	first  int  // the number of the first line, from 1
	starts bool // that line starts a certificate or key
}

func (l *looseLines) add(line []byte, number int) {
	if !contentsRE.Match(line) || hexRE.Match(line) {
		return
	}
	starts := !l.starts && startsItem(line)
	if l.first == 0 || starts {
		l.first = number
	}
	l.starts = l.starts || starts
}

var errNoBegin = errors.New("it has no BEGIN line")

// endedBy returns the item that ends at the END line m, if there is one.
func (l looseLines) endedBy(m marker) []pemItem {
	kind, _ := kindOf(m.label)
	if l.first == 0 || kind != itemCert && kind != itemKey {
		return nil
	}
	return []pemItem{{kind: kind, label: m.label, line: l.first, err: errNoBegin}}
}

// pemItems returns every block in data in file order. Text around the blocks is
// passed over. A byte order mark is dropped wherever joining files has left one.
func pemItems(data []byte) []pemItem {
	data = bytes.TrimPrefix(data, utf8BOM)
	data = bytes.ReplaceAll(data, []byte("\n\ufeff"), []byte("\n"))

	var items []pemItem
	open, openAt := -1, 0 // the item being read and where in data it starts
	var loose looseLines
	finish := func(end int, atEND bool) {
		if open >= 0 {
			if !items[open].read(data[openAt:end], atEND) {
				items = items[:open]
			}
			open = -1
		}
		if loose.starts {
			items = append(items, pemItem{kind: itemUnclear, line: loose.first, err: errNoBegin})
		}
		loose = looseLines{}
	}
	number := 0
	for at := 0; at < len(data); {
		end := at + lineLength(data[at:])
		line := bytes.TrimRight(data[at:end], "\r\n")
		number++
		if m, ok := possibleMarker(line); ok {
			switch {
			case m.starts(nextLine(data[end:])):
				finish(at, false)
				kind, known := kindOf(m.label)
				items = append(items, pemItem{kind: kind, label: m.label, line: number})
				open, openAt = len(items)-1, at
				items[open].err = m.problem(kind, known)
			case open >= 0 && m.end && m.dashes: // not a header such as "End date: "
				finish(end, true)
			case m.end && m.alone && m.dashes:
				items = append(items, loose.endedBy(m)...)
				loose = looseLines{}
			}
		} else if open < 0 {
			loose.add(line, number)
		}
		at = end
	}
	finish(len(data), false)
	return items
}

// utf8BOM is what some Windows editors put at the start of a text file.
var utf8BOM = []byte("\ufeff")

// possibleMarker is markerIn behind a quick test, for large files.
func possibleMarker(line []byte) (marker, bool) {
	for _, word := range []string{"BEGIN", "END", "begin", "end", "Begin", "End"} {
		if bytes.Contains(line, []byte(word)) {
			return markerIn(line)
		}
	}
	return marker{}, false
}

// lineLength is the length of the first line in data with its newline.
func lineLength(data []byte) int {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1
	}
	return len(data)
}

func nextLine(data []byte) []byte {
	for len(data) > 0 {
		line, rest, _ := bytes.Cut(data, []byte("\n"))
		if len(bytes.TrimSpace(line)) > 0 {
			return line
		}
		data = rest
	}
	return nil
}

// problem says what is wrong with a BEGIN line, or returns nil.
func (m marker) problem(kind itemKind, known bool) error {
	if !m.exact {
		return errors.New("its BEGIN line is not intact")
	}
	if kind != itemOther && (!known || strings.ToUpper(m.label) != m.label) {
		return errUnknownLabel
	}
	return nil
}

var errUnknownLabel = errors.New("certconv does not know its label")

// read decodes the item from text, which runs from its BEGIN line to its END
// line, if atEND is true, or to the next item. It returns false if this is no
// block, but text that mentions one or a heading above one.
func (it *pemItem) read(text []byte, atEND bool) bool {
	if it.foreign() {
		return it.readForeign(text)
	}
	if it.err != nil {
		return atEND || it.err == errUnknownLabel || holdsItem(text)
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != it.label {
		it.err = errors.New("its contents or its END line are not intact")
		return true
	}
	if it.err = it.check(block); it.err == nil {
		it.block = block
	}
	return true
}

func (it *pemItem) readForeign(text []byte) bool {
	_, known := kindOf(it.label)
	switch {
	case !known && holdsItem(text):
		it.kind = itemUnclear
		it.err = cmp.Or(it.err, errUnknownLabel)
		return true
	case !known && it.err != nil:
		return false
	}
	it.err = nil
	if block, _ := pem.Decode(text); block != nil && block.Type == it.label {
		it.block = block
	}
	return true
}

// foreign reports whether this is a block of some other tool. It may look like
// PEM and not be: PGP adds a checksum, SSH2 has four dashes, and a signed message
// is plain text.
func (it *pemItem) foreign() bool {
	_, known := kindOf(it.label)
	return it.kind == itemOther && (!known || strings.HasPrefix(it.label, "PGP ") || strings.HasPrefix(it.label, "SSH2 "))
}

func (it *pemItem) check(block *pem.Block) error {
	der := block.Bytes
	switch {
	case it.kind == itemCert:
		der, _ = CertBlockDER(block)
	case it.kind != itemKey || block.Headers["DEK-Info"] != "":
		// A key encrypted the old way is not DER until it is decrypted.
		return nil
	}
	if !isDERSequence(der) {
		return errors.New("part of it is missing or changed")
	}
	return nil
}

// holdsItem reports whether text, the lines of a block, has the start of a
// certificate or key in it.
func holdsItem(text []byte) bool {
	begin, rest, _ := bytes.Cut(text, []byte("\n"))
	if m, ok := markerIn(bytes.TrimRight(begin, "\r")); ok && startsItem(m.rest) {
		return true
	}
	for line := range bytes.Lines(rest) {
		if startsItem(line) || bytes.HasPrefix(line, []byte("DEK-Info:")) {
			return true
		}
	}
	return false
}

// errNoItem means that a file has nothing of the kind asked for.
var errNoItem = errors.New("not found")

// firstItem returns the first certificate or key of the given kind. One that is
// not sound is an error, never a reason to try the next.
func firstItem(items []pemItem, kind itemKind) (pemItem, error) {
	found, err := itemsOf(items, kind)
	if len(found) > 0 {
		return found[0], nil
	}
	if err != nil {
		return pemItem{}, err
	}
	return pemItem{}, errNoItem
}

// itemsOf returns the sound items of a kind up to the first that is not sound,
// and the error for that one. A block nobody can place may be of any kind.
func itemsOf(items []pemItem, kind itemKind) ([]pemItem, error) {
	var found []pemItem
	for _, it := range items {
		if it.kind != kind && it.kind != itemUnclear {
			continue
		}
		if it.err != nil {
			return found, fmt.Errorf("%s %d (line %d) is damaged: %w", kind, len(found)+1, it.line, it.err)
		}
		found = append(found, it)
	}
	return found, nil
}

// itemsIn is pemItems for a file.
func itemsIn(path string) ([]pemItem, error) {
	in, err := readInput(path)
	if err != nil {
		return nil, err
	}
	return pemItems(in.data), nil
}

func firstItemIn(path string, kind itemKind) (pemItem, error) {
	in, err := readInput(path)
	if err != nil {
		return pemItem{}, err
	}
	return in.first(kind)
}

// first is firstItem for a file, with an error that names it.
func (in input) first(kind itemKind) (pemItem, error) {
	path := in.path
	it, err := firstItem(pemItems(in.data), kind)
	switch {
	case err == nil:
		return it, nil
	case !errors.Is(err, errNoItem):
		return pemItem{}, fmt.Errorf("%s: %w", path, err)
	case kind == itemCert && derStart(in.data) && in.nothingAfterDER() != nil:
		return pemItem{}, in.nothingAfterDER()
	case kind == itemCert:
		return pemItem{}, fmt.Errorf("not a PEM certificate: %s (expected: -----BEGIN CERTIFICATE-----)", path)
	default:
		return pemItem{}, fmt.Errorf("not a PEM %s: %s", kind, path)
	}
}

// CountCerts and CountKeys say how many certificates and private keys the PEM
// file at path holds, sound or not, for telling the user what was left out. A
// file that cannot be read, or is not PEM, holds none.
func CountCerts(path string) int { return countItems(path, itemCert) }

// CountKeys is described with CountCerts.
func CountKeys(path string) int { return countItems(path, itemKey, itemForeignKey) }

// OtherBlocks returns the labels of the blocks in the file that are neither
// certificates nor private keys, for telling the user that combine left them out.
func OtherBlocks(path string) []string {
	items, _ := itemsIn(path)
	var labels []string
	for _, it := range items {
		if (it.kind == itemOther || it.kind == itemPublicKey) && !slices.Contains(labels, it.label) {
			labels = append(labels, it.label)
		}
	}
	return labels
}

func countItems(path string, kinds ...itemKind) int {
	items, _ := itemsIn(path) // whoever opens the file next reports an error
	return countKinds(items, kinds...)
}

func countKinds(items []pemItem, kinds ...itemKind) int {
	n := 0
	for _, it := range items {
		if slices.Contains(kinds, it.kind) {
			n++
		}
	}
	return n
}
