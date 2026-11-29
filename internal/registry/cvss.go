package registry

import (
	"math"
	"strings"
)

// computeCVSS2BaseScore calculates the standard FIRST CVSS v2.0 base score from a vector string
// (with optional outer parentheses).
func computeCVSS2BaseScore(vec string) (float64, bool) {
	s := strings.TrimSpace(vec)
	if strings.HasPrefix(s, "(") || strings.HasSuffix(s, ")") {
		if !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
			return 0, false
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	parts := strings.Split(s, "/")
	if len(parts) < 6 {
		return 0, false
	}
	m := make(map[string]string, len(parts))
	for _, p := range parts {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "" || v == "" {
			return 0, false
		}
		m[strings.ToUpper(k)] = strings.ToUpper(v)
	}

	avMap := map[string]float64{"L": 0.395, "A": 0.646, "N": 1.0}
	acMap := map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71}
	auMap := map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704}
	ciaMap := map[string]float64{"N": 0.0, "P": 0.275, "C": 0.660}

	av, ok1 := avMap[m["AV"]]
	ac, ok2 := acMap[m["AC"]]
	au, ok3 := auMap[m["AU"]]
	c, ok4 := ciaMap[m["C"]]
	i, ok5 := ciaMap[m["I"]]
	a, ok6 := ciaMap[m["A"]]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return 0, false
	}

	impact := 10.41 * (1.0 - (1.0-c)*(1.0-i)*(1.0-a))
	if impact <= 0 {
		return 0.0, true
	}
	exploitability := 20.0 * av * ac * au
	raw := ((0.6 * impact) + (0.4 * exploitability) - 1.5) * 1.176
	if raw < 0 {
		raw = 0
	}
	if raw > 10.0 {
		raw = 10.0
	}
	return math.Round(raw*10.0) / 10.0, true
}

// computeCVSS3BaseScore calculates the standard CVSS v3.0/v3.1 base score from a vector string.
func computeCVSS3BaseScore(vec string) (float64, bool) {
	parts := strings.Split(vec, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, false
	}
	m := make(map[string]string, len(parts)-1)
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if ok {
			m[k] = v
		}
	}
	avMap := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acMap := map[string]float64{"L": 0.77, "H": 0.44}
	uiMap := map[string]float64{"N": 0.85, "R": 0.62}
	ciaMap := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}

	av, ok1 := avMap[m["AV"]]
	ac, ok2 := acMap[m["AC"]]
	ui, ok3 := uiMap[m["UI"]]
	c, ok4 := ciaMap[m["C"]]
	i, ok5 := ciaMap[m["I"]]
	a, ok6 := ciaMap[m["A"]]
	sVal := m["S"]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || (sVal != "U" && sVal != "C") {
		return 0, false
	}

	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if sVal == "C" {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if sVal == "C" {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0, false
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	if iss <= 0 {
		return 0, true
	}
	var impact float64
	if sVal == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	var base float64
	if sVal == "U" {
		base = math.Min(impact+exploitability, 10.0)
	} else {
		base = math.Min(1.08*(impact+exploitability), 10.0)
	}
	// Official FIRST CVSS v3.1 Roundup function to avoid IEEE-754 boundary drift.
	intInput := math.Round(base * 100000)
	if math.Mod(intInput, 10000) == 0 {
		return intInput / 100000.0, true
	}
	return (math.Floor(intInput/10000.0) + 1.0) / 10.0, true
}

// Official FIRST CVSS v4.0 MacroVector lookup table (270 entries).
var cvss4Lookup = map[string]float64{
	"000000": 10.0, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
	"000100": 10.0, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
	"000200": 9.3, "000201": 9.0, "000210": 8.9, "000211": 8.0, "000220": 8.1, "000221": 6.8,
	"001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9.0, "001021": 8.4,
	"001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
	"001200": 8.8, "001201": 8.0, "001210": 7.8, "001211": 7.0, "001220": 6.9, "001221": 4.8,
	"002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5.0,
	"002201": 6.9, "002211": 5.5, "002221": 2.7,

	"010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2, "010021": 8.5,
	"010100": 9.5, "010101": 9.1, "010110": 9.0, "010111": 8.3, "010120": 8.4, "010121": 7.1,
	"010200": 9.2, "010201": 8.1, "010210": 8.2, "010211": 7.1, "010220": 7.2, "010221": 5.3,
	"011000": 9.5, "011001": 9.3, "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3,
	"011100": 9.2, "011101": 8.2, "011110": 8.0, "011111": 7.2, "011120": 7.0, "011121": 5.9,
	"011200": 8.4, "011201": 7.0, "011210": 7.1, "011211": 5.2, "011220": 5.0, "011221": 3.0,
	"012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1, "012111": 5.2, "012121": 2.9,
	"012201": 6.3, "012211": 2.9, "012221": 1.7,

	"100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
	"100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
	"100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
	"101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
	"101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5.0,
	"101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
	"102001": 8.3, "102011": 7.0, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
	"102201": 5.3, "102211": 2.1, "102221": 1.3,

	"110000": 9.5, "110001": 9.0, "110010": 8.8, "110011": 7.6, "110020": 7.6, "110021": 7.0,
	"110100": 9.0, "110101": 7.7, "110110": 7.5, "110111": 6.2, "110120": 6.1, "110121": 5.3,
	"110200": 7.7, "110201": 6.6, "110210": 6.8, "110211": 5.9, "110220": 5.2, "110221": 3.0,
	"111000": 8.9, "111001": 7.8, "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8,
	"111100": 7.4, "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
	"111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4, "111221": 1.6,
	"112001": 7.1, "112011": 5.9, "112021": 3.0, "112101": 5.8, "112111": 2.6, "112121": 1.5,
	"112201": 2.3, "112211": 1.3, "112221": 0.6,

	"200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
	"200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
	"200200": 7.0, "200201": 5.4, "200210": 5.2, "200211": 4.0, "200220": 4.0, "200221": 2.2,
	"201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
	"201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
	"201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
	"202001": 6.4, "202011": 5.1, "202021": 2.0, "202101": 4.7, "202111": 2.1, "202121": 1.1,
	"202201": 2.4, "202211": 0.9, "202221": 0.4,

	"210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6.0, "210021": 5.0,
	"210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4.0, "210120": 4.1, "210121": 2.0,
	"210200": 5.4, "210201": 4.3, "210210": 4.5, "210211": 2.2, "210220": 2.0, "210221": 1.1,
	"211000": 7.5, "211001": 5.5, "211010": 5.8, "211011": 4.5, "211020": 4.0, "211021": 2.1,
	"211100": 6.1, "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2.0, "211121": 0.9,
	"211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8, "211221": 0.2,
	"212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4, "212111": 1.2, "212121": 0.5,
	"212201": 1.0, "212211": 0.3, "212221": 0.1,
}

type cvss4EQ1Max struct{ av, pr, ui float64 }
type cvss4EQ2Max struct{ ac, at float64 }
type cvss4EQ36Max struct{ vc, vi, va, cr, ir, ar float64 }
type cvss4EQ4Max struct{ sc, si, sa float64 }

// Float64 metric severity levels and highest-severity representative vectors matching
// FIRST's official cvss_score.js IEEE-754 arithmetic.
var (
	cvss4AVLevels  = map[string]float64{"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}
	cvss4PRLevels  = map[string]float64{"N": 0.0, "L": 0.1, "H": 0.2}
	cvss4UILevels  = map[string]float64{"N": 0.0, "P": 0.1, "A": 0.2}
	cvss4ACLevels  = map[string]float64{"L": 0.0, "H": 0.1}
	cvss4ATLevels  = map[string]float64{"N": 0.0, "P": 0.1}
	cvss4VLevels   = map[string]float64{"H": 0.0, "L": 0.1, "N": 0.2}
	cvss4SCLevels  = map[string]float64{"H": 0.1, "L": 0.2, "N": 0.3}
	cvss4SISALevel = map[string]float64{"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3}
	cvss4CRLevels  = map[string]float64{"H": 0.0, "M": 0.1, "L": 0.2}
	cvss4ELevels   = map[string]float64{"A": 0.0, "P": 0.1, "U": 0.2}

	cvss4MaxEQ1 = [][]cvss4EQ1Max{
		0: {{0.0, 0.0, 0.0}},                                   // AV:N/PR:N/UI:N
		1: {{0.1, 0.0, 0.0}, {0.0, 0.1, 0.0}, {0.0, 0.0, 0.1}}, // AV:A/PR:N/UI:N, AV:N/PR:L/UI:N, AV:N/PR:N/UI:P
		2: {{0.3, 0.0, 0.0}, {0.1, 0.1, 0.1}},                  // AV:P/PR:N/UI:N, AV:A/PR:L/UI:P
	}
	cvss4MaxEQ2 = [][]cvss4EQ2Max{
		0: {{0.0, 0.0}},             // AC:L/AT:N
		1: {{0.1, 0.0}, {0.0, 0.1}}, // AC:H/AT:N, AC:L/AT:P
	}
	cvss4MaxEQ36 = [3][2][]cvss4EQ36Max{
		0: {
			0: {{0.0, 0.0, 0.0, 0.0, 0.0, 0.0}},                                 // VC:H/VI:H/VA:H/CR:H/IR:H/AR:H
			1: {{0.0, 0.0, 0.1, 0.1, 0.1, 0.0}, {0.0, 0.0, 0.0, 0.1, 0.1, 0.1}}, // VC:H/VI:H/VA:L/CR:M/IR:M/AR:H, VC:H/VI:H/VA:H/CR:M/IR:M/AR:M
		},
		1: {
			0: {{0.1, 0.0, 0.0, 0.0, 0.0, 0.0}, {0.0, 0.1, 0.0, 0.0, 0.0, 0.0}},
			1: {
				{0.1, 0.0, 0.1, 0.0, 0.1, 0.0},
				{0.1, 0.0, 0.0, 0.0, 0.1, 0.1},
				{0.0, 0.1, 0.0, 0.1, 0.0, 0.1},
				{0.0, 0.1, 0.1, 0.1, 0.0, 0.0},
				{0.1, 0.1, 0.0, 0.0, 0.0, 0.1},
			},
		},
		2: {
			1: {{0.1, 0.1, 0.1, 0.0, 0.0, 0.0}}, // VC:L/VI:L/VA:L/CR:H/IR:H/AR:H
		},
	}
	cvss4MaxEQ4 = []cvss4EQ4Max{
		0: {0.1, 0.0, 0.0}, // SC:H/SI:S/SA:S
		1: {0.1, 0.1, 0.1}, // SC:H/SI:H/SA:H
		2: {0.2, 0.2, 0.2}, // SC:L/SI:L/SA:L
	}
	cvss4MaxDepthEQ1  = [3]int{1, 4, 5}
	cvss4MaxDepthEQ2  = [2]int{1, 2}
	cvss4MaxDepthEQ36 = [3][2]int{{7, 6}, {8, 8}, {0, 10}}
	cvss4MaxDepthEQ4  = [3]int{6, 5, 4}
)

// computeCVSS4BaseScore calculates the official FIRST CVSS v4.0 Base score (CVSS-B)
// using the exact float64 operation order of FIRST's cvss_score.js.
func computeCVSS4BaseScore(vec string) (float64, bool) {
	parts := strings.Split(strings.TrimSpace(vec), "/")
	if len(parts) < 12 || !strings.HasPrefix(parts[0], "CVSS:4.") {
		return 0, false
	}
	m := make(map[string]string, len(parts)-1)
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "" || v == "" {
			return 0, false
		}
		m[k] = v
	}

	av, ok1 := cvss4AVLevels[m["AV"]]
	ac, ok2 := cvss4ACLevels[m["AC"]]
	at, ok3 := cvss4ATLevels[m["AT"]]
	pr, ok4 := cvss4PRLevels[m["PR"]]
	ui, ok5 := cvss4UILevels[m["UI"]]
	vc, ok6 := cvss4VLevels[m["VC"]]
	vi, ok7 := cvss4VLevels[m["VI"]]
	va, ok8 := cvss4VLevels[m["VA"]]
	sc, ok9 := cvss4SCLevels[m["SC"]]
	// Base SI/SA accept H, L, N (Safety "S" is only valid on MSI/MSA).
	si, ok10 := cvss4SISALevel[m["SI"]]
	sa, ok11 := cvss4SISALevel[m["SA"]]
	if m["SI"] == "S" || m["SA"] == "S" {
		ok10 = false
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 || !ok10 || !ok11 {
		return 0, false
	}

	// No impact on either vulnerable or subsequent system always scores 0.0.
	if m["VC"] == "N" && m["VI"] == "N" && m["VA"] == "N" && m["SC"] == "N" && m["SI"] == "N" && m["SA"] == "N" {
		return 0.0, true
	}

	// Base score (CVSS-B) fixes Threat E=A (eq5=0) and Environmental CR=IR=AR=H (0.0).
	cr := cvss4CRLevels["H"]
	ir := cvss4CRLevels["H"]
	ar := cvss4CRLevels["H"]
	eVal := cvss4ELevels["A"]
	const eq5 = 0

	var eq1 int
	switch {
	case m["AV"] == "N" && m["PR"] == "N" && m["UI"] == "N":
		eq1 = 0
	case (m["AV"] == "N" || m["PR"] == "N" || m["UI"] == "N") && m["AV"] != "P":
		eq1 = 1
	default:
		eq1 = 2
	}

	eq2 := 1
	if m["AC"] == "L" && m["AT"] == "N" {
		eq2 = 0
	}

	var eq3 int
	switch {
	case m["VC"] == "H" && m["VI"] == "H":
		eq3 = 0
	case m["VC"] == "H" || m["VI"] == "H" || m["VA"] == "H":
		eq3 = 1
	default:
		eq3 = 2
	}

	eq4 := 2
	if m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H" {
		eq4 = 1
	}

	eq6 := 1
	if m["VC"] == "H" || m["VI"] == "H" || m["VA"] == "H" {
		eq6 = 0
	}

	macroKey := func(a, b, c, d, e, f int) string {
		return string([]byte{
			byte('0' + a),
			byte('0' + b),
			byte('0' + c),
			byte('0' + d),
			byte('0' + e),
			byte('0' + f),
		})
	}

	value, ok := cvss4Lookup[macroKey(eq1, eq2, eq3, eq4, eq5, eq6)]
	if !ok {
		return 0, false
	}

	var currentSeverityDistanceEQ1 float64
	for _, cand := range cvss4MaxEQ1[eq1] {
		dAV := av - cand.av
		dPR := pr - cand.pr
		dUI := ui - cand.ui
		if dAV < 0 || dPR < 0 || dUI < 0 {
			continue
		}
		currentSeverityDistanceEQ1 = dAV + dPR + dUI
		break
	}

	var currentSeverityDistanceEQ2 float64
	for _, cand := range cvss4MaxEQ2[eq2] {
		dAC := ac - cand.ac
		dAT := at - cand.at
		if dAC < 0 || dAT < 0 {
			continue
		}
		currentSeverityDistanceEQ2 = dAC + dAT
		break
	}

	var currentSeverityDistanceEQ3EQ6 float64
	for _, cand := range cvss4MaxEQ36[eq3][eq6] {
		dVC := vc - cand.vc
		dVI := vi - cand.vi
		dVA := va - cand.va
		dCR := cr - cand.cr
		dIR := ir - cand.ir
		dAR := ar - cand.ar
		if dVC < 0 || dVI < 0 || dVA < 0 || dCR < 0 || dIR < 0 || dAR < 0 {
			continue
		}
		currentSeverityDistanceEQ3EQ6 = dVC + dVI + dVA + dCR + dIR + dAR
		break
	}

	maxEQ4 := cvss4MaxEQ4[eq4]
	dSC := sc - maxEQ4.sc
	dSI := si - maxEQ4.si
	dSA := sa - maxEQ4.sa
	currentSeverityDistanceEQ4 := dSC + dSI + dSA
	currentSeverityDistanceEQ5 := eVal - cvss4ELevels["A"]

	const step = 0.1
	maxSeverityEQ1 := float64(cvss4MaxDepthEQ1[eq1]) * step
	maxSeverityEQ2 := float64(cvss4MaxDepthEQ2[eq2]) * step
	maxSeverityEQ3EQ6 := float64(cvss4MaxDepthEQ36[eq3][eq6]) * step
	maxSeverityEQ4 := float64(cvss4MaxDepthEQ4[eq4]) * step

	var n1, n2, n36, n4, n5 float64
	nExistingLower := 0

	if nextScore, exists := cvss4Lookup[macroKey(eq1+1, eq2, eq3, eq4, eq5, eq6)]; exists {
		nExistingLower++
		availableDistance := value - nextScore
		percent := currentSeverityDistanceEQ1 / maxSeverityEQ1
		n1 = availableDistance * percent
	}
	if nextScore, exists := cvss4Lookup[macroKey(eq1, eq2+1, eq3, eq4, eq5, eq6)]; exists {
		nExistingLower++
		availableDistance := value - nextScore
		percent := currentSeverityDistanceEQ2 / maxSeverityEQ2
		n2 = availableDistance * percent
	}

	var nextEQ36 float64
	hasNextEQ36 := false
	switch {
	case eq3 == 0 && eq6 == 0:
		left, okL := cvss4Lookup[macroKey(eq1, eq2, eq3, eq4, eq5, eq6+1)]
		right, okR := cvss4Lookup[macroKey(eq1, eq2, eq3+1, eq4, eq5, eq6)]
		if okL && okR {
			if left > right {
				nextEQ36 = left
			} else {
				nextEQ36 = right
			}
			hasNextEQ36 = true
		} else if okL {
			nextEQ36 = left
			hasNextEQ36 = true
		} else if okR {
			nextEQ36 = right
			hasNextEQ36 = true
		}
	case (eq3 == 1 && eq6 == 1) || (eq3 == 0 && eq6 == 1):
		nextEQ36, hasNextEQ36 = cvss4Lookup[macroKey(eq1, eq2, eq3+1, eq4, eq5, eq6)]
	case eq3 == 1 && eq6 == 0:
		nextEQ36, hasNextEQ36 = cvss4Lookup[macroKey(eq1, eq2, eq3, eq4, eq5, eq6+1)]
	}
	if hasNextEQ36 {
		nExistingLower++
		availableDistance := value - nextEQ36
		percent := currentSeverityDistanceEQ3EQ6 / maxSeverityEQ3EQ6
		n36 = availableDistance * percent
	}

	if nextScore, exists := cvss4Lookup[macroKey(eq1, eq2, eq3, eq4+1, eq5, eq6)]; exists {
		nExistingLower++
		availableDistance := value - nextScore
		percent := currentSeverityDistanceEQ4 / maxSeverityEQ4
		n4 = availableDistance * percent
	}
	if nextScore, exists := cvss4Lookup[macroKey(eq1, eq2, eq3, eq4, eq5+1, eq6)]; exists {
		nExistingLower++
		availableDistance := value - nextScore
		percent := currentSeverityDistanceEQ5 / step
		n5 = availableDistance * percent
	}

	if nExistingLower > 0 {
		meanDistance := (n1 + n2 + n36 + n4 + n5) / float64(nExistingLower)
		value -= meanDistance
	}
	if value < 0 {
		value = 0.0
	}
	if value > 10.0 {
		value = 10.0
	}
	return math.Floor(value*10.0+0.5) / 10.0, true
}
