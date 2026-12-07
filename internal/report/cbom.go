package report

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/brandonhon/pqc-audit/internal/audit"
)

// CycloneDX 1.6 CBOM (cryptography bill of materials) shapes. Only the
// fields this tool fills are modelled.
type cdxBOM struct {
	BOMFormat    string    `json:"bomFormat"`
	SpecVersion  string    `json:"specVersion"`
	SerialNumber string    `json:"serialNumber"`
	Version      int       `json:"version"`
	Metadata     cdxMeta   `json:"metadata"`
	Components   []cdxComp `json:"components"`
}

type cdxMeta struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []cdxTool `json:"components"`
	} `json:"tools"`
	Component cdxSubject `json:"component"`
}

type cdxTool struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxSubject struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type cdxComp struct {
	Type             string       `json:"type"`
	BOMRef           string       `json:"bom-ref"`
	Name             string       `json:"name"`
	Evidence         *cdxEvidence `json:"evidence,omitempty"`
	CryptoProperties cdxCrypto    `json:"cryptoProperties"`
	Properties       []cdxProp    `json:"properties,omitempty"`
}

type cdxEvidence struct {
	Occurrences []cdxOcc `json:"occurrences"`
}

type cdxOcc struct {
	Location string `json:"location"`
}

type cdxProp struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxCrypto struct {
	AssetType           string        `json:"assetType"`
	AlgorithmProperties *cdxAlgorithm `json:"algorithmProperties,omitempty"`
	CertificateProps    *cdxCert      `json:"certificateProperties,omitempty"`
	MaterialProps       *cdxMaterial  `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProps       *cdxProtocol  `json:"protocolProperties,omitempty"`
}

type cdxAlgorithm struct {
	Primitive              string   `json:"primitive"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	Curve                  string   `json:"curve,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
	NISTQuantumLevel       *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxCert struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat"`
}

type cdxMaterial struct {
	Type         string `json:"type"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type cdxProtocol struct {
	Type           string           `json:"type"`
	Version        string           `json:"version,omitempty"`
	CipherSuites   []cdxCipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string         `json:"cryptoRefArray,omitempty"`
}

type cdxCipherSuite struct {
	Name string `json:"name"`
}

// quantumLevel is the NIST post-quantum security category of an algorithm
// name: 0 for classical public-key algorithms, -1 when unknown.
func quantumLevel(name string) int {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "mlkem1024"), strings.Contains(n, "ml-kem-1024"), strings.Contains(n, "ml-dsa-87"):
		return 5
	case strings.Contains(n, "mlkem768"), strings.Contains(n, "ml-kem-768"), strings.Contains(n, "ml-dsa-65"):
		return 3
	case strings.Contains(n, "ml-dsa-44"):
		return 2
	case strings.Contains(n, "mlkem512"), strings.Contains(n, "ml-kem-512"):
		return 1
	case strings.Contains(n, "sntrup"):
		return -1 // post-quantum, but not a NIST algorithm
	case strings.Contains(n, "rsa"), strings.Contains(n, "ecdsa"), strings.Contains(n, "ed25519"), strings.Contains(n, "dsa"),
		strings.Contains(n, "x25519"), strings.Contains(n, "curve25519"), strings.Contains(n, "ecdh"), strings.Contains(n, "p256"),
		strings.Contains(n, "p384"), strings.Contains(n, "p521"), strings.Contains(n, "diffie-hellman"), strings.Contains(n, "secp"):
		return 0
	}
	return -1
}

// curveNames maps NIST curve names to the names CycloneDX uses.
var curveNames = map[string]string{"P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1"}

// uuid4 makes a random UUID for the BOM's serial number.
func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// cbomBuilder collects components, adding each algorithm once.
type cbomBuilder struct {
	comps []cdxComp
	algs  map[string]string // algorithm key -> bom-ref
	n     int
}

// ref makes a unique bom-ref.
func (c *cbomBuilder) ref(prefix string) string {
	c.n++
	return fmt.Sprintf("%s-%d", prefix, c.n)
}

// algorithm returns the bom-ref of an algorithm component, adding it once.
func (c *cbomBuilder) algorithm(name, primitive, param, curve string, funcs ...string) string {
	key := name + "|" + primitive + "|" + param + "|" + curve
	if r, ok := c.algs[key]; ok {
		return r
	}
	r := c.ref("algorithm")
	props := &cdxAlgorithm{Primitive: primitive, ParameterSetIdentifier: param, Curve: curveNames[curve], CryptoFunctions: funcs}
	if l := quantumLevel(name); l >= 0 {
		props.NISTQuantumLevel = &l
	}
	display := name
	if param != "" {
		display += "-" + param
	} else if curve != "" {
		display += "-" + curve
	}
	c.comps = append(c.comps, cdxComp{Type: "cryptographic-asset", BOMRef: r, Name: display,
		CryptoProperties: cdxCrypto{AssetType: "algorithm", AlgorithmProperties: props}})
	c.algs[key] = r
	return r
}

// keyAlgorithm adds (once) the algorithm of a key and returns its bom-ref.
func (c *cbomBuilder) keyAlgorithm(a audit.Asset) string {
	param := ""
	if a.Size > 0 {
		param = fmt.Sprint(a.Size)
	}
	prim := "signature"
	if a.Use == "age" || strings.Contains(a.Algorithm, "KEM") || a.Algorithm == "X25519" {
		prim = "kem"
	}
	return c.algorithm(a.Algorithm, prim, param, a.Curve)
}

// material adds a public key found at location and returns its bom-ref.
func (c *cbomBuilder) material(a audit.Asset, location string) string {
	r := c.ref("key")
	c.comps = append(c.comps, cdxComp{Type: "cryptographic-asset", BOMRef: r, Name: a.Algorithm + " public key",
		Evidence: &cdxEvidence{Occurrences: []cdxOcc{{Location: location}}},
		CryptoProperties: cdxCrypto{AssetType: "related-crypto-material",
			MaterialProps: &cdxMaterial{Type: "public-key", AlgorithmRef: c.keyAlgorithm(a), Size: a.Size}},
		Properties: useProp(a.Use)})
	return r
}

// useProp records what a key is used for as a CycloneDX property.
func useProp(use string) []cdxProp {
	if use == "" {
		return nil
	}
	return []cdxProp{{Name: "pqc-audit:use", Value: use}}
}

// add turns one inventory record into CBOM components.
func (c *cbomBuilder) add(a audit.Asset) {
	switch a.Kind {
	case "key":
		c.material(a, a.Location)
	case "certificate":
		keyRef := c.material(a, a.Location)
		sigRef := c.algorithm(a.SigAlg, "signature", "", "", "sign", "verify")
		r := c.ref("certificate")
		c.comps = append(c.comps, cdxComp{Type: "cryptographic-asset", BOMRef: r, Name: a.Subject,
			Evidence: &cdxEvidence{Occurrences: []cdxOcc{{Location: a.Location}}},
			CryptoProperties: cdxCrypto{AssetType: "certificate", CertificateProps: &cdxCert{
				SubjectName: a.Subject, IssuerName: a.Issuer, NotValidBefore: a.NotBefore, NotValidAfter: a.NotAfter,
				SignatureAlgorithmRef: sigRef, SubjectPublicKeyRef: keyRef, CertificateFormat: "X.509"}},
			Properties: useProp(a.Use)})
	case "protocol":
		var refs []string
		for _, kx := range a.KeyExchange {
			if strings.HasPrefix(kx, "ext-info-") || strings.HasPrefix(kx, "kex-strict-") {
				continue // SSH extension markers, not algorithms
			}
			prim := "other"
			switch l := quantumLevel(kx); {
			case l == 0:
				prim = "key-agree"
			case l > 0 || strings.Contains(kx, "sntrup"):
				prim = "kem"
			}
			funcs := []string{"keygen", "encapsulate", "decapsulate"}
			if prim != "kem" {
				funcs = []string{"keygen", "keyderive"}
			}
			refs = append(refs, c.algorithm(kx, prim, "", "", funcs...))
		}
		p := &cdxProtocol{Type: a.Protocol, CryptoRefArray: refs}
		for _, s := range a.Ciphers {
			p.CipherSuites = append(p.CipherSuites, cdxCipherSuite{Name: s})
		}
		// The highest version offered, e.g. "TLS 1.3" -> "1.3", or "2.0" for SSH.
		switch a.Protocol {
		case "tls":
			best := ""
			for _, v := range a.Versions {
				if v = strings.TrimPrefix(v, "TLS "); v > best {
					best = v
				}
			}
			p.Version = best
		case "ssh":
			p.Version = "2.0"
		}
		var props []cdxProp
		if len(a.Versions) > 0 {
			props = append(props, cdxProp{Name: "pqc-audit:versions", Value: strings.Join(a.Versions, ", ")})
		}
		c.comps = append(c.comps, cdxComp{Type: "cryptographic-asset", BOMRef: c.ref("protocol"), Name: strings.ToUpper(a.Protocol),
			Evidence:         &cdxEvidence{Occurrences: []cdxOcc{{Location: a.Location}}},
			CryptoProperties: cdxCrypto{AssetType: "protocol", ProtocolProps: p}, Properties: props})
	}
}

// CBOM writes the report's inventory as a CycloneDX 1.6 CBOM.
func CBOM(w io.Writer, rep *Report) error {
	c := &cbomBuilder{algs: map[string]string{}}
	var targets []string
	for _, run := range rep.Runs {
		targets = append(targets, run.TargetLabel())
		assets := append([]audit.Asset{}, run.Assets...)
		sort.SliceStable(assets, func(i, j int) bool { return assets[i].Kind < assets[j].Kind })
		for _, a := range assets {
			c.add(a)
		}
	}
	bom := cdxBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + uuid4(), Version: 1,
		Components: c.comps}
	if bom.Components == nil {
		bom.Components = []cdxComp{}
	}
	bom.Metadata.Timestamp = rep.Generated.UTC().Format(time.RFC3339)
	bom.Metadata.Tools.Components = []cdxTool{{Type: "application", Name: rep.Tool, Version: rep.Version}}
	bom.Metadata.Component = cdxSubject{Type: "device", Name: rep.Host, Description: "Audited: " + strings.Join(targets, ", ")}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

// Formats lists the report formats, for flags and the API.
var Formats = []string{"text", "markdown", "json", "csv", "pdf", "cbom"}

// Write renders rep in the named format.
func Write(w io.Writer, rep *Report, format string, o TextOptions) error {
	switch format {
	case "text":
		return Text(w, rep, o)
	case "markdown", "md":
		return Markdown(w, rep)
	case "json":
		return JSON(w, rep)
	case "cbom", "cyclonedx":
		return CBOM(w, rep)
	case "csv":
		return CSV(w, rep)
	case "pdf":
		return PDF(w, rep)
	}
	return fmt.Errorf("unknown format %q (use %s)", format, strings.Join(Formats, ", "))
}
