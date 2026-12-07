// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Content is what Stamp learns from the rest of the rootfs tar.
type Content struct {
	// SHA1 maps the hex SHA-256 of each regular file to its hex SHA-1.
	SHA1 map[string]string
	// Paths maps each path in the tar to the hex SHA-256 of the last
	// regular file written there, or to "" for any other entry type. A nil
	// Paths leaves files whose content is not in the tar untouched.
	Paths map[string]string
	// Cargo maps the path of each SPDX document cargo-sbom wrote to the
	// sources it records, as cargoSources returns them.
	Cargo map[string]map[string]string
}

const (
	alpine   = "Organization: Alpine Linux"
	linuxKit = "Organization: LinuxKit"
	// pkg/alpine/register-sbom-pkg.sh ends the description of every package
	// EVE builds from source with this.
	builtFromSource = "(built from source)"
	// kernelPackage starts the ID of the kernel in the eve-kernel image.
	kernelPackage = "SPDXRef-docker.io-lfedge-eve-kernel-Package-"
	// kernelLicense is what COPYING in eve-kernel declares, with the GPL-2.0
	// ID the SPDX license list deprecated replaced by GPL-2.0-only.
	kernelLicense = "GPL-2.0-only WITH Linux-syscall-note"
)

// kernelCommit matches the eve-kernel commit that ends the version of the
// kernel EVE builds, such as 6.18.55-linuxkit-core-92df24b15f57.
var kernelCommit = regexp.MustCompile(`-([0-9a-f]{12})$`)

// apkRelease matches the -r<N> release suffix of a package Alpine built.
var apkRelease = regexp.MustCompile(`-r[0-9]+$`)

// imageRef splits a reference such as docker.io/lfedge/eve-rngd:<tag> into
// registry, repository and tag or digest. ok is false for a reference that
// names no image.
func imageRef(ref string) (registry, repo, version string, ok bool) {
	name := ref
	if i := strings.LastIndex(name, "@"); i >= 0 {
		name, version = name[:i], name[i+1:]
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		if version == "" {
			version = name[i+1:]
		}
		name = name[:i]
	}
	registry, repo, found := strings.Cut(name, "/")
	if !found || version == "" {
		return "", "", "", false
	}
	if !strings.ContainsAny(registry, ".:") && registry != "localhost" {
		registry, repo = "docker.io", name
	}
	return registry, repo, version, true
}

func dockerPURL(registry, repo, version string) string {
	p := "pkg:docker/" + repo + "@" + strings.ReplaceAll(version, ":", "%3A")
	if registry != "docker.io" {
		p += "?repository_url=" + registry
	}
	return p
}

func imageSupplier(repo string) string {
	switch strings.SplitN(repo, "/", 2)[0] {
	case "lfedge":
		return lfEdge
	case "linuxkit":
		return linuxKit
	}
	return ""
}

type pkgInfo struct {
	SPDXID           string        `json:"SPDXID"`
	Name             string        `json:"name"`
	VersionInfo      string        `json:"versionInfo"`
	Supplier         string        `json:"supplier"`
	LicenseDeclared  string        `json:"licenseDeclared"`
	DownloadLocation string        `json:"downloadLocation"`
	SourceInfo       string        `json:"sourceInfo"`
	Description      string        `json:"description"`
	PackageFileName  string        `json:"packageFileName"`
	ExternalRefs     []externalRef `json:"externalRefs"`
}

func (p pkgInfo) purl() string {
	for _, r := range p.ExternalRefs {
		if r.ReferenceType == "purl" {
			return r.ReferenceLocator
		}
	}
	return ""
}

// purlEscape percent-encodes s as a purl name or version: everything but
// letters, digits, ".-_~" and ":" (purl-spec clause 5.4).
func purlEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			strings.IndexByte(".-_~:", c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// sourcePURL is the purl of a package EVE builds from source. The scanner
// labels it pkg:apk because register-sbom-pkg.sh records it in the apk
// database, which would match it against the distro's package of the same
// name. purl-spec defines the generic type for upstream-from-distro packages.
func sourcePURL(p pkgInfo) string {
	purl := "pkg:generic/" + purlEscape(p.Name)
	if p.VersionInfo != "" {
		purl += "@" + purlEscape(p.VersionInfo)
	}
	return purl
}

// withPURL replaces the purl in refs, or adds one, keeping the other refs.
func withPURL(refs []externalRef, purl string) []externalRef {
	out := []externalRef{}
	added := false
	for _, r := range refs {
		if r.ReferenceType == "purl" {
			if added {
				continue
			}
			r.ReferenceLocator, added = purl, true
		}
		out = append(out, r)
	}
	if !added {
		out = append(out, externalRef{"PACKAGE-MANAGER", "purl", purl})
	}
	return out
}

// suppliersTxt maps package URLs to suppliers; update-suppliers.py adds to it.
//
//go:embed suppliers.txt
var suppliersTxt string

var suppliers = mustParse(parseSuppliers(suppliersTxt))

// licensesTxt maps package URLs to declared licenses; update-licenses.py adds
// to it.
//
//go:embed licenses.txt
var licensesTxt string

var licenses = mustParse(parseLicenses(licensesTxt))

func mustParse(m map[string]string, err error) map[string]string {
	if err != nil {
		panic(err)
	}
	return m
}

// parseSuppliers reads suppliers.txt: lines of a purl prefix and an SPDX
// supplier separated by a tab, skipping blank lines and lines starting with #.
func parseSuppliers(s string) (map[string]string, error) {
	return parseMap("suppliers.txt", s, false, func(v string) string {
		if !strings.HasPrefix(v, "Organization: ") && !strings.HasPrefix(v, "Person: ") {
			return "supplier must start with \"Organization: \" or \"Person: \""
		}
		return ""
	})
}

// parseLicenses reads licenses.txt, which has the format of suppliers.txt
// with an SPDX license expression in place of the supplier. A prefix may end
// in @<version>, which then takes precedence for that version.
func parseLicenses(s string) (map[string]string, error) {
	return parseMap("licenses.txt", s, true, func(v string) string {
		if !licenseExpr.MatchString(v) || !balancedParens(v) || v == "NOASSERTION" || v == "NONE" {
			return "want an SPDX license expression"
		}
		return ""
	})
}

// licenseExpr matches a license expression of SPDX license IDs or
// LicenseRef-s, operators and parentheses, without two operators in a row.
// balancedParens checks the parentheses.
var licenseExpr = regexp.MustCompile(`^\(*[A-Za-z0-9.+-]+\)*(?: (?:AND|OR|WITH) \(*[A-Za-z0-9.+-]+\)*)*$`)

// balancedParens reports whether every parenthesis in s is closed after it
// is opened.
func balancedParens(s string) bool {
	depth := 0
	for _, c := range s {
		switch c {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// parseMap reads lines of a purl prefix and a value separated by a tab,
// skipping blank lines and lines starting with #. withVersion allows a prefix
// to end in @<version>. invalid returns why a value is wrong, or "".
func parseMap(file, s string, withVersion bool, invalid func(string) string) (map[string]string, error) {
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, value, ok := strings.Cut(line, "\t")
		name, version, versioned := strings.Cut(prefix, "@")
		switch {
		case !ok || !strings.HasPrefix(prefix, "pkg:") || strings.ContainsAny(name, "?#") ||
			versioned && (!withVersion || version == "" || strings.ContainsAny(version, "@?#")):
			return nil, fmt.Errorf("%s:%d: want <purl prefix><tab><value>", file, n)
		case invalid(value) != "":
			return nil, fmt.Errorf("%s:%d: %s", file, n, invalid(value))
		case m[prefix] != "":
			return nil, fmt.Errorf("%s:%d: %s listed twice", file, n, prefix)
		}
		m[prefix] = value
	}
	return m, sc.Err()
}

// mappedSupplier looks up purl, without its version, qualifiers and subpath,
// in m, then each shorter run of its leading path segments, and returns the
// supplier of the longest match or "".
func mappedSupplier(m map[string]string, purl string) string {
	key, _, _ := strings.Cut(purl, "#")
	key, _, _ = strings.Cut(key, "?")
	key, _, _ = strings.Cut(key, "@")
	for strings.HasPrefix(key, "pkg:") {
		if s := m[key]; s != "" {
			return s
		}
		i := strings.LastIndexByte(key, '/')
		if i < 0 {
			break
		}
		key = key[:i]
	}
	return ""
}

// mappedLicense looks up purl, without its qualifiers and subpath, in m,
// then as mappedSupplier does.
func mappedLicense(m map[string]string, purl string) string {
	key, _, _ := strings.Cut(purl, "#")
	key, _, _ = strings.Cut(key, "?")
	if l := m[key]; l != "" {
		return l
	}
	return mappedSupplier(m, purl)
}

// knownSupplier names the supplier of a package the scanner left without one,
// or returns "" when it cannot tell.
func knownSupplier(p pkgInfo) string {
	purl := p.purl()
	switch {
	case strings.HasSuffix(p.Description, builtFromSource),
		strings.HasPrefix(purl, "pkg:golang/github.com/lf-edge/"),
		p.Name == "linux-kernel" && strings.HasPrefix(p.SPDXID, kernelPackage):
		return lfEdge
	// syft drops an apk maintainer it cannot parse, such as one whose email
	// domain has a hyphen (anchore/syft#5439), and gives some apk packages,
	// busybox among them, no purl.
	case (strings.HasPrefix(purl, "pkg:apk/") || strings.Contains(p.SPDXID, "-Package-apk-")) &&
		apkRelease.MatchString(p.VersionInfo):
		return alpine
	}
	return mappedSupplier(suppliers, purl)
}

// knownLicense returns the declared license of a package the scanner left
// without one, or "" when it cannot tell.
func knownLicense(p pkgInfo) string {
	if p.Name == "linux-kernel" && strings.HasPrefix(p.SPDXID, kernelPackage) {
		return kernelLicense
	}
	return mappedLicense(licenses, p.purl())
}

// fillPackage gives an image root, which linuxkit names after the image's
// repository and versions with its tag or digest, the image's purl and
// supplier, and fills in the suppliers, and outside image roots the declared
// licenses, the scanner left as NOASSERTION. It gives the kernel the
// eve-kernel commit it was built from as its downloadLocation.
func fillPackage(raw json.RawMessage, roots map[string]bool, c Content) (json.RawMessage, error) {
	var p pkgInfo
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	var po object
	if err := json.Unmarshal(raw, &po); err != nil {
		return nil, err
	}
	changed := false
	var err error
	set := func(key string, v any, after string) {
		if err == nil {
			po, err = po.set(key, v, after)
			changed = true
		}
	}
	supplier := p.Supplier
	sep := ":"
	if strings.Contains(p.VersionInfo, ":") {
		sep = "@"
	}
	if registry, repo, version, ok := imageRef(p.Name + sep + p.VersionInfo); roots[p.SPDXID] && ok {
		set("externalRefs", []externalRef{{"PACKAGE-MANAGER", "purl", dockerPURL(registry, repo, version)}}, "")
		if s := imageSupplier(repo); s != "" {
			supplier = s
			set("supplier", s, "versionInfo")
		}
	}
	noLocation := p.DownloadLocation == "" || p.DownloadLocation == "NOASSERTION"
	workspaceCrate := false
	if p.purl() == "" {
		workspaceCrate = cargoSource(p, c) == "NONE"
	}
	if m := kernelCommit.FindStringSubmatch(p.VersionInfo); m != nil && noLocation &&
		p.Name == "linux-kernel" && strings.HasPrefix(p.SPDXID, kernelPackage) {
		set("downloadLocation", "git+https://github.com/lf-edge/eve-kernel@"+m[1], "supplier")
	}
	if supplier == "" || supplier == "NOASSERTION" {
		s := knownSupplier(p)
		if s == "" && workspaceCrate {
			s = mappedSupplier(suppliers, "pkg:cargo/"+purlEscape(p.Name))
		}
		if s != "" {
			set("supplier", s, "versionInfo")
		}
	}
	if noLicense(p.LicenseDeclared) && !roots[p.SPDXID] {
		if l := knownLicense(p); l != "" {
			set("licenseDeclared", l, "licenseConcluded")
		}
	}
	if strings.HasSuffix(p.Description, builtFromSource) {
		if purl := sourcePURL(p); purl != p.purl() {
			set("externalRefs", withPURL(p.ExternalRefs, purl), "")
		}
	}
	if err != nil || !changed {
		return raw, err
	}
	return json.Marshal(po)
}

func noLicense(l string) bool {
	return l == "" || l == "NOASSERTION"
}

// scannerID strips the image scope linuxkit puts in front of a package ID,
// leaving the ID the scanner gave it, which ends in a hash of the package.
func scannerID(id string) string {
	if i := strings.Index(id, "-Package-"); i >= 0 {
		return id[i+1:]
	}
	return id
}

// imageScope returns the image scope linuxkit puts in front of a package ID,
// or "" for an ID without one.
func imageScope(id string) string {
	if i := strings.Index(id, "-Package-"); i >= 0 {
		return id[:i]
	}
	return ""
}

// purlDistro returns the distro qualifier of a purl, or "" if it has none.
func purlDistro(purl string) string {
	_, q, _ := strings.Cut(purl, "?")
	for _, kv := range strings.Split(q, "&") {
		if v, ok := strings.CutPrefix(kv, "distro="); ok {
			return v
		}
	}
	return ""
}

// fillPURLs gives a package without a purl the purl of the other copies of
// it, the packages with the same scanner ID, name and version, when they all
// agree on one. The images in the rootfs each carry their own copy of a
// shared package, and the scanner leaves the purl off some of them. An image
// whose apk database lists one alpine-release package is on that release, so
// only the copies whose distro qualifier is "alpine-<release>" or absent
// count for its packages: a copy from an image on another point release is
// the same package under another label. It returns how many copies it filled.
func fillPURLs(pkgs []json.RawMessage) (int, error) {
	type key struct{ id, name, version string }
	keyOf := func(raw json.RawMessage) (key, pkgInfo, error) {
		var p pkgInfo
		err := json.Unmarshal(raw, &p)
		return key{scannerID(p.SPDXID), p.Name, p.VersionInfo}, p, err
	}
	purls := map[key]map[string]bool{}
	releases := map[string]map[string]bool{}
	for _, raw := range pkgs {
		k, p, err := keyOf(raw)
		if err != nil {
			return 0, err
		}
		if purl := p.purl(); purl != "" {
			if purls[k] == nil {
				purls[k] = map[string]bool{}
			}
			purls[k][purl] = true
		}
		if scope := imageScope(p.SPDXID); scope != "" && p.Name == "alpine-release" {
			if releases[scope] == nil {
				releases[scope] = map[string]bool{}
			}
			v, _, _ := strings.Cut(p.VersionInfo, "-r")
			releases[scope]["alpine-"+v] = true
		}
	}
	n := 0
	for i, raw := range pkgs {
		k, p, err := keyOf(raw)
		if err != nil {
			return 0, err
		}
		if p.purl() != "" {
			continue
		}
		candidates := purls[k]
		if r := releases[imageScope(p.SPDXID)]; len(r) == 1 {
			own := map[string]bool{}
			for c := range candidates {
				if d := purlDistro(c); d == "" || r[d] {
					own[c] = true
				}
			}
			candidates = own
		}
		if len(candidates) != 1 {
			continue
		}
		var purl string
		for p := range candidates {
			purl = p
		}
		var obj object
		if err := json.Unmarshal(raw, &obj); err != nil {
			return 0, err
		}
		refs := append(p.ExternalRefs, externalRef{"PACKAGE-MANAGER", "purl", purl})
		if obj, err = obj.set("externalRefs", refs, ""); err != nil {
			return 0, err
		}
		if pkgs[i], err = json.Marshal(obj); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

type checksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

// reconcileFile matches a file whose SHA256 is in no tar entry against the
// tar by path. linuxkit leaves etc/hostname out of every image and writes its
// own etc/hosts (moby/build/image.go), so the scanner hashed files that do
// not ship as hashed. keep is false for a file absent from the tar; a file
// linuxkit replaced takes the SHA256 of the replacement.
func reconcileFile(raw json.RawMessage, c Content) (out json.RawMessage, keep bool, err error) {
	if c.Paths == nil {
		return raw, true, nil
	}
	var f struct {
		FileName  string     `json:"fileName"`
		Checksums []checksum `json:"checksums"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, false, err
	}
	var sum256 string
	for _, cs := range f.Checksums {
		if cs.Algorithm == "SHA256" {
			sum256 = cs.ChecksumValue
		}
	}
	if _, ok := c.SHA1[sum256]; ok || sum256 == "" {
		return raw, true, nil
	}
	shipped, ok := c.Paths[strings.Trim(path.Clean(f.FileName), "/")]
	switch {
	case !ok:
		return nil, false, nil
	case shipped == "":
		return raw, true, nil
	}
	var obj object
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false, err
	}
	if obj, err = obj.set("checksums", []checksum{{"SHA256", shipped}}, ""); err != nil {
		return nil, false, err
	}
	out, err = json.Marshal(obj)
	return out, true, err
}

// fillFile adds the SHA1 checksum SPDX 2.3 section 8.4 requires, looked up by
// the file's SHA256. It reports whether the file has a SHA1 afterwards.
func fillFile(raw json.RawMessage, c Content) (json.RawMessage, bool, error) {
	var f struct {
		Checksums []checksum `json:"checksums"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, false, err
	}
	var sum256 string
	for _, cs := range f.Checksums {
		switch cs.Algorithm {
		case "SHA1":
			return raw, true, nil
		case "SHA256":
			sum256 = cs.ChecksumValue
		}
	}
	sum1, ok := c.SHA1[sum256]
	if !ok {
		return raw, false, nil
	}
	var obj object
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false, err
	}
	obj, err := obj.set("checksums", append(f.Checksums, checksum{"SHA1", sum1}), "")
	if err != nil {
		return nil, false, err
	}
	out, err := json.Marshal(obj)
	return out, true, err
}
