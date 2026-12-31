package harnesskit

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ErrProductReleaseInputAbsent fails every preload gate until the reviewed product input exists.
var ErrProductReleaseInputAbsent = errors.New("reviewed product release input absent")

var (
	containerdVersionShape     = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)
	platformShape              = regexp.MustCompile(`^linux/[a-z0-9]+$`)
	distributionReferenceShape = regexp.MustCompile(distributionReferencePattern())
)

// ProductReleasePreloadInput is the schema-independent shape of the future preload input.
type ProductReleasePreloadInput struct {
	ReleaseArtifact  ProductReleaseArtifactInput
	ProbeLockReceive ProductReleaseProbeLockReceiveInput
	Import           ProductReleaseImportContract
}

// ProductReleaseArtifactInput identifies the reviewed release artifact by digest reference.
type ProductReleaseArtifactInput struct {
	DigestRef string
}

// ProductReleaseProbeLockReceiveInput records the exact receive invocation and received digests.
type ProductReleaseProbeLockReceiveInput struct {
	Command    []string
	DigestRefs []string
}

// ProductReleaseImportContract records the required measured import contract for every node.
type ProductReleaseImportContract struct {
	Platform           string
	NodeImageDigestRef string
	ContainerdVersion  string
	Command            []string
	ExpectedNodes      []string
	NodeRecords        []ProductReleaseNodeImportRecord
}

// ProductReleaseNodeImportRecord records the digest references visible on one node.
type ProductReleaseNodeImportRecord struct {
	Node       string
	DigestRefs []string
}

// ValidateProductReleasePreloadShape validates shape only; it is not product-input acceptance.
func ValidateProductReleasePreloadShape(input ProductReleasePreloadInput) error {
	if input.ReleaseArtifact.DigestRef == "" {
		return errors.New("missing release input")
	}
	if err := validateProductDigestRef(input.ReleaseArtifact.DigestRef); err != nil {
		return fmt.Errorf("release artifact: %w", err)
	}
	if err := validateProbeLockReceive(input.ProbeLockReceive); err != nil {
		return err
	}
	if err := validateImportContract(input.Import); err != nil {
		return err
	}
	return nil
}

// ValidateProductReleasePreloadInput is the fail-closed preload gate.
func ValidateProductReleasePreloadInput(input ProductReleasePreloadInput) error {
	if err := ValidateProductReleasePreloadShape(input); err != nil {
		return err
	}
	return fmt.Errorf("%w: no product input is accepted before mutation", ErrProductReleaseInputAbsent)
}

func validateProbeLockReceive(input ProductReleaseProbeLockReceiveInput) error {
	if len(input.Command) == 0 && len(input.DigestRefs) == 0 {
		return errors.New("missing probelock receive input")
	}
	documentedPrefix := []string{"probelock", "receive", "--release", "probe-release.json", "--pins"}
	if len(input.Command) != len(documentedPrefix)+3 {
		return fmt.Errorf("probelock receive command shape is invalid: %v", input.Command)
	}
	if !slices.Equal(input.Command[:len(documentedPrefix)], documentedPrefix) {
		return fmt.Errorf("probelock receive command shape is invalid: %v", input.Command)
	}
	for _, arg := range input.Command {
		if arg == "" || strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("probelock receive command contains an invalid argument")
		}
	}
	if len(input.DigestRefs) == 0 {
		return fmt.Errorf("probelock receive input has no digest references")
	}
	seen := map[string]bool{}
	for _, ref := range input.DigestRefs {
		if err := validateProductDigestRef(ref); err != nil {
			return fmt.Errorf("probelock receive digest reference: %w", err)
		}
		if seen[ref] {
			return fmt.Errorf("duplicate probelock receive digest reference %q", ref)
		}
		seen[ref] = true
	}
	return nil
}

func validateImportContract(input ProductReleaseImportContract) error {
	if input.Platform == "" && input.NodeImageDigestRef == "" && input.ContainerdVersion == "" &&
		len(input.Command) == 0 && len(input.ExpectedNodes) == 0 && len(input.NodeRecords) == 0 {
		return errors.New("missing measured import.sh contract")
	}
	if !platformShape.MatchString(input.Platform) {
		return fmt.Errorf("platform %q is not a linux architecture pair", input.Platform)
	}
	if err := validateDigestRef(input.NodeImageDigestRef); err != nil {
		return fmt.Errorf("node image: %w", err)
	}
	if !containerdVersionShape.MatchString(input.ContainerdVersion) {
		return fmt.Errorf("containerd version %q is not a semantic version", input.ContainerdVersion)
	}
	if len(input.Command) == 0 || (input.Command[0] != "import.sh" && !strings.HasSuffix(input.Command[0], "/import.sh")) {
		return fmt.Errorf("import command does not execute import.sh directly: %v", input.Command)
	}
	for _, arg := range input.Command {
		if arg == "" || strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("import command contains an invalid argument")
		}
	}
	expected, err := nodeSet("expected", input.ExpectedNodes)
	if err != nil {
		return err
	}
	if len(input.NodeRecords) == 0 {
		return errors.New("measured import.sh contract has no node records")
	}
	recorded := make([]string, 0, len(input.NodeRecords))
	for _, record := range input.NodeRecords {
		recorded = append(recorded, record.Node)
		if len(record.DigestRefs) == 0 {
			return fmt.Errorf("node %q has no measured digest references", record.Node)
		}
		seen := map[string]bool{}
		for _, ref := range record.DigestRefs {
			if err := validateProductDigestRef(ref); err != nil {
				return fmt.Errorf("node %q digest reference: %w", record.Node, err)
			}
			if seen[ref] {
				return fmt.Errorf("node %q repeats digest reference %q", record.Node, ref)
			}
			seen[ref] = true
		}
	}
	got, err := nodeSet("measured", recorded)
	if err != nil {
		return err
	}
	if !slices.Equal(expected, got) {
		return fmt.Errorf("measured import.sh nodes %v do not equal expected nodes %v", got, expected)
	}
	return nil
}

func nodeSet(label string, nodes []string) ([]string, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("%s node set is empty", label)
	}
	out := slices.Clone(nodes)
	slices.Sort(out)
	for i, node := range out {
		if node == "" || strings.TrimSpace(node) != node || strings.ContainsAny(node, " \t\n\r") {
			return nil, fmt.Errorf("%s node name %q is invalid", label, node)
		}
		if i > 0 && out[i-1] == node {
			return nil, fmt.Errorf("%s node %q is duplicated", label, node)
		}
	}
	return out, nil
}

func validateProductDigestRef(ref string) error {
	if err := validateDigestRef(ref); err != nil {
		return err
	}
	if isFixtureImageRef(ref) {
		return fmt.Errorf("fixture image reference %q cannot satisfy product-release mode", ref)
	}
	return nil
}

// distributionReferencePattern mirrors distribution/reference v0.6.0 regexp.go.
func distributionReferencePattern() string {
	optional := func(parts ...string) string {
		return `(?:` + strings.Join(parts, "") + `)?`
	}
	anyTimes := func(parts ...string) string {
		return `(?:` + strings.Join(parts, "") + `)*`
	}
	capture := func(parts ...string) string {
		return `(` + strings.Join(parts, "") + `)`
	}
	anchored := func(parts ...string) string {
		return `^` + strings.Join(parts, "") + `$`
	}

	alphanumeric := `[a-z0-9]+`
	separator := `(?:[._]|__|[-]+)`
	domainNameComponent := `(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])`
	optionalPort := `(?::[0-9]+)?`
	tag := `[\w][\w.-]{0,127}`
	digestPat := `[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*[:][[:xdigit:]]{32,}`
	ipv6address := `\[(?:[a-fA-F0-9:]+)\]`
	domainName := domainNameComponent + anyTimes(`\.`+domainNameComponent)
	host := `(?:` + domainName + `|` + ipv6address + `)`
	domainAndPort := host + optionalPort
	pathComponent := alphanumeric + anyTimes(separator+alphanumeric)
	remoteName := pathComponent + anyTimes(`/`+pathComponent)
	namePat := optional(domainAndPort+`/`) + remoteName
	return anchored(capture(namePat), optional(`:`, capture(tag)), optional(`@`, capture(digestPat)))
}

func validateDigestRef(ref string) error {
	matches := distributionReferenceShape.FindStringSubmatch(ref)
	if matches == nil || matches[3] == "" || !strings.HasPrefix(matches[3], "sha256:") {
		return fmt.Errorf("reference %q is not digest-pinned", ref)
	}
	digest := strings.TrimPrefix(matches[3], "sha256:")
	if !isLowerSHA256Hex(digest) {
		return fmt.Errorf("reference %q does not carry a 64-digit lowercase sha256 digest", ref)
	}
	return nil
}

func isLowerSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, digit := range value {
		if (digit < '0' || digit > '9') && (digit < 'a' || digit > 'f') {
			return false
		}
	}
	return true
}

func isFixtureImageRef(ref string) bool {
	repository, _, _ := strings.Cut(ref, "@sha256:")
	base := repository[strings.LastIndex(repository, "/")+1:]
	base, _, _ = strings.Cut(base, ":")
	return base == "kimera-operator" || base == "kimera-canary" || strings.HasPrefix(base, "kimera-kind-")
}
