package npmdiff

import (
	"context"
	"crypto/sha1" //nolint:gosec // very old packages have nothing better
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// DefaultRegistry is the public npm registry.
const DefaultRegistry = "https://registry.npmjs.org"

const (
	maxMeta    = 4 << 20
	maxTarball = 128 << 20
)

// Registry reads package versions. It never sends a token.
type Registry struct {
	Base string
	HTTP *http.Client
}

// Version is what the registry says about one version.
type Version struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
	Maintainers  []Person          `json:"maintainers"`
	Publisher    struct {
		Name    string `json:"name"`
		Trusted *struct {
			ID string `json:"id"`
		} `json:"trustedPublisher"`
		Approver *Person `json:"approver"`
	} `json:"_npmUser"`
	Dist struct {
		Tarball      string          `json:"tarball"`
		Integrity    string          `json:"integrity"`
		Shasum       string          `json:"shasum"`
		Attestations json.RawMessage `json:"attestations"`
	} `json:"dist"`
}

// Person is an npm account. The registry also sends an email address, which
// is not read.
type Person struct {
	Name string `json:"name"`
}

var (
	packageName = regexp.MustCompile(`^(?:@[a-z0-9~-][a-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*$`)
	versionName = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]*$`)
)

func (r *Registry) client() *http.Client {
	hc := http.Client{Timeout: 2 * time.Minute}
	if r.HTTP != nil {
		hc = *r.HTTP
	}
	// The registry answers directly. A redirect would lead to a host that
	// nobody checked.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &hc
}

func (r *Registry) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "blastmap")
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // only read from
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, errors.New("the registry does not know this package or version; removed malware is also not available")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the registry answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("the answer is larger than %d MB", limit>>20)
	}
	return b, nil
}

// Version reads one version, or a tag such as latest.
func (r *Registry) Version(ctx context.Context, name, version string) (*Version, error) {
	if !packageName.MatchString(name) || len(name) > 214 {
		return nil, fmt.Errorf("%q is not a package name", name)
	}
	if !versionName.MatchString(version) {
		return nil, fmt.Errorf("%q is not a version", version)
	}
	b, err := r.get(ctx, strings.TrimSuffix(r.Base, "/")+"/"+url.PathEscape(name)+"/"+url.PathEscape(version), maxMeta)
	if err != nil {
		return nil, fmt.Errorf("%s@%s: %w", name, version, err)
	}
	v := &Version{}
	if err := json.Unmarshal(b, v); err != nil {
		return nil, fmt.Errorf("%s@%s: the registry sent something unexpected", name, version)
	}
	if v.Name != name {
		return nil, fmt.Errorf("%s@%s: the registry answered for %q", name, version, v.Name)
	}
	return v, nil
}

// Tarball downloads the archive of a version and compares it with the checksum
// from the registry.
func (r *Registry) Tarball(ctx context.Context, v *Version) ([]byte, error) {
	base, err := url.Parse(r.Base)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(v.Dist.Tarball)
	if err != nil || u.Host != base.Host || u.Scheme != base.Scheme || u.User != nil {
		return nil, fmt.Errorf("%s@%s: the archive is not on the registry", v.Name, v.Version)
	}
	b, err := r.get(ctx, u.String(), maxTarball)
	if err != nil {
		return nil, fmt.Errorf("%s@%s: %w", v.Name, v.Version, err)
	}
	if err := v.check(b); err != nil {
		return nil, fmt.Errorf("%s@%s: %w", v.Name, v.Version, err)
	}
	return b, nil
}

func (v *Version) check(data []byte) error {
	for _, x := range strings.Fields(v.Dist.Integrity) {
		want, ok := strings.CutPrefix(x, "sha512-")
		if !ok {
			continue
		}
		sum := sha512.Sum512(data)
		if subtle.ConstantTimeCompare([]byte(base64.StdEncoding.EncodeToString(sum[:])), []byte(want)) != 1 {
			return errors.New("the archive does not match its sha512 checksum")
		}
		return nil
	}
	sum := sha1.Sum(data) //nolint:gosec // very old packages have nothing better
	if v.Dist.Shasum == "" || !strings.EqualFold(hex.EncodeToString(sum[:]), v.Dist.Shasum) {
		return errors.New("the archive does not match its checksum, or there is none")
	}
	return nil
}
