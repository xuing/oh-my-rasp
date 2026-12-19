package control

import (
	"errors"
	"net/url"
)

// ValidateHTTPURL checks the URL every http(s) URL the contract takes must
// be: absolute, http or https, naming a host, and without a user name or
// password, which would be stored and shown wherever the URL is. Where a URL
// may point (public hosts, https only) is the rule of the feature that
// connects to it, not of the URL.
func ValidateHTTPURL(raw string) error {
	parsed, err := url.Parse(raw)
	switch {
	case err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https"):
		return errors.New("must be an http or https URL")
	case parsed.Hostname() == "":
		return errors.New("must name a host")
	case parsed.User != nil:
		return errors.New("must not hold a user name or password")
	}
	return nil
}
