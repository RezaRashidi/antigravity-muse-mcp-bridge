package auth

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

const (
	DomainSession  = "mcp-session"
	DomainArtifact = "artifact-url"
	DomainTaskTok  = "ephemeral-task"
)

type keySet struct {
	kid      string
	session  []byte
	artifact []byte
	taskTok  []byte
}

type signingState struct {
	current keySet
	prev    *keySet
}

func deriveDomainKey(secret, domain string) []byte {
	if secret == "" {
		return nil
	}
	dk, err := hkdf.Key(sha256.New, []byte(secret), []byte("agy-muse-mcp/v2"), domain, 32)
	if err != nil {
		return nil
	}
	return dk
}

func buildKeySet(secret, kid string) keySet {
	s := strings.TrimSpace(secret)
	if s == "" {
		return keySet{}
	}
	id := strings.TrimSpace(kid)
	if id == "" {
		id = "k1"
	}
	return keySet{
		kid:      id,
		session:  deriveDomainKey(s, DomainSession),
		artifact: deriveDomainKey(s, DomainArtifact),
		taskTok:  deriveDomainKey(s, DomainTaskTok),
	}
}

func (k keySet) subkey(domain string) []byte {
	switch domain {
	case DomainSession:
		return k.session
	case DomainArtifact:
		return k.artifact
	case DomainTaskTok:
		return k.taskTok
	default:
		return nil
	}
}

func buildSigningState(secret, kid, prevSecret, prevKID string) *signingState {
	st := &signingState{current: buildKeySet(secret, kid)}
	if strings.TrimSpace(prevSecret) != "" {
		p := buildKeySet(prevSecret, prevKID)
		st.prev = &p
	}
	return st
}

func signWithKey(key []byte, msg string) string {
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// SignDomain signs msg using the domain-separated HKDF subkey derived from the current signing secret.
func (g *Guard) SignDomain(domain, msg string, truncate int) string {
	st := g.signState.Load()
	if st == nil {
		return ""
	}
	sig := signWithKey(st.current.subkey(domain), msg)
	if truncate > 0 && len(sig) > truncate {
		return sig[:truncate]
	}
	return sig
}

// VerifyDomain verifies sig against the current HKDF subkey, then the optional previous rotation subkey.
func (g *Guard) VerifyDomain(domain, msg, gotSig string, truncate int) bool {
	st := g.signState.Load()
	if st == nil {
		return false
	}
	got := []byte(strings.ToLower(strings.TrimSpace(gotSig)))
	check := func(ks keySet) bool {
		wantStr := signWithKey(ks.subkey(domain), msg)
		if wantStr == "" {
			return false
		}
		if truncate > 0 && len(wantStr) > truncate {
			wantStr = wantStr[:truncate]
		}
		want := []byte(wantStr)
		return len(want) == len(got) && subtle.ConstantTimeCompare(want, got) == 1
	}
	if check(st.current) {
		return true
	}
	if st.prev != nil && check(*st.prev) {
		return true
	}
	return false
}
