// Package auth implements password hashing, TOTP and roles.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // RFC 6238 default, used by authenticator apps
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	ReadOnly = "readonly"
	Operator = "operator"
	Admin    = "admin"
)

var rank = map[string]int{ReadOnly: 1, Operator: 2, Admin: 3}

func ValidRole(r string) bool { return rank[r] > 0 }

// Allows reports whether role have satisfies role need.
func Allows(have, need string) bool { return rank[have] > 0 && rank[have] >= rank[need] }

// NewToken returns 256 random bits and the hash under which to store them.
func NewToken() (token, hash string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, TokenHash(token)
}

func TokenHash(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

const argonTime, argonMemory, argonThreads = 2, 19 * 1024, 1 // OWASP minimum

func HashPassword(pw string) (string, error) {
	if len(pw) < 12 {
		return "", errors.New("password must be at least 12 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, 32)
	return fmt.Sprintf("argon2id$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func CheckPassword(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 3 || p[0] != "argon2id" {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(p[1])
	want, err2 := base64.RawStdEncoding.DecodeString(p[2])
	if err1 != nil || err2 != nil {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func NewTOTPSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b32.EncodeToString(b)
}

// TOTPCode returns the six-digit code for a 30-second counter.
func TOTPCode(secret string, counter int64) (string, error) {
	key, err := b32.DecodeString(secret)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha1.New, key)
	_ = binary.Write(m, binary.BigEndian, uint64(counter)) // a hash never fails to write
	s := m.Sum(nil)
	off := s[len(s)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[off:])&0x7fffffff)%1_000_000), nil
}

// CheckTOTP accepts one step of clock skew. It returns the counter used, which
// the caller stores so that a code cannot be replayed.
func CheckTOTP(secret, code string, last int64, now time.Time) (int64, bool) {
	c := now.Unix() / 30
	for _, n := range []int64{c - 1, c, c + 1} {
		want, err := TOTPCode(secret, n)
		if err == nil && n > last && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return n, true
		}
	}
	return 0, false
}
