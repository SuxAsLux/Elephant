package services

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Web Push (RFC 8030) with VAPID (RFC 8292) and message encryption (RFC 8291).
// Google's push service only takes pings sent this way, which is what lets the
// app get notifications without a separate distributor app. It needs a key:
// set VAPID_PRIVATE_KEY. Without one, pings are sent as before.

const (
	webPushRecordSize = 4096
	vapidLifetime     = 12 * time.Hour
)

// ErrInvalidPushKeys is returned for keys a message can't be encrypted with.
var ErrInvalidPushKeys = errors.New("invalid push keys")

// Vapid signs requests to push services, so they know who is sending.
type Vapid struct {
	key     *ecdsa.PrivateKey
	public  string
	subject string
}

func decodeB64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(s), "="))
}

// NewVapid reads a private key: 32 bytes, base64url. An empty one means Web
// Push is off, and gives nil.
func NewVapid(private, subject string) (*Vapid, error) {
	if strings.TrimSpace(private) == "" {
		return nil, nil
	}
	raw, err := decodeB64(private)
	if err != nil {
		return nil, errors.New("VAPID_PRIVATE_KEY is not base64url")
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, errors.New("VAPID_PRIVATE_KEY is not a P-256 private key")
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return &Vapid{key: key, public: base64.RawURLEncoding.EncodeToString(pub), subject: subject}, nil
}

// PublicKey is what the app registers with. Empty when Web Push is off.
func (v *Vapid) PublicKey() string {
	if v == nil {
		return ""
	}
	return v.public
}

func (v *Vapid) authorization(endpoint string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "", errors.New("push endpoint is not a valid URL")
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"aud": u.Scheme + "://" + u.Host,
		"exp": now.Add(vapidLifetime).Unix(),
		"sub": v.subject,
	}).SignedString(v.key)
	if err != nil {
		return "", err
	}
	return "vapid t=" + token + ", k=" + v.public, nil
}

func parsePushKeys(p256dh, auth string) (*ecdh.PublicKey, []byte, error) {
	rawKey, err := decodeB64(p256dh)
	if err != nil {
		return nil, nil, ErrInvalidPushKeys
	}
	pub, err := ecdh.P256().NewPublicKey(rawKey)
	if err != nil {
		return nil, nil, ErrInvalidPushKeys
	}
	secret, err := decodeB64(auth)
	if err != nil || len(secret) != 16 {
		return nil, nil, ErrInvalidPushKeys
	}
	return pub, secret, nil
}

// ValidatePushKeys checks the keys an app registers.
func ValidatePushKeys(p256dh, auth string) error {
	_, _, err := parsePushKeys(p256dh, auth)
	return err
}

// encryptPush encrypts a message for one device (RFC 8291, aes128gcm).
func encryptPush(plain []byte, p256dh, auth string) ([]byte, error) {
	sender, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encryptPushWith(plain, p256dh, auth, sender, salt)
}

func encryptPushWith(plain []byte, p256dh, auth string, sender *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	receiver, secret, err := parsePushKeys(p256dh, auth)
	if err != nil {
		return nil, err
	}
	shared, err := sender.ECDH(receiver)
	if err != nil {
		return nil, err
	}
	senderPub := sender.PublicKey().Bytes()

	prkKey, err := hkdf.Extract(sha256.New, shared, secret)
	if err != nil {
		return nil, err
	}
	info := "WebPush: info\x00" + string(receiver.Bytes()) + string(senderPub)
	ikm, err := hkdf.Expand(sha256.New, prkKey, info, 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	out.Write(salt)
	_ = binary.Write(&out, binary.BigEndian, uint32(webPushRecordSize))
	out.WriteByte(byte(len(senderPub)))
	out.Write(senderPub)
	// 0x02 marks the last (here, the only) record.
	record := append(append([]byte{}, plain...), 0x02)
	out.Write(gcm.Seal(nil, nonce, record, nil))
	return out.Bytes(), nil
}

// VapidPublicKey is the key apps register with, or "" when Web Push is off.
func (p *PushService) VapidPublicKey() string { return p.vapid.PublicKey() }

// sendWebPush sends the ping the way push services such as Google's want it.
func (p *PushService) sendWebPush(ctx context.Context, endpoint, p256dh, auth string, ttl time.Duration) (gone bool, err error) {
	body, err := encryptPush([]byte(pushPayload), p256dh, auth)
	if err != nil {
		return false, fmt.Errorf("could not encrypt the ping: %w", err)
	}
	authorization, err := p.vapid.authorization(endpoint, time.Now())
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", strconv.Itoa(int(ttl.Seconds())))
	// Wakes a sleeping phone instead of waiting until it is next in use.
	req.Header.Set("Urgency", "high")
	return p.do(req)
}
