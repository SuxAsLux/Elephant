package services

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// The example in RFC 8291, section 5.
const (
	rfcAuth      = "BTBZMqHH6r4Tts7J_aSIgg"
	rfcReceiver  = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	rfcSender    = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
	rfcSenderPub = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
	rfcSalt      = "DGv6ra1nlYgDCS1FRnbzlw"
	rfcMessage   = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := decodeB64(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEncryptPushMatchesTheRFC(t *testing.T) {
	sender, err := ecdh.P256().NewPrivateKey(mustB64(t, rfcSender))
	if err != nil {
		t.Fatal(err)
	}
	got, err := encryptPushWith([]byte("When I grow up, I want to be a watermelon"), rfcReceiver, rfcAuth, sender, mustB64(t, rfcSalt))
	if err != nil {
		t.Fatal(err)
	}
	if s := base64.RawURLEncoding.EncodeToString(got); s != rfcMessage {
		t.Errorf("got  %s\nwant %s", s, rfcMessage)
	}
}

func TestNewVapid(t *testing.T) {
	v, err := NewVapid(rfcSender, "mailto:a@example.org")
	if err != nil || v.PublicKey() != rfcSenderPub {
		t.Errorf("public key %q, err %v", v.PublicKey(), err)
	}
	if v, err := NewVapid("", ""); v != nil || err != nil || v.PublicKey() != "" {
		t.Errorf("no key should turn Web Push off, got %v, %v", v, err)
	}
	for _, bad := range []string{"not base64!", "AAAA", strings.Repeat("A", 43)} {
		if v, err := NewVapid(bad, ""); err == nil || v != nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestValidatePushKeys(t *testing.T) {
	if err := ValidatePushKeys(rfcReceiver, rfcAuth); err != nil {
		t.Error(err)
	}
	for _, k := range [][2]string{{rfcReceiver, ""}, {"", rfcAuth}, {rfcReceiver[:40], rfcAuth}, {rfcReceiver, "AAAA"}} {
		if ValidatePushKeys(k[0], k[1]) == nil {
			t.Errorf("%v was accepted", k)
		}
	}
}

func TestSendWebPush(t *testing.T) {
	v, err := NewVapid(rfcSender, "mailto:a@example.org")
	if err != nil {
		t.Fatal(err)
	}
	device, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusCreated
	var header http.Header
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	p := &PushService{client: newPushClient(true), vapid: v}
	key := base64.RawURLEncoding.EncodeToString(device.PublicKey().Bytes())
	send := func() (bool, error) {
		return p.sendWebPush(context.Background(), srv.URL+"/wp/secret", key, rfcAuth, messagePingTTL)
	}

	if gone, err := send(); gone || err != nil {
		t.Fatalf("gone=%v err=%v", gone, err)
	}
	for name, want := range map[string]string{"Content-Encoding": "aes128gcm", "Urgency": "high", "Ttl": "3600"} {
		if header.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, header.Get(name), want)
		}
	}
	if strings.Contains(string(body), "new_messages") {
		t.Error("the ping was sent in the clear")
	}

	token, pub, ok := strings.Cut(strings.TrimPrefix(header.Get("Authorization"), "vapid t="), ", k=")
	if !ok || pub != rfcSenderPub {
		t.Fatalf("Authorization = %q", header.Get("Authorization"))
	}
	parsed, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return &v.key.PublicKey, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithAudience(srv.URL), jwt.WithExpirationRequired())
	if err != nil || !parsed.Valid {
		t.Errorf("the token doesn't verify: %v", err)
	}

	status = http.StatusGone
	if gone, err := send(); !gone || err != nil {
		t.Errorf("410: gone=%v err=%v", gone, err)
	}
}
