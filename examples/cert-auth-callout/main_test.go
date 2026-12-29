package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

func authorize(t *testing.T, token string) (*jwt.UserClaims, error) {
	t.Helper()
	issuer, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	user, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := user.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	req := &jwt.AuthorizationRequest{UserNkey: pub}
	req.ConnectOptions.Token = token
	encoded, err := authorizer(issuer)(req)
	if err != nil {
		return nil, err
	}
	uc, err := jwt.DecodeUserClaims(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return uc, nil
}

func certificate(t *testing.T, commonName string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestAuthorizer_DeviceGetsOnlyItsSubjectsThroughTheGateway(t *testing.T) {
	uc, err := authorize(t, certificate(t, "device-42"))
	if err != nil {
		t.Fatal(err)
	}
	if !uc.ProxyRequired {
		t.Error("the certificate would be accepted from a client that is not the gateway")
	}
	for _, allow := range []jwt.StringList{uc.Pub.Allow, uc.Sub.Allow} {
		if !slices.Contains(allow, "devices.device-42.>") {
			t.Errorf("device cannot use its own subjects: %v", allow)
		}
		if slices.Contains(allow, "devices.>") {
			t.Errorf("device can use the subjects of others: %v", allow)
		}
	}
}

// Each of these names would widen devices.<name>.> or name another device.
func TestAuthorizer_RefusesNamesThatAreNotOneToken(t *testing.T) {
	for _, name := range []string{"", "*", ">", "a.b", "device 42", "device-42\n"} {
		if _, err := authorize(t, certificate(t, name)); err == nil {
			t.Errorf("common name %q was accepted", name)
		}
	}
}

func TestAuthorizer_RefusesAConnectionWithoutACertificate(t *testing.T) {
	if _, err := authorize(t, "not a certificate"); err == nil {
		t.Error("accepted")
	}
}
