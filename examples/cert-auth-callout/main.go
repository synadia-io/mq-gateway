// Command cert-auth-callout is a NATS auth callout service for clients that
// MQ Gateway authenticates by TLS client certificate. It maps the common name
// of the certificate to a NATS user that may use only its own subjects.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"regexp"
	"syscall"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/synadia-io/callout.go"
)

// account is the NATS account that devices are placed in.
const account = "DEVICES"

// The name becomes a subject token, so a name with a dot or a wildcard would
// give a device the subjects of others.
var deviceName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func main() {
	url := flag.String("server", nats.DefaultURL, "NATS server URL")
	user := flag.String("user", "auth", "NATS user of this service, whose password is in $AUTH_PASSWORD")
	issuerFile := flag.String("issuer", "keys/issuer.nk", "file with the account seed that signs users")
	flag.Parse()

	if err := run(*url, *user, os.Getenv("AUTH_PASSWORD"), *issuerFile); err != nil {
		log.Fatal(err)
	}
}

func run(url, user, password, issuerFile string) error {
	seed, err := os.ReadFile(issuerFile)
	if err != nil {
		return err
	}
	issuer, err := nkeys.ParseDecoratedNKey(seed)
	if err != nil {
		return fmt.Errorf("%s: %w", issuerFile, err)
	}

	nc, err := nats.Connect(url, nats.UserInfo(user, password), nats.MaxReconnects(-1))
	if err != nil {
		return err
	}
	defer nc.Close()

	svc, err := callout.NewAuthorizationService(nc,
		callout.Name("cert-auth-callout"),
		callout.Authorizer(authorizer(issuer)),
		callout.ResponseSignerKey(issuer),
	)
	if err != nil {
		return err
	}
	defer svc.Stop()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	return nil
}

func authorizer(issuer nkeys.KeyPair) callout.AuthorizerFn {
	return func(req *jwt.AuthorizationRequest) (string, error) {
		// The gateway has verified the certificate against its tls.ca.
		// req.TLS describes the gateway's own connection, not the client's.
		cert, err := parseCertificate(req.ConnectOptions.Token)
		if err != nil {
			return "", err
		}
		name := cert.Subject.CommonName
		if !deviceName.MatchString(name) {
			return "", fmt.Errorf("common name %q is not a device name", name)
		}

		uc := jwt.NewUserClaims(req.UserNkey)
		uc.Name = name
		uc.Audience = account
		// A certificate is public. Without this, anyone who can reach NATS
		// could send a device's certificate and become that device.
		uc.ProxyRequired = true
		grant(&uc.Permissions, "devices."+name)
		return uc.Encode(issuer)
	}
}

func parseCertificate(token string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(token))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no client certificate in auth_token")
	}
	return x509.ParseCertificate(block.Bytes)
}

// grant lets a device use its own subjects. The rest is $client_permissions
// from `mq-gateway generate --format nats-server` for gateway.yaml, which the
// gateway needs to serve the device. Generate it again when the bindings
// change.
func grant(p *jwt.Permissions, own string) {
	p.Pub.Allow.Add(
		own, own+".>",
		"$SYS.REQ.USER.INFO",
		"$JS.API.STREAM.INFO.DEVICES",
		"$JS.API.CONSUMER.CREATE.DEVICES.>",
		"$JS.API.CONSUMER.INFO.DEVICES.*",
		"$JS.API.CONSUMER.DELETE.DEVICES.*",
		"$JS.API.CONSUMER.MSG.NEXT.DEVICES.*",
		"$JS.ACK.DEVICES.>",
	)
	p.Pub.Deny.Add("$MQG.alive.>")
	p.Sub.Allow.Add(own, own+".>", "_INBOX.>", "$MQG.reply.>")
	p.Sub.Deny.Add("$MQG.alive.>")
	p.Resp = &jwt.ResponsePermission{MaxMsgs: 1}
}
