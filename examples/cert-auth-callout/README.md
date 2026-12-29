# Auth callout for client certificates

A NATS auth callout service for clients that MQ Gateway authenticates by
TLS client certificate. It is built on
[callout.go](https://github.com/synadia-io/callout.go). Use it as a start
for your own service, with [Authenticate clients by
certificate](https://docs.synadia.com/mq-gateway/how-to/authenticate-clients-by-certificate).

For each client, the service:

1. Reads the certificate that the gateway sends as the NATS `auth_token`.
2. Takes the common name as the device name. It refuses a name that is not
   one subject token, such as `*` or `a.b`.
3. Returns a NATS user in the `DEVICES` account that can use only
   `devices.<name>` and `devices.<name>.>`.
4. Sets `proxy_required` on the user, so NATS accepts the certificate only
   from a gateway that it trusts.

## Requirements

- nats-server 2.12 or later
- MQ Gateway 0.4 or later
- Go, `openssl`, the [`nats` CLI](https://github.com/nats-io/natscli) and
  [MQTTX CLI](https://mqttx.app/cli)

## Run it

Run each command in this directory. Steps 2, 4 and 5 keep running, so give
each its own terminal.

1. Create test keys and certificates:

   ```sh
   ./setup.sh
   ```

2. Start NATS:

   ```sh
   nats-server -c nats-server.conf
   ```

3. Create the stream and the session bucket:

   ```sh
   export NATS_URL=nats://127.0.0.1:4222 NATS_USER=admin NATS_PASSWORD=admin-secret
   nats stream add DEVICES --subjects 'devices.>' --max-bytes 100MB \
     --max-consumers 5000 --deny-delete --deny-purge --defaults
   nats kv add MQTT_SESSIONS --history 1 --max-bucket-size 10MB
   ```

4. Start the callout service:

   ```sh
   AUTH_PASSWORD=auth-secret go run .
   ```

5. Start the gateway:

   ```sh
   mq-gateway --config gateway.yaml
   ```

6. Publish as `device-42`, with its certificate and no username:

   ```sh
   mqttx pub -h localhost -p 8883 -l mqtts --ca certs/ca.pem \
     --cert certs/device-42.pem --key certs/device-42-key.pem \
     -V 5 -q 1 -t devices/device-42/temp -m 21.5
   ```

   MQTTX prints `Message published`. With `-t devices/device-43/temp`, it
   prints `Not authorized`.

7. Send the same certificate to NATS without the gateway:

   ```sh
   nats --server nats://127.0.0.1:4222 --token="$(cat certs/device-42.pem)" \
     pub devices.device-42.temp 99
   ```

   NATS refuses the connection with `Authorization Violation`. Run this in
   a terminal without the variables from step 3.

## Change it for your devices

- **Identity and permissions** are in `authorizer` and `grant` in
  [`main.go`](main.go). The certificate has every field, so you can use the
  subject, a SAN or the serial number.
- **The permissions the gateway needs** depend on your bindings. Print them
  with `mq-gateway generate --config gateway.yaml --format nats-server` and
  copy the `$SYS`, `$JS`, `$MQG` and `_INBOX` subjects of
  `$client_permissions` into `grant`. Do not copy the subjects marked
  `NARROW`, such as `devices.>`: they give each device the subjects of all
  devices.
- **Revocation** is not checked by the gateway. To refuse a certificate
  before it expires, return an error from `authorizer`.

## Before production

- Use your own CA, and keep the seeds in `keys/` secret.
- Use TLS between the gateway, the service and NATS.
- Give the gateway user `$gateway_permissions` from the same `generate`
  command.
- Run two or more copies of the service. They share the requests.
