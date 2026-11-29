import assert from "node:assert/strict";
import test from "node:test";
import { redactSecrets } from "../src/redact.js";

test("redactSecrets keeps each name and hides only the secret value", () => {
  const cases: readonly (readonly [string, string])[] = [
    ["0 3 * * * root API_KEY=fake-key-123 /usr/local/bin/sync --quiet", "0 3 * * * root API_KEY=[redacted] /usr/local/bin/sync --quiet"],
    ['export DEPLOY_TOKEN="fake token value"', 'export DEPLOY_TOKEN="[redacted]"'],
    ["Authorization: Bearer fake.jwt.value", "Authorization: Bearer [redacted]"],
    ["proxy_set_header X-Upstream Bearer fake-upstream-token;", "proxy_set_header X-Upstream Bearer [redacted];"],
    ["DATABASE_URL=postgres://app:fake-pass@db.example.com:5432/app", "DATABASE_URL=postgres://app:[redacted]@db.example.com:5432/app"],
    ["remote: https://deploy:fake-pass@git.example.com/repo.git", "remote: https://deploy:[redacted]@git.example.com/repo.git"],
    ['{"password": "fake pass", "user": "bob", "api-key":"fake"}', '{"password": "[redacted]", "user": "bob", "api-key":"[redacted]"}'],
    ["db_password = several fake words", "db_password = [redacted]"],
    ["client_secret: fake", "client_secret: [redacted]"],
    ["Environment=AWS_SECRET_ACCESS_KEY=fake OTHER=1", "Environment=AWS_SECRET_ACCESS_KEY=[redacted] OTHER=1"],
    ["//nas/share /mnt/share cifs username=bob,password=fake 0 0", "//nas/share /mnt/share cifs username=bob,password=[redacted] 0 0"],
    [`GITHUB=${"ghp_"}${"x".repeat(36)}`, "GITHUB=[redacted]"],
  ];
  for (const [line, expected] of cases) assert.equal(redactSecrets(line), expected);
});

test("redactSecrets hides a PEM private key body, even when the output was cut inside it", () => {
  const key = ["-----BEGIN OPENSSH PRIVATE KEY-----", "ZmFrZSBrZXkgbWF0ZXJpYWw=", "ZmFrZQ==", "-----END OPENSSH PRIVATE KEY-----"].join("\n");
  assert.equal(
    redactSecrets(`before\n${key}\nafter`),
    "before\n-----BEGIN OPENSSH PRIVATE KEY-----\n[redacted]\n-----END OPENSSH PRIVATE KEY-----\nafter",
  );
  assert.equal(
    redactSecrets("-----BEGIN RSA PRIVATE KEY-----\nZmFrZSBrZXk"),
    "-----BEGIN RSA PRIVATE KEY-----\n[redacted]\n-----END RSA PRIVATE KEY-----",
  );
});

test("redactSecrets leaves ordinary configuration and log lines unchanged", () => {
  const lines = [
    "PasswordAuthentication no",
    "passwordauthentication no",
    "AuthorizedKeysFile .ssh/authorized_keys",
    "ExecStart=/usr/sbin/nginx -g 'daemon on;'",
    "sshd[812]: Failed password for invalid user admin from 203.0.113.9 port 51022 ssh2",
    "sshd[812]: input_userauth_request: invalid user admin [preauth]",
    "sshd[812]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9",
    "-----BEGIN CERTIFICATE-----",
    "PASSWORD=",
    "auth:\n  user: bob",
  ];
  for (const line of lines) assert.equal(redactSecrets(line), line);
});

test("redactSecrets handles a large adversarial input quickly", () => {
  const inputs = ["token".repeat(52_000), "a-".repeat(131_000), `password: "${"a".repeat(262_000)}`, ("x".repeat(130) + " ").repeat(2_000)];
  const started = Date.now();
  for (const input of inputs) redactSecrets(input);
  assert.ok(Date.now() - started < 2000);
});
