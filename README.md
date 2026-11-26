# Safari iframe storage check

This compatibility test uses synthetic data and three HTTPS loopback hostnames: `login.example.test`, `loginba.example.test`, and `example.test`. The last hostname serves the same iframe and signing script throughout. The two top-level pages take turns embedding it in one Safari tab. A successful signature is checked against the public key from the first page.
