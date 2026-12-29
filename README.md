# smtp

Sending e-mail from Blood: a MIME message builder and an SMTP client. Pure Blood: `caps: []`, no FFI, no `unsafe`, no dependencies beyond `std`.

The client is **sans-I/O**, like Blood's own `dns` and `mcp` cores. It never touches a socket. You ask `next()` what to do and move bytes between it and the connection. The whole protocol is therefore testable without a network, and the same core works over any transport. A ready socket and TLS driver over `std.sys.Net` and `tls.io` is the next step.

## Build a message

```blood
let m = smtp.Message {
    from: smtp.Address.named("Shop", "shop@example.com"),
    to: [smtp.Address.named("Анна", "ann@example.org")],
    subject: "Ваш заказ №42",
    text: "Спасибо!",
    html: "<p>Спасибо!</p>",
    attachments: [smtp.Attachment { filename: "invoice.pdf", content_type: "application/pdf", data: pdf }],
    date: now_unix_secs,
    id: random_token,                 // [A-Za-z0-9._-], unique per message
}
let env = smtp.Envelope.from_message(m)?   // from, to + cc + bcc, rendered bytes
```

The output is 7-bit and CRLF only. Text is UTF-8 in quoted-printable, attachments are base64, non-ASCII subjects and names become RFC 2047 words, and non-ASCII filenames use RFC 2231. Text plus HTML makes `multipart/alternative`, and attachments wrap that in `multipart/mixed`. `bcc` recipients get the message but never appear in a header.

## Send it

```blood
let c = smtp.Client.new(smtp.Config {
    helo_name: "app.example.com",
    tls: .StartTls,                   // or .Implicit (port 465), .Plaintext (local relay)
    auth: .Some(smtp.Credentials { user, password }),
}, env)?
loop {
    match c.next()? {
        .Send { bytes } => conn.write_all(bytes),
        .Receive => c.receive(conn.read_some()),
        .StartTls => { conn.start_tls(host); c.tls_started()? }   // verify the certificate for `host`
        .Done { report } => break report,   // accepted, refused, queued id, tls, authenticated
    }
}
```

## Security

- **No password without TLS.** `Credentials` with `TlsMode.Plaintext` are refused by `Client.new`. With `.StartTls`, a server that does not offer STARTTLS, or refuses it, fails the send before anything secret is written. A fuzz test drives the client with arbitrary server replies and checks that `AUTH` and the encoded password never appear before the TLS handshake. When the TLS check was deliberately removed, the test caught it within about 4,600 cases.
- **STARTTLS injection (CVE-2011-0411).** Bytes that arrive after the server's `220` go-ahead and before the handshake could be attacker-injected replies. The client drops the connection instead of reading them. Everything the server said before TLS is forgotten, and EHLO is sent again (RFC 3207).
- **SMTP smuggling (CVE-2023-51766).** `dot_stuff` turns every CR, LF and CRLF in the data into CRLF and doubles leading dots. No byte sequence in a message can end DATA early on any server, so nothing can be smuggled after it.
- **Header and command injection.** Addresses must be plain `local@domain` without whitespace, controls or `<>()[],;:"\`. Subjects, display names and extra headers with a line break are refused. Extra headers cannot set `Bcc`, `From` or the other headers the builder writes. The EHLO name and attachment content types are checked as well.
- **Hostile servers.** Reply lines (2 KiB) and lines per reply (128) are limited, every line of a multi-line reply must carry the same code, line endings must be CRLF, and no input traps (fuzzed).
- **Secrets.** The AUTH PLAIN buffer is zeroized after use, and errors never carry credentials.
- Blood's TLS (`pkg/tls`) is itself unaudited pre-alpha. Its README says not to use it in production.

## API

- `Message { from, to, cc, bcc, reply_to, subject, text, html, attachments, headers, date, id }` with `render() -> Vec<u8>` and `recipients()`. `Address.new(email)`, `Address.named(name, email)`, `Attachment { filename, content_type, data }`.
- `Envelope { from, to, data }`, `Envelope.from_message(m)`.
- `Client.new(cfg, env)`, `next() -> Action`, `receive(bytes)`, `tls_started()`. `Action` is `Send { bytes }`, `Receive`, `StartTls` or `Done { report }`.
- `Config { helo_name, tls: TlsMode, auth: Option<Credentials>, limits: ReplyLimits }`.
- `Report { accepted, refused: Vec<Refused>, queued, tls, authenticated }`. One refused recipient does not stop the others. If every recipient is refused, the send fails with `NoRecipients`.
- Building blocks: `parse_reply`, `dot_stuff`, `push_quoted_printable`, `push_base64_lines`, `push_header_text`, `format_date`, `check_address`.
- `Error { kind, stage, code, detail }` keeps the server's reply code and text, for example `rejected by server at RCPT TO: 550 5.1.1 No such user`.

Not yet supported: the socket and TLS driver, PIPELINING, SMTPUTF8 (non-ASCII addresses), DSN, and AUTH XOAUTH2.

## Tests

```sh
blood test --engine vm                                         # 28 tests
blood test --engine vm -k 'whatever a server' --fuzz 30s       # fuzz the no-password-before-TLS property
```
