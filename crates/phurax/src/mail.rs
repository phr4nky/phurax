//! Sending mail over SMTP (feature `mailer`).
//!
//! ```toml
//! [mailer]
//! from = "Shop <noreply@shop.example>"
//! host = "smtp.example.com"
//! tls = "implicit"            # port 465; "starttls" for port 587
//! username = "noreply@shop.example"
//! password = "…"              # PHURAX_MAILER__PASSWORD
//! ```
//!
//! ```ignore
//! // Recorded with the data, sent after the commit.
//! let mut tx = self.db.begin().await?;
//! /* … insert the order … */
//! let mail = Mail::new()
//!     .to(&order.email)
//!     .subject("Your order")
//!     .text(format!("Order {} is confirmed.", order.id));
//! self.mailer.send(&mut tx, mail).await?;
//! tx.commit().await?;
//!
//! // Without a transaction: sent right away.
//! self.mailer.send_now(mail).await?;
//! ```
//!
//! - Mails sent with [`Mailer::send`] are rows in the transactional outbox:
//!   none for data that was rolled back, none lost while the mail server is
//!   down; retried with the outbox backoff. A failing mail does not hold up
//!   other messages. Every attempt carries the same `Message-ID`.
//! - TLS (implicit or STARTTLS, TLS 1.2 or newer, the process's post-quantum
//!   policy, `[network] ca_certs`) is required outside dev/test; credentials
//!   are never sent without TLS.
//! - Addresses, subject and attachment names are checked: control characters
//!   (header injection), too many recipients and oversized mails are
//!   refused before anything is recorded or sent.
//! - In dev and test without `mailer.host`, mails are kept in memory: tests
//!   read them with `TestApp::mails`, the Dev UI shows them at `/q/dev/mail`.

// Sending through the outbox needs a database with transactions.
#![cfg_attr(not(phurax_db_tx), allow(dead_code))]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lettre::message::header::ContentType;
use lettre::message::{Attachment, Mailbox, Message, MultiPart, SinglePart};
use lettre::transport::smtp::AsyncSmtpTransport;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncTransport, Tokio1Executor};
use phurax_core::{BoxFuture, Component, Config, Container, Error, Result};
use serde::{Deserialize, Serialize};

/// Outbox rows for mails use this topic.
pub(crate) const TOPIC: &str = "phurax.mail";
/// Mails kept in memory in dev and test (the oldest are dropped).
const MAX_KEPT: usize = 1000;
/// Longest address, display name included.
const MAX_ADDRESS: usize = 320;
/// Longest subject and attachment name.
const MAX_LINE: usize = 998;

// ----------------------------------------------------------------- config

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum TlsMode {
    /// TLS from the first byte (port 465).
    #[default]
    Implicit,
    /// Plain connection upgraded with STARTTLS, refused if the server does
    /// not offer it (port 587).
    Starttls,
    /// No TLS: dev and test only.
    None,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct MailerConfig {
    from: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    tls: TlsMode,
    username: Option<String>,
    password: Option<String>,
    timeout_secs: u64,
    mock: Option<bool>,
    max_recipients: usize,
    max_message_bytes: usize,
}

impl Default for MailerConfig {
    fn default() -> Self {
        Self {
            from: None,
            host: None,
            port: None,
            tls: TlsMode::Implicit,
            username: None,
            password: None,
            timeout_secs: 30,
            mock: None,
            max_recipients: 50,
            max_message_bytes: 10 * 1024 * 1024,
        }
    }
}

impl std::fmt::Debug for MailerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailerConfig")
            .field("from", &self.from)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .finish_non_exhaustive()
    }
}

// ------------------------------------------------------------------- mail

/// A mail to send: build it, then pass it to [`Mailer::send`] or
/// [`Mailer::send_now`]. Everything is checked there, so building never
/// fails.
///
/// ```ignore
/// let mail = Mail::new()
///     .to("Alice <alice@example.com>")
///     .bcc("audit@shop.example")
///     .subject("Your invoice")
///     .text("The invoice is attached.")
///     .html("<p>The invoice is attached.</p>")
///     .attach("invoice.pdf", "application/pdf", pdf_bytes);
/// ```
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mail {
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply_to: Option<String>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    attachments: Vec<MailAttachment>,
}

/// A file attached to a [`Mail`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailAttachment {
    /// File name shown to the recipient.
    pub filename: String,
    /// MIME type (`application/pdf`).
    pub content_type: String,
    /// The bytes.
    #[serde(with = "b64")]
    pub content: Vec<u8>,
}

mod b64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

impl Mail {
    /// An empty mail.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a recipient (`alice@example.com` or `Alice <alice@example.com>`).
    pub fn to(mut self, address: impl Into<String>) -> Self {
        self.to.push(address.into());
        self
    }

    /// Adds a copy recipient.
    pub fn cc(mut self, address: impl Into<String>) -> Self {
        self.cc.push(address.into());
        self
    }

    /// Adds a blind copy recipient: it gets the mail, the others do not
    /// see it.
    pub fn bcc(mut self, address: impl Into<String>) -> Self {
        self.bcc.push(address.into());
        self
    }

    /// Where replies go (instead of `mailer.from`).
    pub fn reply_to(mut self, address: impl Into<String>) -> Self {
        self.reply_to = Some(address.into());
        self
    }

    /// The subject (one line).
    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    /// The plain text body.
    pub fn text(mut self, body: impl Into<String>) -> Self {
        self.text = Some(body.into());
        self
    }

    /// The HTML body; with a text body too, clients pick one.
    pub fn html(mut self, body: impl Into<String>) -> Self {
        self.html = Some(body.into());
        self
    }

    /// Attaches a file.
    pub fn attach(
        mut self,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        content: impl Into<Vec<u8>>,
    ) -> Self {
        self.attachments.push(MailAttachment {
            filename: filename.into(),
            content_type: content_type.into(),
            content: content.into(),
        });
        self
    }
}

/// A mail kept in memory in dev and test (see [`Mailer::sent`]).
#[derive(Clone, Debug, Serialize)]
pub struct SentMail {
    /// `Message-ID` header (`<…@domain>`).
    pub message_id: String,
    /// `mailer.from`.
    pub from: String,
    /// Recipients.
    pub to: Vec<String>,
    /// Copy recipients.
    pub cc: Vec<String>,
    /// Blind copy recipients.
    pub bcc: Vec<String>,
    /// `Reply-To`.
    pub reply_to: Option<String>,
    /// Subject.
    pub subject: String,
    /// Plain text body.
    pub text: Option<String>,
    /// HTML body.
    pub html: Option<String>,
    /// Attached files.
    pub attachments: Vec<MailAttachment>,
}

/// What the outbox stores for one mail.
#[derive(Serialize, Deserialize)]
struct Stored {
    message_id: String,
    mail: Mail,
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn mailbox(value: &str, what: &str) -> Result<Mailbox> {
    let bad = |why: &str| Error::bad_request(format!("mail: invalid {what} address ({why})"));
    if value.is_empty() || value.len() > MAX_ADDRESS {
        return Err(bad("empty or too long"));
    }
    if has_control(value) {
        return Err(bad("control characters"));
    }
    value.parse::<Mailbox>().map_err(|_| bad("not an address"))
}

/// Builds the RFC 5322 message; every check lives here.
fn build(mail: &Mail, from: &Mailbox, message_id: &str, max_recipients: usize) -> Result<Message> {
    let recipients = mail.to.len() + mail.cc.len() + mail.bcc.len();
    if recipients == 0 {
        return Err(Error::bad_request("mail: no recipient (add one with .to)"));
    }
    if recipients > max_recipients {
        return Err(Error::bad_request(format!(
            "mail: {recipients} recipients exceed mailer.max_recipients ({max_recipients})"
        )));
    }
    if mail.subject.len() > MAX_LINE || has_control(&mail.subject) {
        return Err(Error::bad_request(
            "mail: the subject must be one line of at most 998 bytes",
        ));
    }
    let mut builder = Message::builder()
        .from(from.clone())
        .subject(mail.subject.clone())
        .message_id(Some(message_id.to_string()))
        .date_now();
    for to in &mail.to {
        builder = builder.to(mailbox(to, "to")?);
    }
    for cc in &mail.cc {
        builder = builder.cc(mailbox(cc, "cc")?);
    }
    for bcc in &mail.bcc {
        builder = builder.bcc(mailbox(bcc, "bcc")?);
    }
    if let Some(reply_to) = &mail.reply_to {
        builder = builder.reply_to(mailbox(reply_to, "reply_to")?);
    }
    let body = match (&mail.text, &mail.html) {
        (Some(text), Some(html)) => Body::Multi(MultiPart::alternative_plain_html(
            text.clone(),
            html.clone(),
        )),
        (Some(text), None) => Body::Single(SinglePart::plain(text.clone())),
        (None, Some(html)) => Body::Single(SinglePart::html(html.clone())),
        (None, None) => {
            return Err(Error::bad_request(
                "mail: no body (add one with .text or .html)",
            ));
        }
    };
    let message = if mail.attachments.is_empty() {
        match body {
            Body::Single(part) => builder.singlepart(part),
            Body::Multi(part) => builder.multipart(part),
        }
    } else {
        let mut mixed = match body {
            Body::Single(part) => MultiPart::mixed().singlepart(part),
            Body::Multi(part) => MultiPart::mixed().multipart(part),
        };
        for a in &mail.attachments {
            if a.filename.is_empty()
                || a.filename.len() > MAX_LINE
                || has_control(&a.filename)
                || a.filename.contains(['/', '\\'])
            {
                return Err(Error::bad_request(
                    "mail: an attachment name must be a file name without control \
                     characters or path separators",
                ));
            }
            let content_type = ContentType::parse(&a.content_type).map_err(|_| {
                Error::bad_request(format!(
                    "mail: `{}` is not a content type",
                    a.content_type.escape_debug()
                ))
            })?;
            mixed = mixed.singlepart(
                Attachment::new(a.filename.clone()).body(a.content.clone(), content_type),
            );
        }
        builder.multipart(mixed)
    };
    message.map_err(|e| Error::bad_request(format!("mail: {e}")))
}

enum Body {
    Single(SinglePart),
    Multi(MultiPart),
}

// -------------------------------------------------------------- component

/// Sends mail. Inject it with `#[inject] mailer: Mailer`.
#[derive(Clone)]
pub struct Mailer {
    inner: Arc<Inner>,
}

struct Inner {
    from: Mailbox,
    transport: Transport,
    max_recipients: usize,
    max_bytes: usize,
    kept: Mutex<VecDeque<SentMail>>,
    #[cfg(phurax_db_tx)]
    db: Option<Arc<crate::db::Db>>,
    /// The outbox table, created with the first mail: an application that
    /// never sends one needs no table (nor the right to create it).
    #[cfg(phurax_db_tx)]
    table: tokio::sync::OnceCell<()>,
}

enum Transport {
    Smtp(AsyncSmtpTransport<Tokio1Executor>),
    /// Dev and test: kept in memory (and logged in dev).
    Memory {
        log: bool,
    },
}

impl Component for Mailer {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let mut mailer = Self::from_config(c.config())?;
            #[cfg(phurax_db_tx)]
            {
                Arc::get_mut(&mut mailer.inner).expect("not shared yet").db =
                    c.try_get::<crate::db::Db>();
            }
            #[cfg(not(phurax_db_tx))]
            let _ = &mut mailer;
            Ok(mailer)
        })
    }
}

impl Mailer {
    fn from_config(config: &Config) -> Result<Self> {
        let cfg: MailerConfig = config.get_section("mailer")?;
        let dev = config.profile().is_dev_or_test();
        let from = match (&cfg.from, dev) {
            (Some(from), _) => from.clone(),
            (None, true) => "app@localhost".to_string(),
            (None, false) => {
                return Err(Error::config(
                    "mailer.from is missing: set the sender, e.g. `from = \"Shop <noreply@shop.example>\"`",
                ));
            }
        };
        let from = mailbox(&from, "mailer.from")
            .map_err(|_| Error::config(format!("mailer.from `{from}` is not a mail address")))?;
        if cfg.max_recipients == 0 || cfg.max_message_bytes < 1024 {
            return Err(Error::config(
                "mailer.max_recipients must be at least 1 and mailer.max_message_bytes at least 1024",
            ));
        }
        let mock = cfg.mock.unwrap_or(dev && cfg.host.is_none());
        let transport = if mock {
            if !dev {
                return Err(Error::config(
                    "mailer.mock keeps mails in memory and is for dev and test only: \
                     remove it and set mailer.host",
                ));
            }
            Transport::Memory {
                log: config.profile() == phurax_core::Profile::Dev,
            }
        } else {
            Transport::Smtp(smtp(config, &cfg, &from, dev)?)
        };
        Ok(Self {
            inner: Arc::new(Inner {
                from,
                transport,
                max_recipients: cfg.max_recipients,
                max_bytes: cfg.max_message_bytes,
                kept: Mutex::new(VecDeque::new()),
                #[cfg(phurax_db_tx)]
                db: None,
                #[cfg(phurax_db_tx)]
                table: tokio::sync::OnceCell::new(),
            }),
        })
    }

    /// `true` when mails are kept in memory instead of sent (dev and test
    /// without `mailer.host`).
    pub fn is_mock(&self) -> bool {
        matches!(self.inner.transport, Transport::Memory { .. })
    }

    /// The mails kept in memory, oldest first (empty when mails go to an
    /// SMTP server).
    pub fn sent(&self) -> Vec<SentMail> {
        self.kept().iter().cloned().collect()
    }

    /// Forgets the mails kept in memory.
    pub fn clear(&self) {
        self.kept().clear();
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, VecDeque<SentMail>> {
        self.inner.kept.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn new_message_id(&self) -> String {
        format!(
            "<{}@{}>",
            uuid::Uuid::new_v4().simple(),
            self.inner.from.email.domain()
        )
    }

    /// Checks `mail` and returns the message, ready to send.
    fn check(&self, mail: &Mail, message_id: &str) -> Result<Message> {
        let message = build(
            mail,
            &self.inner.from,
            message_id,
            self.inner.max_recipients,
        )?;
        let len = message.formatted().len();
        if len > self.inner.max_bytes {
            return Err(Error::too_large(format!(
                "mail of {len} bytes exceeds mailer.max_message_bytes ({})",
                self.inner.max_bytes
            )));
        }
        Ok(message)
    }

    /// Sends `mail` now; returns its `Message-ID`. Prefer
    /// [`send`](Self::send) when the mail belongs to a change in the
    /// database: it is sent only if that change commits.
    pub async fn send_now(&self, mail: Mail) -> Result<String> {
        let message_id = self.new_message_id();
        let message = self.check(&mail, &message_id)?;
        self.transmit(message_id.clone(), mail, &message).await?;
        Ok(message_id)
    }

    /// Records `mail`, sent after `tx` commits (through the outbox, with
    /// retries); returns its `Message-ID`.
    #[cfg(phurax_db_tx)]
    pub async fn send(&self, tx: &mut crate::db::Connection, mail: Mail) -> Result<String> {
        let Some(db) = &self.inner.db else {
            return Err(Error::config(
                "Mailer::send records mails in the outbox and needs a database: configure \
                 [database], or use send_now",
            ));
        };
        // On its own connection: DDL would commit the caller's transaction
        // in MySQL.
        self.inner
            .table
            .get_or_try_init(|| async {
                use phurax_core::db::OutboxStore;
                db.create_outbox().await
            })
            .await?;
        let message_id = self.new_message_id();
        self.check(&mail, &message_id)?;
        let stored = Stored {
            message_id: message_id.clone(),
            mail,
        };
        let payload = serde_json::to_vec(&stored).map_err(Error::internal)?;
        #[cfg(feature = "messaging")]
        let trace = serde_json::to_string(&phurax_messaging::current_trace_context())
            .map_err(Error::internal)?;
        #[cfg(not(feature = "messaging"))]
        let trace = String::from("[]");
        let outbox_id = format!("mail_{}", uuid::Uuid::new_v4().simple());
        crate::db::write_outbox(
            tx,
            phurax_core::db::OutboxRecord {
                topic: TOPIC,
                key: None,
                trace: &trace,
                payload: &payload,
                message_id: &outbox_id,
                delay_secs: 0.0,
            },
        )
        .await?;
        crate::outbox::wake();
        Ok(message_id)
    }

    /// Sends one outbox row of [`TOPIC`].
    pub(crate) async fn deliver(&self, payload: &[u8]) -> Result<()> {
        let stored: Stored = serde_json::from_slice(payload).map_err(Error::internal)?;
        let message = self.check(&stored.mail, &stored.message_id)?;
        self.transmit(stored.message_id, stored.mail, &message)
            .await
    }

    async fn transmit(&self, message_id: String, mail: Mail, message: &Message) -> Result<()> {
        match &self.inner.transport {
            Transport::Smtp(smtp) => {
                smtp.send_raw(message.envelope(), &message.formatted())
                    .await
                    .map_err(|e| {
                        let why = if e.is_permanent() {
                            "the mail server refused the mail"
                        } else if e.is_timeout() {
                            "the mail server timed out"
                        } else if e.is_tls() {
                            "TLS with the mail server failed"
                        } else {
                            "the mail server is unavailable"
                        };
                        tracing::warn!(error = %e, message_id, "{why}");
                        Error::unavailable(format!("mail: {why}"))
                    })?;
                tracing::debug!(message_id, "mail sent");
            }
            Transport::Memory { log } => {
                if *log {
                    tracing::info!(
                        message_id,
                        to = ?mail.to,
                        subject = %mail.subject,
                        "mail kept in memory (dev): see /q/dev/mail"
                    );
                }
                let mut kept = self.kept();
                if kept.len() >= MAX_KEPT {
                    kept.pop_front();
                }
                kept.push_back(SentMail {
                    message_id,
                    from: self.inner.from.to_string(),
                    to: mail.to,
                    cc: mail.cc,
                    bcc: mail.bcc,
                    reply_to: mail.reply_to,
                    subject: mail.subject,
                    text: mail.text,
                    html: mail.html,
                    attachments: mail.attachments,
                });
            }
        }
        Ok(())
    }
}

fn smtp(
    config: &Config,
    cfg: &MailerConfig,
    from: &Mailbox,
    dev: bool,
) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    let Some(host) = cfg.host.as_deref() else {
        return Err(Error::config(
            "mailer.host is missing: set the SMTP server (or PHURAX_MAILER__HOST)",
        ));
    };
    if host.is_empty() || host.contains(['/', ':', '@', ' ']) {
        return Err(Error::config(format!(
            "mailer.host `{host}` must be a host name or IP address (the port goes in mailer.port)"
        )));
    }
    if cfg.tls == TlsMode::None && !dev {
        return Err(Error::config(
            "mailer.tls = \"none\" is for dev and test only: use \"implicit\" (port 465) or \
             \"starttls\" (port 587)",
        ));
    }
    if !(1..=300).contains(&cfg.timeout_secs) {
        return Err(Error::config("mailer.timeout_secs must be 1 to 300"));
    }
    let credentials = match (&cfg.username, &cfg.password) {
        (Some(user), Some(password)) => {
            if cfg.tls == TlsMode::None {
                return Err(Error::config(
                    "mailer.username without TLS would send the password in clear text: \
                     set mailer.tls to \"implicit\" or \"starttls\"",
                ));
            }
            Some(Credentials::new(user.clone(), password.clone()))
        }
        (None, None) => None,
        _ => {
            return Err(Error::config(
                "mailer.username and mailer.password go together (the password from \
                 PHURAX_MAILER__PASSWORD)",
            ));
        }
    };
    let tls = || -> Result<TlsParameters> {
        let mut builder = TlsParameters::builder(host.to_string());
        let network = phurax_core::NetworkConfig::load(config)?;
        for pem in network.ca_bundles()? {
            let cert = Certificate::from_pem(&pem)
                .map_err(|e| Error::config(format!("network.ca_certs: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        builder
            .build_rustls()
            .map_err(|e| Error::config(format!("mailer: TLS: {e}")))
    };
    let (tls, port) = match cfg.tls {
        TlsMode::Implicit => (Tls::Wrapper(tls()?), 465),
        TlsMode::Starttls => (Tls::Required(tls()?), 587),
        TlsMode::None => (Tls::None, 25),
    };
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
        .port(cfg.port.unwrap_or(port))
        .tls(tls)
        .timeout(Some(Duration::from_secs(cfg.timeout_secs)))
        .hello_name(ClientId::Domain(from.email.domain().to_string()));
    if let Some(credentials) = credentials {
        builder = builder.credentials(credentials);
    }
    Ok(builder.build())
}

/// Checks `[mailer]` at start, so a mistake stops the application instead
/// of the first mail.
#[derive(Default)]
pub(crate) struct MailerExtension;

#[async_trait::async_trait]
impl phurax_core::Extension for MailerExtension {
    fn name(&self) -> &'static str {
        "mailer"
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let mailer = container.get::<Mailer>().await?;
        if mailer.is_mock() {
            tracing::info!("mailer: no mailer.host, mails are kept in memory");
        }
        Ok(())
    }
}

/// The mails kept in memory, newest first, for the Dev UI (attachments
/// without their bytes).
pub(crate) fn kept_for_dev(mailer: &Mailer) -> serde_json::Value {
    let mails: Vec<_> = mailer
        .sent()
        .into_iter()
        .rev()
        .map(|m| {
            serde_json::json!({
                "message_id": m.message_id,
                "from": m.from,
                "to": m.to,
                "cc": m.cc,
                "bcc": m.bcc,
                "reply_to": m.reply_to,
                "subject": m.subject,
                "text": m.text,
                "html": m.html,
                "attachments": m.attachments.iter().map(|a| serde_json::json!({
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "bytes": a.content.len(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({ "mock": mailer.is_mock(), "mails": mails })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    fn mailer(toml: &str, profile: Profile) -> Result<Mailer> {
        Mailer::from_config(&Config::from_toml_str(toml, profile).unwrap())
    }

    fn raw(mail: &Mail) -> Result<String> {
        let m = mailer(
            "[mailer]\nfrom = \"Shop <noreply@shop.example>\"",
            Profile::Test,
        )?;
        let message = m.check(mail, "<id@shop.example>")?;
        Ok(String::from_utf8(message.formatted()).unwrap())
    }

    #[test]
    fn builds_a_mail() {
        let text = raw(&Mail::new()
            .to("Alice <alice@example.com>")
            .cc("bob@example.com")
            .bcc("hidden@example.com")
            .reply_to("help@shop.example")
            .subject("Grüße")
            .text("Hello")
            .html("<p>Hello</p>")
            .attach("a.txt", "text/plain", b"x".to_vec()))
        .unwrap();
        assert!(text.contains("From: Shop <noreply@shop.example>"));
        assert!(text.contains("To: Alice <alice@example.com>"));
        assert!(text.contains("Message-ID: <id@shop.example>"));
        assert!(text.contains("multipart/mixed"));
        assert!(text.contains("multipart/alternative"));
        // The subject is encoded, and Bcc is never in the message.
        assert!(!text.contains("Grüße"));
        assert!(!text.contains("hidden@example.com"), "{text}");
    }

    #[test]
    fn header_injection_is_refused() {
        let base = || Mail::new().to("a@example.com").text("x");
        let cases = [
            base().subject("Hi\r\nBcc: victim@example.com"),
            base().subject("Hi\nX-Evil: 1"),
            base().to("b@example.com\r\nBcc: victim@example.com"),
            base().to("\"Eve\r\nBcc: v@example.com\" <e@example.com>"),
            base().reply_to("r@example.com\nX: y"),
            base().attach("a\r\nX: y.txt", "text/plain", b"x".to_vec()),
            base().attach("../../etc/passwd", "text/plain", b"x".to_vec()),
            base().attach("a.txt", "text/plain\r\nX: y", b"x".to_vec()),
        ];
        for mail in cases {
            let err = raw(&mail).expect_err("must be refused");
            assert_eq!(err.status().as_u16(), 400, "{mail:?}");
        }
    }

    #[test]
    fn mails_are_checked() {
        assert!(raw(&Mail::new().text("x")).is_err(), "no recipient");
        assert!(raw(&Mail::new().to("a@example.com")).is_err(), "no body");
        assert!(raw(&Mail::new().to("not an address").text("x")).is_err());
        let mut many = Mail::new().text("x");
        for i in 0..51 {
            many = many.bcc(format!("u{i}@example.com"));
        }
        assert!(
            raw(&many)
                .unwrap_err()
                .to_string()
                .contains("max_recipients")
        );
        let m = mailer("[mailer]\nmax_message_bytes = 2048", Profile::Test).unwrap();
        let big = Mail::new().to("a@example.com").text("x".repeat(4096));
        assert_eq!(m.check(&big, "<i@x>").unwrap_err().status().as_u16(), 413);
    }

    // The SMTP connection pool needs a Tokio runtime.
    #[tokio::test]
    async fn configuration_is_checked() {
        let err = |toml: &str, p| mailer(toml, p).err().unwrap().to_string();
        assert!(err("", Profile::Prod).contains("mailer.from"));
        assert!(err("[mailer]\nfrom = \"a@b.example\"", Profile::Prod).contains("mailer.host"));
        assert!(
            err(
                "[mailer]\nfrom = \"a@b.example\"\nhost = \"smtp.example.com\"\ntls = \"none\"",
                Profile::Prod
            )
            .contains("dev and test only")
        );
        assert!(
            err(
                "[mailer]\nfrom = \"a@b.example\"\nhost = \"localhost\"\ntls = \"none\"\n\
                 username = \"u\"\npassword = \"p\"",
                Profile::Dev
            )
            .contains("clear text")
        );
        assert!(
            err(
                "[mailer]\nfrom = \"a@b.example\"\nhost = \"smtp.example.com\"\nusername = \"u\"",
                Profile::Prod
            )
            .contains("go together")
        );
        assert!(
            err(
                "[mailer]\nfrom = \"a@b.example\"\nmock = true",
                Profile::Prod
            )
            .contains("dev and test only")
        );
        assert!(
            err(
                "[mailer]\nfrom = \"a@b.example\"\nhost = \"smtp.example.com:25\"",
                Profile::Prod
            )
            .contains("mailer.port")
        );
        assert!(err("[mailer]\nfrom = \"nope\"", Profile::Test).contains("mailer.from"));
        // The password never shows in errors or debug output.
        let cfg: MailerConfig =
            Config::from_toml_str("[mailer]\npassword = \"hunter2\"", Profile::Test)
                .unwrap()
                .get_section("mailer")
                .unwrap();
        assert!(!format!("{cfg:?}").contains("hunter2"));
        // Dev and test without a host keep mails in memory.
        assert!(mailer("", Profile::Test).unwrap().is_mock());
        assert!(
            !mailer(
                "[mailer]\nfrom = \"a@b.example\"\nhost = \"smtp.example.com\"",
                Profile::Prod
            )
            .unwrap()
            .is_mock()
        );
    }

    #[tokio::test]
    async fn memory_keeps_mails() {
        let m = mailer("", Profile::Test).unwrap();
        let id = m
            .send_now(Mail::new().to("a@example.com").subject("Hi").text("x"))
            .await
            .unwrap();
        let sent = m.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].message_id, id);
        assert_eq!(sent[0].subject, "Hi");
        assert!(id.ends_with("@localhost>"));
        // The outbox form round-trips.
        let stored = serde_json::to_vec(&Stored {
            message_id: "<x@localhost>".into(),
            mail: Mail::new().to("b@example.com").text("y").attach(
                "f.bin",
                "application/octet-stream",
                vec![0u8, 255],
            ),
        })
        .unwrap();
        m.deliver(&stored).await.unwrap();
        assert_eq!(m.sent()[1].attachments[0].content, vec![0u8, 255]);
        m.clear();
        assert!(m.sent().is_empty());
    }
}
